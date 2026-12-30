# tests/virtual/test_cli_sockets.py
"""The mock's telnet and SSH listeners, driven by the library's own transports.

Every CLI model is read and written over each listener it has, and the answers
compared with the in-process ``cli_session()`` of the same switch.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import subprocess
import sys
import threading
import time
import warnings
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch._read_back import SentWrite
from netgear_switch.cli_read import CliReader
from netgear_switch.cli_write import CliWriter, deploy_certificate_scp
from netgear_switch.errors import (
    CliCommandError,
    MissingDependencyError,
    UnsupportedCapabilityError,
)
from netgear_switch.http_write import HttpWriter
from netgear_switch.models import VlanMode
from netgear_switch.protocols.cli.commands import cli_spec
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag, TLVEntry
from netgear_switch.protocols.snmp import oids
from netgear_switch.protocols.snmp.write import SetVarbind
from netgear_switch.registry import MODELS, Backend, get_model
from netgear_switch.transport.aio.snmp_pysnmp import PysnmpClient
from netgear_switch.transport.cli.session import CliTransportError
from netgear_switch.transport.cli.ssh import SshCliTransport
from netgear_switch.transport.cli.telnet import TelnetCliTransport, TelnetStream
from netgear_switch.transport.http.client import HttpClient
from netgear_switch.virtual.faces.cli import VirtualCliFace
from netgear_switch.virtual.faces.cli_shell import ByteReader, run_shell
from netgear_switch.virtual.faces.mibview import StateMibView
from netgear_switch.virtual.server import VirtualSwitch
from netgear_switch.virtual.state import CommitFailedError, VirtualSwitchState

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from netgear_switch.transport.cli.session import CliSession

ENDPOINTS = [
    pytest.param(key, backend, id=f"{key}-{backend.name.lower()}")
    for key, model in MODELS.items()
    for backend in (Backend.SSH, Backend.TELNET)
    if backend in model.backends
]
TELNET_MODELS = [k for k, m in MODELS.items() if Backend.TELNET in m.backends]

# What this face has a command for. get_users/get_services/get_event_log have
# none in process either, so they are compared as refusals.
READS = (
    "identify",
    "get_ports",
    "get_vlans",
    "get_pvids",
    "get_macs",
    "get_lldp",
    "get_poe",
    "get_sensors",
    "get_mgmt_ip",
    "get_stats",
    "get_hostname",
    "get_syslog",
    "get_users",
    "get_services",
    "get_event_log",
)


def connect(
    sw: VirtualSwitch,
    backend: Backend,
    *,
    username: str = "admin",
    password: str = "password",
) -> SshCliTransport | TelnetCliTransport:
    cls = SshCliTransport if backend is Backend.SSH else TelnetCliTransport
    return cls(
        sw.host,
        username,
        password,
        cli_spec(get_model(sw.model)),
        port=sw.ssh_port if backend is Backend.SSH else sw.telnet_port,
        timeout=10.0,
    )


@pytest.fixture
def switch(request: pytest.FixtureRequest) -> Iterator[VirtualSwitch]:
    with VirtualSwitch(request.param) as sw:
        yield sw


@pytest.fixture
def m4300() -> Iterator[VirtualSwitch]:
    with VirtualSwitch("m4300-16x") as sw:
        yield sw


def outcome(session: CliSession, key: str, op: str) -> object:
    try:
        return getattr(CliReader(session, get_model(key)), op)()
    except Exception as exc:
        return type(exc), str(exc)


def raw_telnet(sw: VirtualSwitch) -> socket.socket:
    return socket.create_connection((sw.host, sw.telnet_port), timeout=10)


def read_until(conn: socket.socket, expected: bytes) -> bytes:
    seen = b""
    while not seen.endswith(expected):
        data = conn.recv(4096)
        assert data, f"closed after {seen!r}, before {expected!r}"
        seen += data
    return seen


def cli_threads() -> list[str]:
    return [
        t.name
        for t in threading.enumerate()
        if t.name.startswith(("virtual-ssh", "virtual-telnet"))
    ]


# --- which models, which ports ---------------------------------------------


@pytest.mark.parametrize("key", list(MODELS))
def test_listeners_follow_the_registry(key: str) -> None:
    with VirtualSwitch(key) as sw:
        bound = {protocol: port for protocol, _l4, port in sw.bound_endpoints}
        backends = get_model(key).backends
        assert ("SSH" in bound) == (Backend.SSH in backends) == bool(sw.ssh_port)
        telnet = Backend.TELNET in backends
        assert ("TELNET" in bound) == telnet == bool(sw.telnet_port)
    assert (sw.ssh_port, sw.telnet_port) == (0, 0)


# --- reads and writes over the real transports ------------------------------


@pytest.mark.parametrize(("switch", "backend"), ENDPOINTS, indirect=["switch"])
def test_reads_match_the_in_process_session(
    switch: VirtualSwitch, backend: Backend
) -> None:
    session = connect(switch, backend)
    try:
        for op in READS:
            expected = outcome(switch.cli_session(), switch.model, op)
            assert outcome(session, switch.model, op) == expected, op
        for op in ("get_ports", "get_vlans", "get_macs", "get_stats"):
            assert outcome(session, switch.model, op), op
        spec = cli_spec(get_model(switch.model))
        for command in (spec.version_cmd, spec.port_status_cmd, "show nonsense"):
            in_process = switch.cli_session().run(command).strip("\n")
            assert session.run(command) == in_process
    finally:
        session.close()


@pytest.mark.parametrize(("switch", "backend"), ENDPOINTS, indirect=["switch"])
def test_writes_take_effect(switch: VirtualSwitch, backend: Backend) -> None:
    session = connect(switch, backend)
    model = get_model(switch.model)
    try:
        writer = CliWriter(session, model)
        writer.create_vlan(4001, "sockets")
        writer.set_vlan_membership(4001, 2, VlanMode.TAGGED)
        writer.set_port_description(2, "over-tcp")
        writer.set_hostname("renamed")
        # A command the switch rejects is an error here as well.
        with pytest.raises(CliCommandError, match="Invalid input"):
            writer._in_mode(SentWrite("test"), ["configure"], ["no logging host 1"])
    finally:
        session.close()
    reader = CliReader(switch.cli_session(), model)
    vlan = next(v for v in reader.get_vlans() if v.vlan_id == 4001)
    assert (vlan.name, vlan.tagged_ports) == ("sockets", frozenset({2}))
    assert reader.get_hostname() == "renamed"
    assert switch.state.ports[2].description == "over-tcp"


@pytest.mark.parametrize(("switch", "backend"), ENDPOINTS, indirect=["switch"])
def test_a_cli_write_is_visible_to_a_running_snmp_agent(
    switch: VirtualSwitch, backend: Backend
) -> None:
    session = connect(switch, backend)
    try:
        CliWriter(session, get_model(switch.model)).set_hostname("seen-by-snmp")
    finally:
        session.close()
    client = PysnmpClient(switch.host, "public", port=switch.port)
    (row,) = asyncio.run(client.get([oids.SYS_NAME]))
    assert row.value in ("seen-by-snmp", b"seen-by-snmp")


@pytest.mark.parametrize(("switch", "backend"), ENDPOINTS, indirect=["switch"])
def test_commands_that_ask_first(switch: VirtualSwitch, backend: Backend) -> None:
    """``copy scp://`` and ``write memory``, with both ways of confirming."""
    session = connect(switch, backend)
    try:
        for prestuff in (True, False):
            switch.state.scp_cert_deploy = None
            deploy_certificate_scp(
                session,
                scp_source="cert@192.0.2.1",
                scp_password="unused",
                remote_dir="/certs",
                base="sw",
                chain=True,
                writemem_stuff=prestuff,
            )
            deploy = switch.state.scp_cert_deploy
            assert deploy is not None
            assert deploy.saved
            assert deploy.https_disabled
            assert deploy.https_enabled
            assert [dest for _src, dest in deploy.copies] == [
                "nvram:sslpem-server",
                "nvram:sslpem-root",
            ]
            # Nothing is left over that would be taken for the next answer.
            assert "Host name" in session.run("show hosts")
    finally:
        session.close()


@pytest.mark.parametrize(("switch", "backend"), ENDPOINTS, indirect=["switch"])
def test_reload_drops_the_session(switch: VirtualSwitch, backend: Backend) -> None:
    session = connect(switch, backend)
    try:
        session.connect()
        CliWriter(session, get_model(switch.model)).reboot(force=True)
        assert switch.state.reboots == 1
        # The next command opens a new session: here the switch is back at once.
        assert "Host name" in session.run("show hosts")
    finally:
        session.close()


def test_reload_looks_for_unsaved_changes_under_the_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The look copies the state. Without the lock, a write through another face in
    the middle of the copy ends the session with a RuntimeError."""
    sw = VirtualSwitch("m4300-16x")
    lock = threading.Lock()
    held: list[bool] = []

    def unsaved_changes(_state: VirtualSwitchState) -> bool:
        held.append(lock.locked())
        return True

    monkeypatch.setattr(
        VirtualSwitchState, "unsaved_changes", property(unsaved_changes)
    )
    typed = iter([b"reload\r", b"n", b"n", b""])
    sent = bytearray()
    run_shell(
        sw.cli_session(),
        ByteReader(lambda: next(typed)),
        sent.extend,
        lock=lock,
        on_change=lambda: None,
    )
    assert held == [True]
    assert not lock.locked()
    assert sent.count(b"(y/n)") == 2  # save? and reload?, both answered no
    assert sw.state.reboots == 0


def test_lldp_port_ids_that_are_mac_addresses(m4300: VirtualSwitch) -> None:
    """The real 10.1.5.20 prints this port ID as text (its captured ``show lldp
    remote-device all``). The mock printed the six raw bytes, a line feed and a
    NUL among them, which no session on a wire carries intact."""
    in_process = CliReader(m4300.cli_session(), get_model("m4300-16x")).get_lldp()
    port_ids = {n.local_port: n.remote_port_id for n in in_process}
    assert port_ids == {12: "5", 16: "00:0A:FA:24:28:1F"}


# --- login ------------------------------------------------------------------


@pytest.mark.parametrize(("switch", "backend"), ENDPOINTS, indirect=["switch"])
@pytest.mark.parametrize(
    "login", [("admin", "wrong"), ("nobody", "password")], ids=["password", "user"]
)
def test_wrong_credentials_are_refused(
    switch: VirtualSwitch, backend: Backend, login: tuple[str, str]
) -> None:
    session = connect(switch, backend, username=login[0], password=login[1])
    try:
        with pytest.raises(CliTransportError):
            session.connect()
    finally:
        session.close()


def test_cli_credentials() -> None:
    """The CLI password follows the web one, like the switch's one admin account,
    unless it is given."""
    assert VirtualSwitch("m4300-16x", http_password="web").cli_password == "web"
    with VirtualSwitch("m4300-16x", cli_username="op", cli_password="own") as sw:
        for backend in (Backend.SSH, Backend.TELNET):
            session = connect(sw, backend, username="op", password="own")
            assert "Host name" in session.run("show hosts")
            session.close()


# --- prompts and modes ------------------------------------------------------


@pytest.mark.parametrize("switch", TELNET_MODELS, indirect=True)
def test_prompts_follow_the_mode(switch: VirtualSwitch) -> None:
    # The S3300 name was read live on 10.1.5.11, 2026-07-30; the gsm7252ps one is
    # the prompt recorded in transport/cli/session.py. The M4300 names are
    # inferred (see the seeds).
    name = {
        "gsm7252ps": "GSM7252PS",
        "gsm7228ps": "manage-sw-netgear-s3300-1",
        "m4300-24x": "sw-netgear-m4300-24x",
        "m4300-16x": "manage-sw-netgear-m4300-16x-poe-s2",
    }[switch.model]
    iface = cli_spec(get_model(switch.model)).iface(3)
    with raw_telnet(switch) as conn:
        read_until(conn, b"User:")
        conn.sendall(b"admin\r\n")
        read_until(conn, b"Password:")
        conn.sendall(b"password\r\n")
        read_until(conn, f"\r\n({name}) >".encode())
        for command, prompt in (
            # Unprivileged: configuration is refused and the mode stays.
            ("configure", ">"),
            ("enable", "#"),
            ("terminal length 0", "#"),
            ("vlan database", "(Vlan)#"),
            ("exit", "#"),
            ("configure", "(Config)#"),
            (f"interface {iface}", f"(Interface {iface})#"),
            ("exit", "(Config)#"),
            (f"interface {iface}", f"(Interface {iface})#"),
            ("end", "#"),
            ("", "#"),
            ("disable", ">"),
        ):
            conn.sendall(command.encode() + b"\r\n")
            answer = read_until(conn, f"\r\n({name}) {prompt}".encode())
            assert answer.startswith(command.encode() + b"\r\n")


@pytest.mark.parametrize(
    "command", ["reload", "write memory", "copy scp://h/f nvram:x"]
)
def test_an_unprivileged_session_cannot_act(m4300: VirtualSwitch, command: str) -> None:
    with raw_telnet(m4300) as conn:
        conn.sendall(b"admin\r\npassword\r\n" + command.encode() + b"\r\n")
        read_until(conn, b"marker.\r\n(manage-sw-netgear-m4300-16x-poe-s2) >")
    assert m4300.state.reboots == 0
    assert m4300.state.scp_cert_deploy is None


@pytest.mark.parametrize(
    "command", ["reload", "write memory", "copy scp://h/f nvram:x"]
)
def test_answering_no_does_nothing(m4300: VirtualSwitch, command: str) -> None:
    prompt = b"(manage-sw-netgear-m4300-16x-poe-s2) #"
    with raw_telnet(m4300) as conn:
        conn.sendall(b"admin\r\npassword\r\nenable\r\n")
        read_until(conn, prompt)
        conn.sendall(command.encode() + b"\r\n")
        if command.startswith("copy"):
            read_until(conn, b"(yes/no)? ")
            conn.sendall(b"no\r\n")
        else:
            read_until(conn, b"(y/n) ")
            conn.sendall(b"n")
        read_until(conn, prompt)
    assert m4300.state.reboots == 0
    assert m4300.state.scp_cert_deploy is None


def test_sessions_have_their_own_mode_and_share_the_state(
    m4300: VirtualSwitch,
) -> None:
    ssh, telnet = connect(m4300, Backend.SSH), connect(m4300, Backend.TELNET)
    second = connect(m4300, Backend.SSH)
    try:
        assert ssh.run("configure") == ""
        # The others are still in EXEC: this is a configuration-mode command.
        for other in (telnet, second):
            assert other.run("hostname elsewhere") != ""
        assert ssh.run("hostname shared") == ""
        for other in (telnet, second):
            assert "shared" in other.run("show hosts")
    finally:
        for session in (ssh, telnet, second):
            session.close()


def test_parallel_writes_from_many_sessions(m4300: VirtualSwitch) -> None:
    errors: list[BaseException] = []

    def work(vlan: int, backend: Backend) -> None:
        session = connect(m4300, backend)
        try:
            CliWriter(session, get_model("m4300-16x")).create_vlan(vlan, f"v{vlan}")
        except BaseException as exc:
            errors.append(exc)
        finally:
            session.close()

    threads = [
        threading.Thread(
            target=work, args=(4001 + i, (Backend.SSH, Backend.TELNET)[i % 2])
        )
        for i in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == []
    assert set(range(4001, 4009)) <= set(m4300.state.vlans)


def test_commands_run_one_at_a_time(
    m4300: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    inside, most = 0, 0
    real = VirtualCliFace.run

    def slow_run(self: VirtualCliFace, command: str) -> str:
        nonlocal inside, most
        inside += 1
        most = max(most, inside)
        time.sleep(0.1)
        try:
            return real(self, command)
        finally:
            inside -= 1

    sessions = [connect(m4300, b) for b in (Backend.SSH, Backend.TELNET)]
    for session in sessions:
        session.connect()
    monkeypatch.setattr(VirtualCliFace, "run", slow_run)
    threads = [threading.Thread(target=s.run, args=("show hosts",)) for s in sessions]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    for session in sessions:
        session.close()
    assert most == 1


def _during_a_refused_snmp_set(
    sw: VirtualSwitch, monkeypatch: pytest.MonkeyPatch, write: Callable[[], object]
) -> None:
    """Run ``write`` between an SNMP SET's snapshot and its refusal, or as soon
    after that as the switch lets it."""
    in_set, wrote = threading.Event(), threading.Event()

    def refuse_late(*_args: object) -> None:
        in_set.set()
        wrote.wait(1)  # with the lock this runs out: the write has to wait
        raise CommitFailedError

    monkeypatch.setattr(StateMibView, "apply_write_uncommitted", refuse_late)

    def other() -> None:
        assert in_set.wait(10)
        write()
        wrote.set()

    thread = threading.Thread(target=other)
    thread.start()
    client = PysnmpClient(sw.host, "public", port=sw.port, timeout=5.0)
    with pytest.raises(Exception, match="commitFailed"):
        asyncio.run(client.set(SetVarbind(f"{oids.IF_ADMIN_STATUS}.1", 1, "i")))
    thread.join(20)
    assert wrote.is_set()


def test_a_refused_snmp_set_does_not_undo_a_cli_write(
    m4300: VirtualSwitch, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = connect(m4300, Backend.TELNET)
    session.connect()
    writer = CliWriter(session, get_model("m4300-16x"))
    _during_a_refused_snmp_set(
        m4300, monkeypatch, lambda: writer.create_vlan(4001, "kept")
    )
    session.close()
    assert 4001 in m4300.state.vlans


def test_a_refused_snmp_set_does_not_undo_a_logged_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = next(
        k
        for k, m in MODELS.items()
        if Backend.SNMP in m.backends and VirtualSwitch(k).state.event_log is not None
    )
    with VirtualSwitch(key, ssh=False) as sw:
        _during_a_refused_snmp_set(
            sw, monkeypatch, lambda: sw.log_event("Jan  1 00:00:00 2026", "kept event")
        )
        assert "kept event" in repr(sw.state.event_log)


# --- stopping ---------------------------------------------------------------


@pytest.mark.parametrize("key", ["gsm7252ps", "gsm7228ps"])
def test_stop_ends_open_sessions_and_leaves_nothing(key: str) -> None:
    before = set(threading.enumerate())
    sw = VirtualSwitch(key)
    sw.start()
    endpoints = [port for port in (sw.ssh_port, sw.telnet_port) if port]
    sessions = [
        connect(sw, backend)
        for backend in (Backend.SSH, Backend.TELNET)
        if backend in get_model(key).backends
    ]
    for session in sessions:
        session.connect()
    # A client that connected and never said anything.
    silent = [socket.create_connection((sw.host, port)) for port in endpoints]
    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        sw.stop()
    assert cli_threads() == []
    for session in sessions:
        with pytest.raises(CliTransportError):
            session.run("show hosts")
        session.close()
    for conn in silent:
        conn.close()
    for port in endpoints:
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection((sw.host, port), timeout=5)
    for thread in set(threading.enumerate()) - before:
        thread.join(10)
        assert not thread.is_alive(), thread
    sw.stop()  # a second stop is harmless


def test_one_listener_can_stop_and_return_on_its_port(m4300: VirtualSwitch) -> None:
    """What a disabled telnet service will need: refused, then back, while the
    rest of the switch runs on."""
    face, port = m4300._telnet_face, m4300.telnet_port
    assert face is not None
    face.stop()
    with pytest.raises(ConnectionRefusedError):
        raw_telnet(m4300)
    ssh = connect(m4300, Backend.SSH)
    assert "Host name" in ssh.run("show hosts")
    ssh.close()
    assert face.start() == port
    telnet = connect(m4300, Backend.TELNET)
    assert "Host name" in telnet.run("show hosts")
    telnet.close()


def test_a_listener_cannot_be_started_twice(m4300: VirtualSwitch) -> None:
    assert m4300._telnet_face is not None
    with pytest.raises(RuntimeError, match="already started"):
        m4300._telnet_face.start()


def test_pinned_ports_and_a_failed_start_releases_what_it_bound() -> None:
    with VirtualSwitch("m4300-16x") as other:
        ssh_port, telnet_port = other.ssh_port, other.telnet_port
        clash = VirtualSwitch("m4300-16x", telnet_port=telnet_port)
        with pytest.raises(OSError, match="in use"):
            clash.start()
        assert clash.bound_endpoints == []
        # What was asked for is still asked for, and nothing else is.
        assert (clash.port, clash.http_port, clash.ssh_port) == (0, 0, 0)
        assert clash.telnet_port == telnet_port
    with clash:
        assert clash.telnet_port == telnet_port
    with VirtualSwitch("m4300-16x", ssh_port=ssh_port, telnet_port=telnet_port) as sw:
        assert (sw.ssh_port, sw.telnet_port) == (ssh_port, telnet_port)


def test_a_second_start_is_refused_and_disturbs_nothing(m4300: VirtualSwitch) -> None:
    session = connect(m4300, Backend.TELNET)
    session.connect()
    before = m4300.bound_endpoints
    with pytest.raises(RuntimeError, match="already started"):
        m4300.start()
    assert m4300.bound_endpoints == before
    assert "Host name" in session.run("show hosts")
    session.close()


def _listening_addresses() -> dict[int, str]:
    """Port -> address of this process's TCP listeners, as the kernel has them."""
    mine = set()
    for fd in Path("/proc/self/fd").iterdir():
        with contextlib.suppress(OSError):
            mine.add(str(fd.readlink()))
    out = {}
    for line in Path("/proc/self/net/tcp").read_text().splitlines()[1:]:
        _, local, _, state, *rest = line.split()
        if state == "0A" and f"socket:[{rest[5]}]" in mine:
            address, port = local.split(":")
            out[int(port, 16)] = socket.inet_ntoa(bytes.fromhex(address)[::-1])
    return out


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_the_listeners_bind_loopback_only(m4300: VirtualSwitch) -> None:
    listening = _listening_addresses()
    assert listening[m4300.ssh_port] == "127.0.0.1"
    assert listening[m4300.telnet_port] == "127.0.0.1"


# --- SSH specifics ----------------------------------------------------------


def test_without_paramiko_the_rest_of_the_switch_runs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setitem(sys.modules, "paramiko", None)
    with VirtualSwitch("m4300-16x") as sw:
        assert [r.levelname for r in caplog.records] == ["WARNING"]
        assert "[ssh]" in caplog.text
        assert [e[0] for e in sw.bound_endpoints] == ["SNMP", "HTTP", "TELNET"]
        with pytest.raises(MissingDependencyError, match=r"\[ssh\].*\[testing\]"):
            _ = sw.ssh_port
        session = connect(sw, Backend.TELNET)
        assert "Host name" in session.run("show hosts")
        session.close()
    assert sw.ssh_port == 0


@pytest.mark.parametrize("asked", [{"ssh": True}, {"ssh_port": 16022}])
def test_without_paramiko_ssh_on_request_is_an_error(
    monkeypatch: pytest.MonkeyPatch, asked: dict[str, Any]
) -> None:
    monkeypatch.setitem(sys.modules, "paramiko", None)
    sw = VirtualSwitch("m4300-16x", **asked)
    with pytest.raises(MissingDependencyError, match=r"\[ssh\]"):
        sw.start()
    assert sw.bound_endpoints == []


def test_a_paramiko_without_the_old_algorithms_cannot_be_a_gsm7252ps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """paramiko 5 removed them, and then failed on every connection."""
    import paramiko

    known = dict(paramiko.Transport._kex_info)
    del known["diffie-hellman-group14-sha1"]
    monkeypatch.setattr(paramiko.Transport, "_kex_info", known)
    monkeypatch.setattr(paramiko.Transport, "_preferred_kex", tuple(known))
    with pytest.raises(MissingDependencyError, match="paramiko<5"):
        VirtualSwitch("gsm7252ps", ssh=True).start()
    with VirtualSwitch("m4300-16x", ssh=True) as sw:
        assert sw.ssh_port


def test_paramiko_is_not_missed_where_it_is_not_needed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setitem(sys.modules, "paramiko", None)
    with VirtualSwitch("m4300-16x", ssh=False) as without:
        assert without.ssh_port == 0
        assert without.telnet_port
    with VirtualSwitch("gsm7228ps", ssh=True) as s3300:
        assert s3300.ssh_port == 0
        assert s3300.telnet_port
    assert caplog.records == []


def test_ssh_port_and_no_ssh_exclude_each_other() -> None:
    with pytest.raises(ValueError, match="ssh_port"):
        VirtualSwitch("m4300-16x", ssh_port=16022, ssh=False)


def test_ssh_shows_what_is_typed_and_takes_a_backspace(m4300: VirtualSwitch) -> None:
    import paramiko

    transport = paramiko.Transport((m4300.host, m4300.ssh_port))
    transport.start_client(timeout=10)
    transport.auth_password("admin", "password")
    channel = transport.open_session(timeout=10)
    channel.settimeout(10)
    channel.get_pty()
    channel.invoke_shell()

    def until(expected: bytes) -> None:
        seen = b""
        while not seen.endswith(expected):
            data = channel.recv(4096)
            assert data, seen
            seen += data

    until(b">")
    for typed, shown in (
        (b"\x7f", b""),  # nothing to erase
        (b"e", b"e"),
        (b"x", b"x"),
        (b"\x7f", b"\b \b"),
        (b"nable", b"nable"),
        (b"\r", b"#"),
    ):
        channel.sendall(typed)
        until(shown)
    transport.close()


def test_importing_the_server_does_not_import_paramiko() -> None:
    code = (
        "import sys, netgear_switch.virtual.server; sys.exit('paramiko' in sys.modules)"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_the_host_key_is_new_at_each_start() -> None:
    import paramiko

    def key() -> Any:
        with VirtualSwitch("m4300-16x") as sw:
            transport = paramiko.Transport((sw.host, sw.ssh_port))
            transport.start_client(timeout=10)
            try:
                return transport.get_remote_server_key().get_base64()
            finally:
                transport.close()

    assert key() != key()


def test_gsm7252ps_offers_only_the_legacy_algorithms() -> None:
    """transport/cli/ssh.py: this firmware has one key exchange and an ssh-rsa
    (SHA-1) host key, so a client without them must fail to connect."""
    import paramiko

    with VirtualSwitch("gsm7252ps") as sw:
        modern = paramiko.Transport((sw.host, sw.ssh_port))
        options = modern.get_security_options()
        options.kex = [k for k in options.kex if not k.endswith("-sha1")]
        with pytest.raises(paramiko.SSHException):
            modern.start_client(timeout=10)
        modern.close()
        session = connect(sw, Backend.SSH)
        session.connect()
        assert session._transport.host_key_type == "ssh-rsa"
        session.close()


def test_ssh_serves_only_one_shell_per_connection(m4300: VirtualSwitch) -> None:
    import paramiko

    transport = paramiko.Transport((m4300.host, m4300.ssh_port))
    transport.start_client(timeout=10)
    transport.auth_password("admin", "password")
    transport.open_session(timeout=10)
    with pytest.raises(paramiko.ChannelException):
        transport.open_session(timeout=10)
    transport.close()


def test_a_client_that_is_not_ssh_harms_nothing(m4300: VirtualSwitch) -> None:
    with socket.create_connection((m4300.host, m4300.ssh_port), timeout=10) as conn:
        conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
        while conn.recv(4096):
            pass
    session = connect(m4300, Backend.SSH)
    assert "Host name" in session.run("show hosts")
    session.close()


# --- telnet specifics -------------------------------------------------------


def test_telnet_refuses_every_option(m4300: VirtualSwitch) -> None:
    with raw_telnet(m4300) as conn:
        read_until(conn, b"User:")
        # DO ECHO, WILL NAWS, a NAWS subnegotiation, NOP; then the user name with
        # its last command split over two packets.
        conn.sendall(
            b"\xff\xfd\x01\xff\xfb\x1f\xff\xfa\x1f\x00\x50\x00\x18\xff\xf0\xff\xf1"
        )
        conn.sendall(b"ad\xff")
        conn.sendall(b"\xfd\x03min\r\x00")
        answer = read_until(conn, b"Password:")
        assert answer.replace(b"\r\nPassword:", b"") == (
            b"\xff\xfc\x01\xff\xfe\x1f\xff\xfc\x03"
        )
        conn.sendall(b"password\r\n")
        read_until(conn, b") >")


def test_telnetlib_can_use_the_listener(m4300: VirtualSwitch) -> None:
    """An implementation of telnet that is not this project's own."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        telnetlib = pytest.importorskip("telnetlib", reason="removed in Python 3.13")
    with telnetlib.Telnet(m4300.host, m4300.telnet_port, timeout=10) as conn:
        assert conn.read_until(b"User:", 10).endswith(b"User:")
        conn.write(b"admin\r\n")
        assert conn.read_until(b"Password:", 10).endswith(b"Password:")
        conn.write(b"password\r\n")
        assert conn.read_until(b") >", 10).endswith(b") >")
        conn.write(b"show hosts\r\n")
        assert b"sw-netgear-m4300-16x-poe-s2" in conn.read_until(b") >", 10)


def test_telnet_stream_escapes_and_unescapes_a_data_byte_255() -> None:
    left, right = socket.socketpair()
    with left, right:
        TelnetStream(left).send(b"a\xffb\x00\x11c")
        assert right.recv(100) == b"a\xff\xffb\x00\x11c"
        left.sendall(b"a\xff\xffb\x00\x11c")
        assert TelnetStream(right).recv() == b"a\xffbc"


def _stream_of(*chunks: bytes) -> tuple[bytes, bytes]:
    """What a TelnetStream makes of chunks that arrive one ``recv`` each: the data,
    and what it sent back."""

    class Conn:
        def __init__(self) -> None:
            self.sent = b""
            self.left = list(chunks)

        def gettimeout(self) -> None:
            return None

        def settimeout(self, _timeout: object) -> None:
            pass

        def recv(self, _n: int) -> bytes:
            return self.left.pop(0) if self.left else b""

        def sendall(self, data: bytes) -> None:
            self.sent += data

    conn = Conn()
    stream = TelnetStream(conn)  # type: ignore[arg-type]
    out = b""
    while data := stream.recv():
        out += data
    return out, conn.sent


@pytest.mark.parametrize(
    ("raw", "data", "sent"),
    [
        (b"ad\xff\xfd\x03min", b"admin", b"\xff\xfc\x03"),
        (b"a\xff\xffb", b"a\xffb", b""),
        (b"x\xff\xfa\x1f\x00\x50\xff\xf0y", b"xy", b""),
        # RFC 855: a 255 inside a subnegotiation is doubled, so the first FF F0
        # here is data and only the second ends it.
        (b"x\xff\xfa\x1f\xff\xff\xf0A\xff\xf0y", b"xy", b""),
    ],
)
def test_telnet_commands_split_anywhere(raw: bytes, data: bytes, sent: bytes) -> None:
    for cut in range(1, len(raw)):
        assert _stream_of(raw[:cut], raw[cut:]) == (data, sent), cut
    assert _stream_of(*(bytes((b,)) for b in raw)) == (data, sent)


def test_the_client_names_what_it_got_instead_of_a_login_prompt() -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:

        def answer() -> None:
            conn, _ = server.accept()
            with conn:
                conn.sendall(b"Too many sessions\r\n")

        thread = threading.Thread(target=answer)
        thread.start()
        transport = TelnetCliTransport(
            "127.0.0.1",
            "admin",
            "password",
            cli_spec(get_model("m4300-16x")),
            port=server.getsockname()[1],
            timeout=10,
        )
        with pytest.raises(CliTransportError, match="Too many sessions"):
            transport.connect()
        thread.join(10)


# --- line framing -----------------------------------------------------------


def test_lines_and_keys() -> None:
    chunks = iter(
        [b"one\r", b"\ntwo\rthree\nwrite memory\ry\rnext\r\n", b"\r\nun", b""]
    )
    reader = ByteReader(lambda: next(chunks))
    assert [reader.line() for _ in range(4)] == ["one", "two", "three", "write memory"]
    assert reader.key() == "y"
    assert reader.line() == "next"
    assert reader.line() == ""
    assert reader.line() is None  # "un" was never finished


def test_model_without_a_cli_has_no_session() -> None:
    with pytest.raises(UnsupportedCapabilityError):
        VirtualSwitch("gs305ep").cli_session()


def test_a_web_write_is_visible_to_a_running_snmp_agent(m4300: VirtualSwitch) -> None:
    model = get_model("m4300-16x")
    base = f"{m4300.host}:{m4300.http_port}"
    http = HttpClient(base, "password", http_spec(model))
    try:
        HttpWriter(http, model).set_port_enabled(1, False, force=True)
    finally:
        http.close()
    client = PysnmpClient(m4300.host, "public", port=m4300.port)
    (row,) = asyncio.run(client.get([f"{oids.IF_ADMIN_STATUS}.1"]))
    assert row.value == 2


def test_an_nsdp_request_waits_for_the_other_faces() -> None:
    """A web and an NSDP write share the state as a CLI and an SNMP write do."""
    request = NSDPPacket(
        op=Op.READ_REQUEST,
        client_mac=bytes(6),
        server_mac=bytes(6),
        sequence=1,
        tlvs=[TLVEntry(Tag.MODEL, b"")],
    )
    with (
        VirtualSwitch("gs110emx") as sw,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn,
    ):
        conn.settimeout(0.5)
        with sw._state_lock:
            conn.sendto(request.encode(), (sw.host, sw.port))
            with pytest.raises(TimeoutError):
                conn.recv(4096)
        conn.settimeout(10)
        assert NSDPPacket.decode(conn.recv(4096)).op == Op.READ_RESPONSE
