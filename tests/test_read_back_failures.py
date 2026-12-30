"""Every write that was sent, but could not be read back, says so.

The read's own error -- a timeout, a lost session, a page that is not understood --
looks as if nothing had been sent, and so does that of a lost reply. So this drives
every public method of every writer class directly, sync and async, against the
virtual switch, and cuts the switch's answers off from a given write on. The cases
come from the writer classes and the capability table: a new write is tested as soon
as it exists, and one that never reads anything back has to be named in
``_NOT_READ_BACK``.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from netgear_switch.capabilities import WRITE_OPERATIONS, Support, support
from netgear_switch.cli_write import CliWriter, deploy_certificate_scp
from netgear_switch.errors import (
    CliCommandError,
    HttpError,
    HttpUnexpectedPageError,
    WriteVerificationError,
)
from netgear_switch.http_write import AsyncHttpWriter, HttpWriter
from netgear_switch.models import PortSpeed, VlanMode
from netgear_switch.nsdp_write import AsyncNsdpWriter, NsdpWriter
from netgear_switch.protocols.http.endpoints import http_spec
from netgear_switch.protocols.nsdp.client import NsdpError, NsdpNoReplyError
from netgear_switch.protocols.snmp.client import SnmpError, SnmpNoReplyError
from netgear_switch.registry import Backend, get_model
from netgear_switch.snmp_write import AsyncSnmpWriter, PoeCycleTimeouts, SnmpWriter
from netgear_switch.transport.cli.session import CliTimeoutError, CliTransportError
from netgear_switch.transport.http.client import HttpClient
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
from netgear_switch.transport.sync.snmp_netsnmp_cli import NetsnmpCliClient
from netgear_switch.virtual.server import VirtualSwitch
from netgear_switch.virtual.state import SyslogCollectorSim

if TYPE_CHECKING:
    from collections.abc import Callable

    from netgear_switch.virtual.state import VirtualSwitchState

_MODELS = (
    "gsm7252ps",
    "gsm7228ps",
    "m4300-24x",
    "m4300-16x",
    "gs110emx",
    "gs305ep",
    "gs105pe",
    "gs728tpp",
)
_WRITERS: dict[str, tuple[type, ...]] = {
    "http": (HttpWriter, AsyncHttpWriter),
    "snmp": (SnmpWriter, AsyncSnmpWriter),
    "nsdp": (NsdpWriter, AsyncNsdpWriter),
    "cli": (CliWriter,),
}
_BACKENDS = {
    "http": (Backend.HTTP,),
    "snmp": (Backend.SNMP,),
    "nsdp": (Backend.NSDP,),
    "cli": (Backend.SSH, Backend.TELNET),
}
_FAULTS: dict[str, Exception] = {
    "http": HttpError("the link is gone"),
    "snmp": SnmpError("the link is gone"),
    "nsdp": NsdpError("the link is gone"),
    "cli": CliTransportError("the link is gone"),
}
#: What each transport raises when a write got no answer.
_NO_REPLY: dict[str, Exception] = {
    "http": HttpError("no answer came", unknown_because="timed out"),
    "snmp": SnmpNoReplyError("no answer came"),
    "nsdp": NsdpNoReplyError("no answer came"),
    "cli": CliTimeoutError("no answer came"),
}

#: Built for the sync writer only. The async one refuses each by name.
_SYNC_ONLY = {
    ("http", "set_hostname"),
    ("http", "remove_syslog_collector"),
    ("nsdp", "set_hostname"),
}

#: Writes that the capability table calls supported, but that fail before anything
#: is sent: there is no write here to lose sight of. They are defects of their own.
#: The FASTPATH pages have no such PVID form as the Plus page, and the async writer
#: takes the GS110EMX's port page for a FASTPATH one.
_NEVER_SENT = {
    *(
        ("http", key, "set_pvid", use_async)
        for key in ("gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x")
        for use_async in (False, True)
    ),
    ("http", "gs110emx", "set_port_enabled", True),
}

#: Writes with nothing to read back: a PoE reset or a certificate shows on no page
#: that is known, and ``reboot`` always raises or ends the session.
_NOT_READ_BACK = {
    *(
        ("http", model, op)
        for model in ("gsm7252ps", "gsm7228ps", "m4300-16x", "gs305ep")
        for op in ("cycle_poe", "clear_poe_fault")
    ),
    ("http", "gsm7228ps", "upload_certificate"),
    ("http", "gs728tpp", "upload_certificate"),
}
_CERT = "-----BEGIN CERTIFICATE-----\nnone\n-----END CERTIFICATE-----\n"
_BUSY = "<html><body>busy</body></html>"
_QUICK = PoeCycleTimeouts(off_timeout=1, on_timeout=1, poll_interval=0.01)
_TIMED = {"cycle_poe", "clear_poe_fault"}


def _a_vlan(state: VirtualSwitchState) -> int:
    """The last VLAN that a person made: the S3300 has one of its own, 4089."""
    return max(vlan for vlan in state.vlans if vlan != 4089)


def _powered(state: VirtualSwitchState) -> int:
    """A port that powers something: a power cycle waits for it to do so again."""
    return next((port for port, poe in state.poe.items() if poe.power_mw), 2)


def _collector(state: VirtualSwitchState) -> str:
    if not state.syslog.collectors:
        state.syslog.collectors.append(SyslogCollectorSim("10.1.5.1", 514, 6))
    return state.syslog.collectors[0].host


@functools.cache
def _key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


#: How to call each write, and what its error has to name.
_CALLS: dict[
    str, Callable[[VirtualSwitchState], tuple[tuple[Any, ...], tuple[str, ...]]]
] = {
    "set_port_enabled": lambda _: ((2, False), ("port 2", "False")),
    "set_port_description": lambda _: ((2, "label"), ("port 2", "'label'")),
    "set_port_speed": lambda _: ((2, PortSpeed.auto()), ("port 2", "auto")),
    "set_flow_control": lambda _: ((2, True), ("port 2", "flow control", "True")),
    "set_poe": lambda _: ((2, False), ("PoE", "port 2", "False")),
    "cycle_poe": lambda s: ((_powered(s),), ("PoE", f"port {_powered(s)}")),
    "clear_poe_fault": lambda s: ((_powered(s),), ("PoE", f"port {_powered(s)}")),
    "set_pvid": lambda _: ((2, 1), ("PVID", "port 2", "1")),
    "set_vlan_membership": lambda s: (
        (_a_vlan(s), 2, VlanMode.TAGGED),
        (f"VLAN {_a_vlan(s)}", "port 2", "tagged"),
    ),
    "create_vlan": lambda _: ((4008, "label"), ("creat", "VLAN 4008")),
    "delete_vlan": lambda s: ((_a_vlan(s),), ("delet", f"VLAN {_a_vlan(s)}")),
    "set_mgmt_ip": lambda _: (
        ("10.99.0.2", "255.255.255.0", "10.99.0.1"),
        ("management IP", "10.99.0.2", "255.255.255.0", "10.99.0.1"),
    ),
    "set_hostname": lambda _: (("label",), ("host name", "'label'")),
    "set_syslog_enabled": lambda _: ((False,), ("remote logging", "False")),
    "add_syslog_collector": lambda _: (("192.0.2.1",), ("add", "192.0.2.1")),
    "remove_syslog_collector": lambda s: ((_collector(s),), ("remov", _collector(s))),
    "upload_certificate": lambda _: ((_CERT, _key()), ("certificate",)),
}
#: Public, but not a write that this file can follow; each is tested elsewhere.
_NOT_DRIVEN = {"reboot"}

#: A write that the facades still refuse, for want of a live run, is driven too.
_BUILT = {Support.SUPPORTED, Support.UNVERIFIED}

_CASES = [
    (family, model, op.name)
    for family, backends in _BACKENDS.items()
    for model in _MODELS
    for op in WRITE_OPERATIONS
    if op.name in _CALLS
    and any(
        b in get_model(model).backends and support(model, b, op).support in _BUILT
        for b in backends
    )
    and not (family == "cli" and op.name == "upload_certificate")
]


def _is_write(name: str, args: tuple[Any, ...]) -> bool:
    if name == "post_form":
        # Two POSTs only choose which VLAN the page shows.
        form = args[1]
        return form.get("submt") != "0" and not (
            "VLAN_ID" in form and "hiddenMem" not in form
        )
    if name == "run":
        return not str(args[0]).startswith(
            ("show ", "configure", "interface ", "vlan database", "exit")
        )
    return name in {"post_xml", "post_multipart", "set", "set_many", "write"}


def _is_read(name: str, args: tuple[Any, ...]) -> bool:
    if name == "post_form":
        return not _is_write(name, args)
    if name == "run":
        return str(args[0]).startswith("show ")
    return name in {"get_page", "get", "walk", "read"}


#: What a write raises that a test refuses for good.
_LOST = HttpError("refused for good")


def _once(args: tuple[Any, ...]) -> bool:
    """Whether the real clients never send this write twice."""
    varbinds = args[0] if isinstance(args[0], list) else [args[0]]
    return any(getattr(varbind, "once", False) for varbind in varbinds)


class _Link:
    """A client or session that notes the writes, and can fail.

    ``reads_fail_after`` writes, every read raises ``fault``. Write number
    ``refused`` raises it too, or gets the answer ``refusal``. Number ``reply_lost``
    is done, and then raises it. ``page`` is what a failing read gives instead.

    From write number ``refused_from`` on, every one raises ``refusing``. ``fail_once``
    is ``(writes, reads)``: that many reads after that many writes, one read raises
    ``fault``. ``repeated`` is a write that is sent twice, as by a client that got no
    reply to the first; the second answer counts."""

    def __init__(
        self,
        real: Any,
        *,
        fault: BaseException | None = None,
        reads_fail_after: int | None = None,
        refused: int | None = None,
        refusal: str | None = None,
        reply_lost: int | None = None,
        page: str | None = None,
        refused_from: int | None = None,
        refusing: BaseException = _LOST,
        fail_once: tuple[int, int] | None = None,
        repeated: int | None = None,
    ) -> None:
        self._refused_from, self._fail_once = refused_from, fail_once
        self._repeated, self._refusing = repeated, refusing
        self._real, self._fault = real, fault
        self._after, self._refused, self._refusal = reads_fail_after, refused, refusal
        self._reply_lost, self._page = reply_lost, page
        #: "write" or "read", in the order they were asked for.
        self.log: list[str] = []

    @property
    def writes(self) -> int:
        return self.log.count("write")

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._real, name)

        def call(*args: Any, **kwargs: Any) -> Any:
            if _is_write(name, args):
                self.log.append("write")
                if self.writes == self._refused:
                    if self._refusal is not None:
                        return self._refusal
                    assert self._fault is not None
                    raise self._fault
                if self._refused_from and self.writes >= self._refused_from:
                    raise self._refusing
                if self.writes == self._repeated and not _once(args):
                    method(*args, **kwargs)
                if self.writes == self._reply_lost:
                    method(*args, **kwargs)
                    assert self._fault is not None
                    raise self._fault
            elif _is_read(name, args):
                self.log.append("read")
                last = "".join(event[0] for event in self.log).rpartition("w")[2]
                if (self.writes, len(last)) == self._fail_once:
                    self._fail_once = None
                    assert self._fault is not None
                    raise self._fault
                if self._after is not None and self.writes >= self._after:
                    if self._page is not None:
                        return self._page
                    assert self._fault is not None
                    raise self._fault
            return method(*args, **kwargs)

        return call


class _Awaited:
    """The same link, for the async writers: they only need awaitables."""

    def __init__(self, link: _Link) -> None:
        self._link = link

    def __getattr__(self, name: str) -> Any:
        method = getattr(self._link, name)

        async def call(*args: Any, **kwargs: Any) -> Any:
            return method(*args, **kwargs)

        return call


def _drive(
    family: str,
    key: str,
    op: str,
    use_async: bool,
    watch: Callable[[_Link], None] = lambda _link: None,
    prepare: Callable[[VirtualSwitchState], None] = lambda _state: None,
    **faults: Any,
) -> _Link:
    """Call ``op`` on a new virtual switch; the link says what went over it."""
    model = get_model(key)
    sw = VirtualSwitch(model=key, ssh=False)
    args, _ = _CALLS[op](sw.state)
    prepare(sw.state)
    kwargs: dict[str, Any] = {"timeouts": _QUICK} if op in _TIMED else {}
    if family == "cli" and op == "set_poe":
        kwargs["timeouts"] = _QUICK
    writer_class = _WRITERS[family][use_async]
    if family == "cli":
        link = _Link(sw.cli_session(), **faults)
        watch(link)
        getattr(writer_class(link, model), op)(*args, force=True, **kwargs)
        return link
    with sw:
        real: Any
        if family == "http":
            real = HttpClient(
                f"127.0.0.1:{sw.http_port}", sw.http_password, http_spec(model)
            )
        elif family == "snmp":
            real = NetsnmpCliClient(f"{sw.host}:{sw.port}", sw.community)
        else:
            real = UdpNsdpClient(sw.host, client_port=0, server_port=sw.port)
            kwargs_writer = {"password": sw.nsdp_password}
        link = _Link(real, **faults)
        watch(link)
        writer = writer_class(
            _Awaited(link) if use_async else link,
            model,
            **(kwargs_writer if family == "nsdp" else {}),
        )
        try:
            result = getattr(writer, op)(*args, force=True, **kwargs)
            if use_async:
                asyncio.run(_wait(result))
        finally:
            if family == "http":
                real.close()
        return link


async def _wait(awaitable: Any) -> None:
    await awaitable


_cases = pytest.mark.parametrize(
    ("family", "key", "op", "use_async"),
    [
        pytest.param(*case, use_async, id="-".join((*case, "async" * use_async)))
        for case in _CASES
        for use_async in range(len(_WRITERS[case[0]]))
        if not (use_async and (case[0], case[2]) in _SYNC_ONLY)
        and (*case, bool(use_async)) not in _NEVER_SENT
    ],
)


@_cases
def test_a_write_that_cannot_be_read_back_says_it_was_sent(
    family: str, key: str, op: str, use_async: bool
) -> None:
    log = _drive(family, key, op, use_async).log
    writes = log.count("write")
    assert writes
    verified = log[-1] == "read"
    assert verified is ((family, key, op) not in _NOT_READ_BACK)
    # After which writes does it read? After the last one, or it is not verified.
    read_after = {
        log[:i].count("write")
        for i, event in enumerate(log)
        if event == "read" and "write" in log[:i]
    }
    _, names = _CALLS[op](VirtualSwitch(model=key).state)
    for sent in sorted(read_after):
        for fault in (_FAULTS[family], ValueError("not understood")):
            with pytest.raises(WriteVerificationError) as caught:
                _drive(family, key, op, use_async, fault=fault, reads_fail_after=sent)
            text = str(caught.value)
            assert "was sent, but could not be read back" in text
            assert "whether it took effect is unknown" in text
            assert str(fault) in text
            assert fault in _causes(caught.value)
            for name in names:
                assert name in text
        if family == "http":
            with pytest.raises(WriteVerificationError, match="not be read back") as odd:
                _drive(family, key, op, use_async, page=_BUSY, reads_fail_after=sent)
            assert any(isinstance(c, HttpError) for c in _causes(odd.value))


def _causes(error: BaseException) -> list[BaseException]:
    causes = []
    while error.__cause__ is not None:
        error = error.__cause__
        causes.append(error)
    return causes


@_cases
def test_a_write_whose_reply_is_lost_says_it_was_sent(
    family: str, key: str, op: str, use_async: bool
) -> None:
    fault = _NO_REPLY[family]
    _, names = _CALLS[op](VirtualSwitch(model=key).state)
    for number in range(1, _drive(family, key, op, use_async).writes + 1):
        with pytest.raises(WriteVerificationError) as caught:
            _drive(family, key, op, use_async, fault=fault, reply_lost=number)
        text = str(caught.value)
        assert "was sent" in text
        assert "but no usable answer came, so whether it took effect is unknown" in text
        assert "no answer came" in text
        assert fault in _causes(caught.value)
        for name in names:
            assert name in text


@_cases
def test_a_write_that_was_refused_is_not_called_sent(
    family: str, key: str, op: str, use_async: bool
) -> None:
    """The first write is refused: nothing went out. A later one: the error names
    what went out before it."""
    writes = _drive(family, key, op, use_async).writes
    fault = _FAULTS[family]
    faults: dict[str, Any] = {"fault": fault}
    if family == "cli":
        fault, faults = CliCommandError("CLI rejected"), {"refusal": "% Invalid input"}
    with pytest.raises(type(fault), match=str(fault)) as caught:
        _drive(family, key, op, use_async, refused=1, **faults)
    assert "was sent" not in str(caught.value)
    _, names = _CALLS[op](VirtualSwitch(model=key).state)
    for number in range(2, writes + 1):
        with pytest.raises(WriteVerificationError) as partial:
            _drive(family, key, op, use_async, refused=number, **faults)
        text = str(partial.value)
        assert "was sent only in part" in text
        assert str(fault) in text
        assert any(isinstance(c, type(fault)) for c in _causes(partial.value))
        assert "sent, and not undone: " in text
        for name in names:
            assert name in text


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize(
    ("key", "op"), [(key, op) for family, key, op in _CASES if family == "snmp"]
)
def test_a_repeated_snmp_write_does_no_harm(key: str, op: str, use_async: bool) -> None:
    """The clients send a SET again if no reply came. Each has to stand that, or be
    marked as one that is never repeated."""
    for number in range(1, _drive("snmp", key, op, use_async).writes + 1):
        _drive("snmp", key, op, use_async, repeated=number)


@pytest.mark.parametrize("case", sorted(_NEVER_SENT))
def test_a_write_that_fails_before_it_is_sent(
    case: tuple[str, str, str, bool],
) -> None:
    """If this fails, the write works now: take it out of ``_NEVER_SENT``."""
    sent: list[_Link] = []
    with pytest.raises(HttpUnexpectedPageError):
        _drive(*case, watch=sent.append)
    assert sent[0].writes == 0


def test_the_web_writes_of_vlan_rows_are_driven() -> None:
    """Whether the facades refuse them for now or not."""
    for model in ("gsm7252ps", "gsm7228ps", "gs110emx"):
        for op in ("create_vlan", "delete_vlan"):
            assert ("http", model, op) in _CASES


def test_every_public_method_of_every_writer_is_driven() -> None:
    for classes in _WRITERS.values():
        for writer in classes:
            public = {
                name
                for name, _ in inspect.getmembers(writer, inspect.isfunction)
                if not name.startswith("_")
            }
            assert public <= set(_CALLS) | _NOT_DRIVEN, writer


@pytest.mark.parametrize("failing", range(1, 6))
def test_a_certificate_deployment_that_stops_says_what_was_done(failing: int) -> None:
    done: list[str] = []

    class Session:
        def _step(self, command: str) -> str:
            if len(done) + 1 == failing:
                raise CliTransportError("the link is gone")
            done.append(command)
            return ""

        def run(self, command: str) -> str:
            return self._step(command)

        def run_scp_copy(self, command: str, scp_password: str) -> str:
            assert scp_password == "secret"
            return self._step(command)

        def run_write_memory(self, command: str, *, prestuff: bool) -> str:
            return self._step(command)

    with pytest.raises(WriteVerificationError, match=r"was sent.*unknown") as caught:
        deploy_certificate_scp(
            Session(),  # type: ignore[arg-type]
            scp_source="user@host",
            scp_password="secret",
            remote_dir="/pem",
            base="switch",
            chain=True,
            writemem_stuff=False,
        )
    text = str(caught.value)
    assert "the link is gone" in text
    assert "secret" not in text
    for command in done:
        assert command in text


class _DiesOnExit:
    """Loses the connection when it leaves the config mode, and logs in again."""

    def __init__(self, sw: VirtualSwitch, *, comes_back: bool = True) -> None:
        self._sw, self._real, self._comes_back = sw, sw.cli_session(), comes_back
        self._dead = False

    def run(self, command: str) -> str:
        if command == "exit":
            self._real, self._dead = self._sw.cli_session(), not self._comes_back
            raise CliTransportError("the link is gone")
        if self._dead:
            raise CliTransportError("no new session")
        return self._real.run(command)


_CLI_OPS = pytest.mark.parametrize(
    "op", [op for family, key, op in _CASES if (family, key) == ("cli", "m4300-16x")]
)


@_CLI_OPS
def test_a_connection_lost_on_exit_does_not_fail_an_applied_write(
    op: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Every CLI write leaves the config mode after its last command. The switch has
    applied that by then, and the read-back, in a new session, shows it."""
    sw = VirtualSwitch(model="m4300-16x")
    writer = CliWriter(_DiesOnExit(sw), get_model("m4300-16x"))  # type: ignore[arg-type]
    timed = {"timeouts": _QUICK} if op in _TIMED else {}
    getattr(writer, op)(*_CALLS[op](sw.state)[0], force=True, **timed)
    assert "m4300-16x: leaving the config mode failed" in caplog.text
    assert "the link is gone" in caplog.text


@_CLI_OPS
def test_a_connection_lost_on_exit_for_good_says_it_was_sent(op: str) -> None:
    sw = VirtualSwitch(model="m4300-16x")
    session = _DiesOnExit(sw, comes_back=False)
    writer = CliWriter(session, get_model("m4300-16x"))  # type: ignore[arg-type]
    timed = {"timeouts": _QUICK} if op in _TIMED else {}
    with pytest.raises(WriteVerificationError, match=r"was sent.*unknown.*no new sess"):
        getattr(writer, op)(*_CALLS[op](sw.state)[0], force=True, **timed)


def test_a_refusal_is_not_hidden_by_a_connection_lost_on_exit() -> None:
    class Session(_DiesOnExit):
        def run(self, command: str) -> str:
            if command.startswith("hostname"):
                return "% Invalid input detected at '^' marker."
            return super().run(command)

    session = Session(VirtualSwitch(model="m4300-24x"))
    writer = CliWriter(session, get_model("m4300-24x"))  # type: ignore[arg-type]
    with pytest.raises(CliCommandError, match="Invalid input"):
        writer.set_hostname("label")


# --- a power cycle must not leave the port without power --------------------

_CYCLES = pytest.mark.parametrize(
    ("family", "key", "op", "use_async"),
    [
        (family, key, op, use_async)
        for family, key in (("http", "gs728tpp"), ("snmp", "gsm7252ps"))
        for op in ("cycle_poe", "clear_poe_fault")
        for use_async in (False, True)
    ],
)


def _cycle(
    monkeypatch: pytest.MonkeyPatch,
    *case: Any,
    raises: type[BaseException] = WriteVerificationError,
    **faults: Any,
) -> tuple[str, bool]:
    """The error of a failing power cycle, and whether the port then has PoE on."""
    made: list[VirtualSwitch] = []
    port = _powered(VirtualSwitch(case[1]).state)

    class Switch(VirtualSwitch):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            made.append(self)

    monkeypatch.setitem(globals(), "VirtualSwitch", Switch)
    with pytest.raises(raises) as caught:
        _drive(*case, **faults)
    return str(caught.value), made[0].state.poe[port].admin


@_CYCLES
@pytest.mark.parametrize("how", ["reads_fail_after", "reply_lost"])
def test_a_power_cycle_that_fails_while_off_switches_poe_on_again(
    family: str,
    key: str,
    op: str,
    use_async: bool,
    how: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fault = (_NO_REPLY if how == "reply_lost" else _FAULTS)[family]
    text, on = _cycle(monkeypatch, family, key, op, use_async, fault=fault, **{how: 1})
    assert on
    assert "was then switched on again" in text


@_CYCLES
def test_a_power_cycle_that_cannot_switch_poe_on_again_warns(
    family: str,
    key: str,
    op: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text, on = _cycle(monkeypatch, family, key, op, use_async, refused_from=2)
    assert not on
    assert "MAY NOT BE ON, as it was before" in text


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("op", ["cycle_poe", "clear_poe_fault"])
def test_a_link_that_never_drops_does_not_leave_the_port_off(
    op: str, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E.g. a device with a power supply of its own."""
    writer = _WRITERS["snmp"][use_async]

    def up(_self: Any, _port: int) -> bool:
        return True

    async def async_up(_self: Any, _port: int) -> bool:
        return True

    monkeypatch.setattr(writer, "_port_up", async_up if use_async else up)
    text, on = _cycle(monkeypatch, "snmp", "gsm7252ps", op, use_async)
    assert on
    assert "did not turn off within 1s. PoE on port" in text
    assert "was then switched on again" in text


def _port_off(state: VirtualSwitchState) -> None:
    poe = state.poe[_powered(state)]
    poe.admin, poe.power_mw = False, 0


@pytest.mark.parametrize("use_async", [False, True])
@pytest.mark.parametrize("op", ["cycle_poe", "clear_poe_fault"])
def test_a_page_lost_before_poe_on_does_not_leave_the_port_off(
    op: str, use_async: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GS728TPP writer reads twice between its writes: "off" back, and the state
    before "on". Losing the second kept "on" from being sent."""
    fault = _FAULTS["http"]
    case = ("http", "gs728tpp", op, use_async)
    text, on = _cycle(monkeypatch, *case, fault=fault, fail_once=(1, 2))
    assert on
    assert "was then switched on again" in text
    assert str(fault) in text


@_CYCLES
@pytest.mark.parametrize(
    ("faults", "said"),
    [
        ({"fail_once": (1, 1)}, "was off before, and was left off"),
        ({"fail_once": (2, 1)}, "was then switched off again, as it was before"),
        ({"refused_from": 2}, "MAY NOT BE OFF, as it was before"),
    ],
)
def test_a_failed_cycle_of_a_port_that_was_off_leaves_it_off(
    family: str,
    key: str,
    op: str,
    use_async: bool,
    faults: dict[str, Any],
    said: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text, on = _cycle(
        monkeypatch,
        *(family, key, op, use_async),
        fault=_FAULTS[family],
        prepare=_port_off,
        **faults,
    )
    assert not on
    assert said in text


@_CYCLES
def test_a_cycle_that_succeeds_ends_with_poe_on(
    family: str, key: str, op: str, use_async: bool
) -> None:
    states: list[VirtualSwitchState] = []

    def prepare(state: VirtualSwitchState) -> None:
        _port_off(state)
        states.append(state)

    port = _powered(VirtualSwitch(key).state)
    _drive(family, key, op, use_async, prepare=prepare)
    assert states[0].poe[port].admin


@_CYCLES
@pytest.mark.parametrize("was_on", [True, False])
@pytest.mark.parametrize("writes", [1, 2])
def test_an_interrupted_cycle_restores_the_port(
    family: str,
    key: str,
    op: str,
    use_async: bool,
    was_on: bool,
    writes: int,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fault = asyncio.CancelledError() if use_async else KeyboardInterrupt()
    _, on = _cycle(
        monkeypatch,
        *(family, key, op, use_async),
        raises=type(fault),
        fault=fault,
        fail_once=(writes, 1),
        **({} if was_on else {"prepare": _port_off}),
    )
    assert on is was_on
    assert "MAY NOT BE" not in caplog.text


@_CYCLES
def test_an_interrupted_cycle_that_cannot_restore_the_port_warns(
    family: str,
    key: str,
    op: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fault = asyncio.CancelledError() if use_async else KeyboardInterrupt()
    _, on = _cycle(
        monkeypatch,
        *(family, key, op, use_async),
        raises=type(fault),
        fault=fault,
        fail_once=(1, 1),
        refused_from=2,
    )
    assert not on
    assert f"{key}: PoE on port" in caplog.text
    assert "MAY NOT BE ON, as it was before" in caplog.text
    assert "refused for good" in caplog.text


@_CYCLES
def test_an_interruption_of_the_restoring_is_logged_too(
    family: str,
    key: str,
    op: str,
    use_async: bool,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The first error may be anything; here a read-back failed."""
    fault = asyncio.CancelledError() if use_async else KeyboardInterrupt()
    _, on = _cycle(
        monkeypatch,
        *(family, key, op, use_async),
        raises=type(fault),
        fault=_FAULTS[family],
        fail_once=(1, 1),
        refused_from=2,
        refusing=fault,
    )
    assert not on
    assert f"{key}: PoE on port" in caplog.text
    assert "MAY NOT BE ON, as it was before" in caplog.text
