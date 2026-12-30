# src/netgear_switch/virtual/server.py
"""``VirtualSwitch``: a mock switch server binding protocol faces to a state.

Constructed from a model key, it seeds (or defaults) a ``VirtualSwitchState``
and, on ``start()``, binds whichever protocol faces the model's registry
entry supports: SNMP for managed switches, NSDP and/or HTTP for Plus
switches, and the FASTPATH CLI over SSH and/or telnet. Each supported backend
is bound in its own independent ``if`` block, so a ``{NSDP, HTTP}`` model binds
both an NSDP face (``self.port``) and an HTTP face (``self.http_port``)
concurrently.
"""

from __future__ import annotations

import contextlib
import logging
import threading
from typing import TYPE_CHECKING, TypeVar

from ..errors import MissingDependencyError, UnsupportedCapabilityError
from ..protocols.cli.commands import CLI_BACKENDS, cli_spec
from ..protocols.http.endpoints import http_spec
from ..registry import Backend, get_model
from .faces.cli import VirtualCliFace
from .faces.http import VirtualHttpFace
from .faces.mibview import StateMibView
from .faces.nsdp import VirtualNsdpFace
from .faces.snmp import VirtualSnmpFace
from .faces.ssh import VirtualSshFace
from .faces.telnet import VirtualTelnetFace
from .seed import (
    seed_gs105pe,
    seed_gs110emx,
    seed_gs305ep,
    seed_gs728tpp,
    seed_gsm7228ps,
    seed_gsm7252ps,
    seed_m4300_16x,
    seed_m4300_24x,
)
from .state import VirtualSwitchState

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import TextIO

    from .faces.cli_shell import CliListener

_LOG = logging.getLogger(__name__)

_ListenerT = TypeVar("_ListenerT", bound="CliListener")

# Model key -> hand-authored seed builder. Models without a seed here get a
# blank (but valid) VirtualSwitchState — every VirtualSwitchState field has a
# default, so construction never fails even for a model no one has seeded yet.
_SEEDS = {
    "gsm7252ps": seed_gsm7252ps,
    "gsm7228ps": seed_gsm7228ps,
    "gs110emx": seed_gs110emx,
    "gs305ep": seed_gs305ep,
    "gs105pe": seed_gs105pe,
    "m4300-24x": seed_m4300_24x,
    "m4300-16x": seed_m4300_16x,
    "gs728tpp": seed_gs728tpp,
}


def _build_state(model: str) -> VirtualSwitchState:
    seed = _SEEDS.get(model)
    return seed() if seed is not None else VirtualSwitchState(model_key=model)


class VirtualSwitch:
    """A virtual switch server: a seeded state plus its bound protocol faces.

    ``host`` defaults to loopback (``127.0.0.1``); pass another address (e.g.
    ``0.0.0.0`` to expose the mock to other hosts) to bind elsewhere. The
    ``port``/``http_port`` arguments pin the UDP (SNMP *or* NSDP) and HTTP
    listen ports respectively, and ``ssh_port``/``telnet_port`` those of the CLI;
    the default of ``0`` asks the OS for an ephemeral port, whose actual value is
    readable off ``self.port`` / ``self.http_port`` / ``self.ssh_port`` /
    ``self.telnet_port`` after ``start()``. A port attribute stays ``0`` for a
    face the model does not have.

    The CLI logins accept ``cli_username`` and ``cli_password``; the latter
    defaults to ``http_password``, because a switch has one admin account for
    both.

    The SSH listener of a model that has SSH needs paramiko, an optional extra.
    By default (``ssh=None``) it is bound if paramiko is installed; otherwise
    ``start()`` logs a warning, the rest of the switch runs, and reading
    ``ssh_port`` raises ``MissingDependencyError``. With ``ssh=True`` or an
    ``ssh_port`` it is ``start()`` that raises. ``ssh=False`` leaves it out.
    """

    def __init__(
        self,
        model: str,
        community: str = "public",
        http_password: str = "password",
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        http_port: int = 0,
        ssh_port: int = 0,
        telnet_port: int = 0,
        cli_username: str = "admin",
        cli_password: str | None = None,
        ssh: bool | None = None,
    ) -> None:
        self._model_info = get_model(model)  # raises UnknownModelError early
        self.model = model
        self.community = community
        self.http_password = http_password
        self.host = host
        self.state: VirtualSwitchState = _build_state(model)
        if CLI_BACKENDS & self._model_info.backends:
            self.state.mark_saved()
        self.nsdp_password = self.state.nsdp_password
        # Requested ports (0 = ephemeral); rewritten to the actually-bound
        # ports by ``start()``.
        self.port: int = port
        self.http_port: int = http_port
        if ssh_port and ssh is False:
            raise ValueError("ssh_port asks for the listener that ssh=False leaves out")
        self._ssh_port = ssh_port
        self._ssh_missing: MissingDependencyError | None = None
        self.telnet_port: int = telnet_port
        self.cli_username = cli_username
        self.cli_password = http_password if cli_password is None else cli_password
        self._ssh_wanted = True if ssh_port else ssh
        # Held by every face while it answers a request that may write: their
        # threads share the state.
        self._state_lock = threading.Lock()
        self._ssh_face: VirtualSshFace | None = None
        self._telnet_face: VirtualTelnetFace | None = None
        self._snmp_face: VirtualSnmpFace | None = None
        self._nsdp_face: VirtualNsdpFace | None = None
        self._http_face: VirtualHttpFace | None = None
        self._snmp_view: StateMibView | None = None

    def start(self) -> None:
        """Bind every protocol face this model's registry entry supports.

        If one of them fails, those already bound are stopped again and the
        requested ports are kept, so ``start()`` can be tried once more. Raises
        ``RuntimeError`` on a running switch, which runs on undisturbed."""
        if self.bound_endpoints:
            raise RuntimeError(f"mock switch {self.model!r} is already started")
        requested = (self.port, self.http_port, self._ssh_port, self.telnet_port)
        try:
            self._start_faces()
        except BaseException:
            self.stop()
            self.port, self.http_port, self._ssh_port, self.telnet_port = requested
            raise

    @property
    def ssh_port(self) -> int:
        """The SSH listener's TCP port: the bound one while the switch runs, 0 if
        it has none. Raises ``MissingDependencyError`` if the running switch would
        have one but for paramiko, which is not installed."""
        if self._ssh_missing is not None:
            raise MissingDependencyError(str(self._ssh_missing))
        return self._ssh_port

    def _start_faces(self) -> None:
        if Backend.SNMP in self._model_info.backends:
            view = StateMibView(self.state)
            face = VirtualSnmpFace(
                view,
                community=self.community,
                host=self.host,
                port=self.port,
                lock=self._state_lock,
            )
            self.port = face.start()
            self._snmp_face = face
            self._snmp_view = view
        if Backend.NSDP in self._model_info.backends:
            nsdp_face = VirtualNsdpFace(
                self.state, host=self.host, port=self.port, lock=self._state_lock
            )
            self.port = nsdp_face.start()
            self._nsdp_face = nsdp_face
        if Backend.HTTP in self._model_info.backends:
            http_face = VirtualHttpFace(
                self.state,
                http_spec(self._model_info),
                host=self.host,
                password=self.http_password,
                port=self.http_port,
                lock=self._state_lock,
                on_change=self._state_changed,
            )
            self.http_port = http_face.start()
            self._http_face = http_face
        if Backend.SSH in self._model_info.backends and self._ssh_wanted is not False:
            ssh_face = self._cli_listener(VirtualSshFace, self._ssh_port)
            try:
                self._ssh_port = ssh_face.start()
                self._ssh_face = ssh_face
            except MissingDependencyError as exc:
                if self._ssh_wanted:
                    raise
                self._ssh_missing = exc
                _LOG.warning("%s: no SSH listener: %s", self.model, exc)
        if Backend.TELNET in self._model_info.backends:
            telnet_face = self._cli_listener(VirtualTelnetFace, self.telnet_port)
            self.telnet_port = telnet_face.start()
            self._telnet_face = telnet_face
        if not self.bound_endpoints:
            raise UnsupportedCapabilityError(
                f"model {self.model!r} has no bindable protocol face"
            )

    def _cli_listener(self, face: type[_ListenerT], port: int) -> _ListenerT:
        return face(
            self.state,
            cli_spec(self._model_info),
            username=self.cli_username,
            password=self.cli_password,
            host=self.host,
            port=port,
            lock=self._state_lock,
            on_change=self._state_changed,
        )

    def _state_changed(self) -> None:
        """Let the running SNMP agent see what the web UI or a CLI session wrote."""
        if self._snmp_view is not None:
            self._snmp_view.rebuild()

    def log_event(self, time_text: str, message: str) -> None:
        """Log one more event on the running switch, as the real one does: the
        next row of the event ring is overwritten and the SNMP view rebuilt, so
        the very next request sees it. For tests of a read that overlaps a
        busy switch's own logging."""
        with self._state_lock:
            # Looked up under the lock: undoing a refused SET replaces the log.
            log = self.state.event_log
            if log is None or self._snmp_view is None:
                raise UnsupportedCapabilityError(
                    f"model {self.model!r} serves no event log on a running SNMP face"
                )
            log.append(time_text, message)
            self._snmp_view.rebuild()

    def cli_session(self) -> VirtualCliFace:
        """Return an in-process mock FASTPATH CLI session over this switch's state.

        It needs no socket, no login and no ``start()``: a ready ``CliSession``
        (see ``virtual.faces.cli``). For the same CLI over TCP, connect to
        ``ssh_port`` or ``telnet_port``. Raises ``UnsupportedCapabilityError``
        (via ``cli_spec``) for a model with no CLI backend.
        """
        return VirtualCliFace(self.state, cli_spec(self._model_info))

    def stop(self) -> None:
        """Stop every bound face. Safe to call if start() failed or never ran."""
        if self._snmp_face is not None:
            self._snmp_face.stop()
            self._snmp_face = None
        if self._nsdp_face is not None:
            self._nsdp_face.stop()
            self._nsdp_face = None
        if self._http_face is not None:
            self._http_face.stop()
            self._http_face = None
        if self._ssh_face is not None:
            self._ssh_face.stop()
            self._ssh_face = None
        if self._telnet_face is not None:
            self._telnet_face.stop()
            self._telnet_face = None
        self.port = 0
        self.http_port = 0
        self._ssh_port = 0
        self._ssh_missing = None
        self.telnet_port = 0

    @property
    def bound_endpoints(self) -> list[tuple[str, str, int]]:
        """The faces this switch has actually bound, as ``(protocol, l4, port)``.

        ``protocol`` is the upper-case backend name
        (``SNMP``/``NSDP``/``HTTP``/``SSH``/``TELNET``), ``l4`` the transport
        (``udp``/``tcp``), and ``port`` the actually-bound port. Empty until
        ``start()`` has run (and again after ``stop()``).
        """
        out: list[tuple[str, str, int]] = []
        if self._snmp_face is not None:
            out.append(("SNMP", "udp", self.port))
        if self._nsdp_face is not None:
            out.append(("NSDP", "udp", self.port))
        if self._http_face is not None:
            out.append(("HTTP", "tcp", self.http_port))
        if self._ssh_face is not None:
            out.append(("SSH", "tcp", self._ssh_port))
        if self._telnet_face is not None:
            out.append(("TELNET", "tcp", self.telnet_port))
        return out

    def __enter__(self) -> VirtualSwitch:
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()


def serve_forever(
    switches: Sequence[VirtualSwitch],
    *,
    out: TextIO,
    stop: threading.Event | None = None,
    ready: threading.Event | None = None,
) -> int:
    """Start ``switches``, print where each is reachable, and block until ``stop``.

    Each switch is ``start()``ed independently; a switch that cannot bind any
    face (``UnsupportedCapabilityError``) or otherwise fails to start is
    reported on ``out`` and skipped, so one bad model never takes the rest of
    the fleet down. For every switch that does come up, its model, host, bound
    port(s) (with transport), SNMP community, HTTP password and, if it has a CLI
    listener, CLI login are printed so an external tool knows exactly where and how
    to connect.

    Blocks on ``stop.wait()`` (a fresh ``Event`` is created if none is passed —
    in that case only a ``KeyboardInterrupt`` unblocks it) until signalled, then
    calls ``stop()`` on every switch it started, in reverse order, even on
    exception.
    Returns the number of switches successfully served (0 means nothing bound,
    and the function returns immediately without blocking).

    ``ready``, if given, is set once every switch has been started and its
    endpoints printed — a test hook so a caller can wait for "fully up" before
    connecting, without racing the startup prints.
    """
    if stop is None:
        stop = threading.Event()
    started: list[VirtualSwitch] = []
    try:
        for sw in switches:
            try:
                sw.start()
            except Exception as exc:  # one bad model must not sink the fleet
                print(f"error: cannot serve {sw.model!r}: {exc}", file=out)
                continue
            started.append(sw)
            _print_switch(sw, out)
        if ready is not None:
            ready.set()
        if not started:
            print("error: no switches could be served", file=out)
            return 0
        print(
            f"serving {len(started)} mock switch(es); press Ctrl-C to stop",
            file=out,
            flush=True,
        )
        # A bare Ctrl-C with no signal handler installed surfaces here.
        with contextlib.suppress(KeyboardInterrupt):
            stop.wait()
    finally:
        for sw in reversed(started):
            sw.stop()
    return len(started)


def _print_switch(sw: VirtualSwitch, out: TextIO) -> None:
    """Print one served switch's model, host, bound endpoints, and credentials."""
    print(f"[{sw.model}] host={sw.host}", file=out)
    for protocol, l4, port in sw.bound_endpoints:
        print(f"    {protocol:<4} {l4}/{port}", file=out)
    print(
        f"    community={sw.community!r} http_password={sw.http_password!r}",
        file=out,
        flush=True,
    )
    if {"SSH", "TELNET"} & {protocol for protocol, _l4, _port in sw.bound_endpoints}:
        print(
            f"    cli_username={sw.cli_username!r} cli_password={sw.cli_password!r}",
            file=out,
            flush=True,
        )
