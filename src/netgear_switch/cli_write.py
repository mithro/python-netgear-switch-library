"""Model-driven FASTPATH CLI write/control over a ``CliSession``.

Two write paths live here:

* ``CliWriter`` -- the VLAN write backend (create/delete a VLAN, set a port's
  membership, set a port's PVID) over the config-mode CLI. The CLI analogue of
  ``snmp_write.SnmpWriter``/``http_write.HttpWriter``: every write is followed by
  a read-back through ``cli_read.CliReader`` and raises ``WriteVerificationError``
  (carrying before/after) on divergence, never a silent success.
* ``deploy_certificate_scp`` -- the SSL-certificate deploy over ``copy scp://``,
  for the Fully Managed FASTPATH line (M4300 / GSM7252PS) whose firmware takes an
  HTTPS server certificate over SCP rather than an HTTP form.

Both REUSE the library's existing CLI transport: plain commands go through
``CliSession.run``; the interactive ``copy`` and ``write memory`` steps go through
``CliSession.run_scp_copy`` / ``run_write_memory`` (the byte-level interactive
driving lives on the shared ``ShellDriver`` -- no new transport). There is no
async twin: all three CLI transports (paramiko SSH, telnet, pyserial console) are
synchronous, so ``AsyncSwitch`` has no CLI backend at all.

HONESTY, per path:

* ``CliWriter`` is LIVE-VERIFIED on all four CLI models (2026-07-30), each on a
  link-down, undescribed port and each restored to a byte-identical
  running-config with its PVID and VLAN membership unchanged and the throwaway
  VLAN 4001 deleted:

  =========== ========== ==============================================
  model       host       ops driven through this module
  =========== ========== ==============================================
  gsm7252ps   10.1.5.22  VLAN create/tag/untag/exclude/delete, PVID, port admin
  m4300-24x   10.1.5.13  same (no PoE hardware on this SKU)
  m4300-16x   10.1.5.20  same + PoE off/on + cycle_poe
  gsm7228ps   10.1.5.11  same + PoE off/on + cycle_poe (telnet 60000, "1/g<n>")
  =========== ========== ==============================================

  ``set_mgmt_ip`` and ``reboot`` are the two deliberate exceptions: their command
  syntax is confirmed from each device's own help output, but neither was
  executed -- a mgmt-IP change drops the very session issuing it and a reboot
  would interrupt production traffic. Both say so at the method.
* The cert deploy is GROUNDED in the working certbot-hook ``FastpathScpUpdater``
  (see ``tmp/certbot_hook_prior_art.py``) and MOCK-TESTED end-to-end, but NOT
  live-verified -- a real run is a production write that needs a staging SCP
  server to pull the PEM from, which CI has neither the hardware nor the network
  for. The library only SENDS the copy commands; the CALLER stages the PEM on the
  SCP source first (per the user's decision), exactly as the certbot hook's
  ``main`` does.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

from ._read_back import SentWrite, description_write, membership_write, mgmt_ip_write
from .cli_read import CliReader
from .errors import (
    CliCommandError,
    ProtectedPortError,
    UnsupportedCapabilityError,
    WriteVerificationError,
)
from .models import PoEDetect, VlanMode
from .protocols.cli import parse
from .protocols.cli.commands import cli_spec
from .snmp_write import PoeCycleTimeouts
from .transport.cli.session import CliConnectError, CliTransportError

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from .models import PoEStatus, PortSpeed, PortStatus, SyslogConfig, VLANInfo
    from .registry import SwitchModel
    from .transport.cli.session import CliSession

_log = logging.getLogger(__name__)

# Same PoE polling deadlines the SNMP writer uses (design spec §6); tests inject
# tiny values so a cycle finishes instantly against the mock.
_DEFAULT_POE_TIMEOUTS = PoeCycleTimeouts()

# nvram: destinations FASTPATH loads the HTTPS material from (grounded prior art).
_SERVER_DEST = "nvram:sslpem-server"
_ROOT_DEST = "nvram:sslpem-root"
_SERVER_SUFFIX = "-server.pem"
_ROOT_SUFFIX = "-root.pem"
_WRITE_MEMORY = "write memory"
# FASTPATH refuses the sslpem upload while the HTTP secure-server is enabled
# ("HTTP Secure-server must be disabled prior to upgrade"), so disable -> copy ->
# re-enable. Re-enabling loads the new cert in place; NO reboot (backbone-safe).
_HTTPS_OFF = "no ip http secure-server"
_HTTPS_ON = "ip http secure-server"


def scp_source_url(scp_source: str, remote_dir: str, filename: str) -> str:
    """Build the ``scp://`` source URL for one staged PEM.

    Mirrors ``FastpathScpUpdater._source_url``: an ABSOLUTE staging path so
    FASTPATH's scp client requests the exact path the SCP source's ForceCommand
    wrapper authorises (no home-relative ambiguity). ``scp_source`` is the
    ``user@host[:port]`` the caller's staging server answers on.
    """
    return f"scp://{scp_source}{remote_dir}/{filename}"


def _copy_cmd(scp_source: str, remote_dir: str, filename: str, dest: str) -> str:
    return f"copy {scp_source_url(scp_source, remote_dir, filename)} {dest}"


def deploy_certificate_scp(
    session: CliSession,
    *,
    scp_source: str,
    scp_password: str,
    remote_dir: str,
    base: str,
    chain: bool,
    writemem_stuff: bool,
) -> None:
    """Run the 5-step FASTPATH cert-deploy EXEC sequence over ``session``.

    ``session`` must already be set up (enable + paging off -- the transport does
    this on connect). The staged PEMs are named ``<base>-server.pem`` (and, when
    ``chain`` is set, ``<base>-root.pem``) under ``remote_dir`` on the SCP source.

    Steps (grounded in ``FastpathScpUpdater.upload_certificate``):

    1. ``no ip http secure-server`` -- HTTPS must be off to accept the sslpem.
    2. ``copy scp://<src>/<base>-server.pem nvram:sslpem-server`` (interactive).
    3. optional ``copy scp://<src>/<base>-root.pem nvram:sslpem-root`` (CA chain).
    4. ``ip http secure-server`` -- re-enable; loads the new cert, no reboot.
    5. ``write memory`` -- persist, with the per-model confirm (``writemem_stuff``).
    """
    write = SentWrite("HTTPS certificate deployment")

    def copy(suffix: str, destination: str) -> None:
        name = f"{base}{suffix}"
        command = _copy_cmd(scp_source, remote_dir, name, destination)
        with write.step(command):
            session.run_scp_copy(command, scp_password)

    with write.step(_HTTPS_OFF):
        session.run(_HTTPS_OFF)
    copy(_SERVER_SUFFIX, _SERVER_DEST)
    if chain:
        copy(_ROOT_SUFFIX, _ROOT_DEST)
    with write.step(_HTTPS_ON):
        session.run(_HTTPS_ON)
    with write.step(_WRITE_MEMORY):
        session.run_write_memory(_WRITE_MEMORY, prestuff=writemem_stuff)


class CliWriter:
    """Synchronous FASTPATH-CLI write facade over one switch.

    Offers the SAME write surface as ``SnmpWriter``/``HttpWriter`` -- VLAN
    lifecycle, per-port membership and PVID, PoE admin/cycle/fault-clear, port
    admin state, the management IP and reboot -- because the point of several
    backends is that the CALLER chooses one (CLAUDE.md principle 2). Every
    command is carried per model in ``protocols.cli.commands.CliModelSpec`` and
    was confirmed against each reachable switch's own context-sensitive help on
    2026-07-30 (gsm7252ps 10.1.5.22, m4300-24x 10.1.5.13, m4300-16x 10.1.5.20,
    gsm7228ps/S3300 10.1.5.11), so the S3300's ``1/g<n>``/``1/xg<n>`` interface
    naming, the M4300's ``ip management address`` and the gsm7252ps's ABSENT
    ``switchport mode`` are each handled as that firmware really behaves.

    VLAN command sequences, PROVEN BY HAND on the M4300-24X before being encoded:

    * create -- ``vlan database`` / ``vlan <vid>`` / ``vlan name <vid> <name>`` /
      ``exit``
    * delete -- ``vlan database`` / ``no vlan <vid>`` / ``exit``
    * membership -- ``configure`` / ``interface <iface>`` / ``switchport mode general``
      then either ``vlan participation include <vid>`` plus
      ``vlan tagging <vid>`` (TAGGED) or ``no vlan tagging <vid>`` (UNTAGGED),
      or ``vlan participation exclude <vid>`` (EXCLUDED) / ``exit`` / ``exit``
    * PVID -- ``configure`` / ``interface <iface>`` / ``switchport mode general`` /
      ``vlan pvid <vid>`` / ``exit`` / ``exit``

    Other ops, per model (all four confirmed from the devices' own help):

    * PoE -- ``configure`` / ``interface <iface>`` / ``poe`` | ``no poe`` |
      ``poe reset`` / ``exit`` / ``exit``
    * port admin -- ``no shutdown`` | ``shutdown`` in interface config mode
    * management IP -- privileged-EXEC ``network parms <ip> <mask> <gw>``
      (gsm7252ps, gsm7228ps) or global-config ``ip management address <ip>
      <mask>`` + ``ip default-gateway <gw>`` (M4300 12.0.x, which has no
      ``network parms``)
    * reboot -- privileged-EXEC ``reload`` with its ``(y/n)`` confirm

    THE SWITCHPORT-MODE FINDING (why ``switchport mode general`` is sent first):
    on real hardware the ``vlan participation``/``vlan tagging`` commands are
    accepted into running-config while the port is in ``switchport mode access``
    but stay completely INERT -- ``show vlan <vid>`` keeps reporting
    ``Exclude/Autodetect`` for that port. They only take effect in
    ``switchport mode general``. This was proven by before/after
    ``show running-config interface 1/0/4`` + ``show vlan 4007`` on 10.1.5.13. So
    every per-port VLAN op ensures general mode first (idempotent: re-issuing it
    on an already-general port is a no-op). That is a deliberate, unavoidable
    side effect of a CLI membership write and is why the mock reproduces the
    inert behaviour too (``virtual.faces.cli``). The gsm7252ps XE image is the
    exception -- it has no ``switchport mode`` command at all, so the step is
    omitted there rather than being rejected (see ``_general_mode``).

    CONSEQUENCE WORTH KNOWING (measured on 10.1.5.20 while live-verifying this
    backend): a port moved to general mode stops honouring any
    ``switchport access vlan`` / ``switchport trunk native vlan`` lines that were
    sitting INERT in its config, and later sending ``switchport mode access``
    ACTIVATES them -- leaving the port in a different state than it started in
    (its PVID jumped from 1 to the configured access VLAN 10). The command that
    genuinely restores the prior behaviour is ``no switchport mode``, verified
    live: it removes the mode line and the port went back to PVID 1 / VLAN 1
    untagged with a byte-identical running-config.

    Two further deliberate behaviours:

    * FASTPATH answers an ACCEPTED configuration command with EMPTY output, so any
      text back (``% Invalid input``, ``ERROR: ...``) is treated as a failure and
      raised as ``CliCommandError`` -- never swallowed.
    * NOTHING is persisted: no ``write memory`` is issued, so these writes change
      the running config only, exactly like this library's SNMP/HTTP VLAN writes.
      A caller that wants them to survive a reboot must save separately.
    """

    def __init__(
        self,
        session: CliSession,
        model: SwitchModel,
        *,
        protected_ports: frozenset[int] = frozenset(),
    ) -> None:
        # Raises UnsupportedCapabilityError for a model with no CLI backend, or
        # one with a CLI backend but no command spec -- exactly like CliReader.
        self._spec = cli_spec(model)
        self.session = session
        self.model = model
        self.protected_ports = protected_ports
        # Verification reads go back through the SAME session and the same
        # reader/parsers a plain read uses, so a write is only "done" once the
        # switch's own ``show`` output agrees.
        self._reader = CliReader(session, model)

    # --- helpers ------------------------------------------------------------

    def _guard(self, port: int, force: bool) -> None:
        if port in self.protected_ports and not force:
            raise ProtectedPortError(
                f"port {port} is protected; pass force=True to override"
            )

    def _run(self, command: str) -> None:
        """Issue one configuration command, treating ANY output as failure."""
        out = self.session.run(command).strip()
        if out:
            raise CliCommandError(f"CLI rejected {command!r}: {out}")

    def _in_mode(
        self, write: SentWrite, enter: Sequence[str], body: Sequence[str]
    ) -> None:
        """Run ``body``, the steps of ``write``, inside the config mode ``enter``.

        Always leaves with one ``exit`` per level actually entered, even when a
        body command is rejected -- otherwise a failed write would leave the
        shared session parked in ``(Config)(Interface 1/0/4)#`` and every
        subsequent read (including this write's own verification) would run in
        the wrong mode.
        """
        entered = 0
        try:
            for command in enter:
                self._run(command)
                entered += 1
            for command in body:
                with write.step(command):
                    self._run(command)
        except Exception as exc:
            # If the connection failed, the transport closed the session, and its
            # modes with it: an ``exit`` now would only open another one.
            if not isinstance(exc.__cause__ or exc, CliTransportError):
                self._leave_mode(entered)
            raise
        self._leave_mode(entered)

    def _leave_mode(self, levels: int) -> None:
        """``exit`` ``levels`` times. A failure is logged, never raised.

        It must not hide why a command was refused, and it says nothing about a
        command that was accepted: the read-back does. The transport closes the
        session then, so that runs in a new one, or fails and says that the write
        was sent."""
        try:
            for _ in range(levels):
                self.session.run(self._spec.exit_cmd)
        except Exception:
            _log.warning(
                "%s: leaving the config mode failed", self.model.key, exc_info=True
            )

    def _general_mode(self) -> list[str]:
        """The ``switchport mode general`` prelude, or nothing on an image that
        has no switchport modes.

        The M4300 (12.0.x) and the S3300 both need it -- their per-port VLAN
        commands are inert in access mode. The gsm7252ps XE image has no
        ``switchport mode`` command at all (proven live: "% Unrecognized
        command"), so sending it there would be REJECTED, not merely redundant.
        """
        cmd = self._spec.switchport_general_cmd
        return [] if cmd is None else [cmd]

    def _vlan(self, vlan: int) -> VLANInfo | None:
        """This VLAN as the CLI reader sees it, or None if the switch has no
        such VLAN (``show vlan brief`` does not list it).

        Asks for the members of this VLAN only: ``get_vlans`` asks for every VLAN's,
        with one command each. On 10.1.5.23 (gsm7252ps, 10.0.0.53, 102 VLANs) that
        made one VLAN write take about 2 minutes; this way it took 7 s there.
        """
        name = self._vlan_names().get(vlan)
        if name is None:
            return None
        command = self._spec.vlan_detail(vlan)
        info = parse.parse_vlan_detail(self.session.run(command), name=name)
        if info.vlan_id != vlan:
            raise CliCommandError(
                f"{command!r} answered for VLAN {info.vlan_id}, not {vlan}"
            )
        return info

    def _vlan_names(self) -> dict[int, str]:
        """The VLANs the switch lists, and their names: one command."""
        return dict(parse.parse_vlan_brief(self.session.run(self._spec.vlan_brief_cmd)))

    def _port_mode(self, info: VLANInfo | None, port: int) -> VlanMode:
        """How ``port`` currently participates in the VLAN ``info`` describes."""
        if info is None or port not in info.member_ports:
            return VlanMode.EXCLUDED
        return VlanMode.TAGGED if port in info.tagged_ports else VlanMode.UNTAGGED

    # --- VLAN lifecycle -----------------------------------------------------

    def create_vlan(self, vlan: int, name: str, *, force: bool = False) -> None:
        """Create VLAN ``vlan`` named ``name`` (``vlan database`` sequence).

        Creating an EMPTY VLAN adds no port membership, so it is non-disruptive
        and needs no ``force``; the parameter exists for signature symmetry with
        ``delete_vlan`` (mirroring ``SnmpWriter.create_vlan``). ``name`` goes on
        the wire as a bare token -- FASTPATH's ``vlan name`` takes no spaces, and
        a name it rejects surfaces as ``CliCommandError`` rather than being
        silently mangled.
        """
        del force
        before = self._vlan(vlan)
        write = SentWrite(f"creation of VLAN {vlan}", before)
        self._in_mode(
            write,
            [self._spec.vlan_database_cmd],
            [self._spec.vlan_create(vlan), self._spec.vlan_name(vlan, name)],
        )
        with write.read_back():
            after = self._vlan(vlan)
        if after is None or (after.name or "") != name:
            raise WriteVerificationError(
                f"VLAN {vlan} was not created with name {name!r}",
                before=before,
                after=after,
            )

    def delete_vlan(self, vlan: int, *, force: bool = False) -> None:
        """Delete VLAN ``vlan`` (``vlan database`` / ``no vlan <vid>``).

        Refuses up front if the VLAN does not exist (a precondition failure, NOT
        a verification divergence -- no command has been sent yet, mirroring
        ``SnmpWriter.delete_vlan``), and refuses without ``force`` when the VLAN
        still carries a protected port, since deleting it strips that port's
        membership.
        """
        before = self._vlan(vlan)
        if before is None:
            raise CliCommandError(f"VLAN {vlan} does not exist")
        if not force:
            clash = before.member_ports & self.protected_ports
            if clash:
                raise ProtectedPortError(
                    f"VLAN {vlan} includes protected port(s) {sorted(clash)}; "
                    f"pass force=True to delete it anyway"
                )
        write = SentWrite(f"deletion of VLAN {vlan}", before)
        self._in_mode(
            write, [self._spec.vlan_database_cmd], [self._spec.vlan_delete(vlan)]
        )
        with write.read_back():
            after = self._vlan(vlan)
        if after is not None:
            raise WriteVerificationError(
                f"VLAN {vlan} still exists after {self._spec.vlan_delete(vlan)!r}",
                before=before,
                after=after,
            )

    # --- per-port VLAN ops --------------------------------------------------

    def set_vlan_membership(
        self, vlan: int, port: int, mode: VlanMode, *, force: bool = False
    ) -> None:
        """Set ``port``'s participation in ``vlan`` to ``mode``.

        Verifies the TARGET PORT's participation only, deliberately: unlike the
        SNMP writer -- which SETs whole egress/untagged PortList bitmaps and so
        must verify both bitmaps in full -- these commands address exactly one
        interface, and forcing general mode can legitimately move that port's
        membership in OTHER VLANs (its former access VLAN), which is not this
        VLAN's business.
        """
        self._guard(port, force)
        before = self._vlan(vlan)
        if before is None:
            # Precondition failure: no command sent yet, so this is not a
            # verification divergence (mirrors SnmpWriter.set_vlan_membership).
            raise CliCommandError(f"VLAN {vlan} does not exist")
        body = self._general_mode()
        if mode is VlanMode.EXCLUDED:
            body.append(self._spec.vlan_participation(vlan, include=False))
        else:
            body.append(self._spec.vlan_participation(vlan, include=True))
            body.append(self._spec.vlan_tagging(vlan, tagged=mode is VlanMode.TAGGED))
        write = membership_write(vlan, port, mode, self._port_mode(before, port))
        self._in_mode(
            write, [self._spec.configure_cmd, self._spec.interface(port)], body
        )
        with write.read_back():
            after = self._vlan(vlan)
        if after is None:
            raise WriteVerificationError(
                f"VLAN {vlan} disappeared while setting membership for port {port}",
                before=before,
                after=after,
            )
        got = self._port_mode(after, port)
        if got is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value} "
                f"(got {got.value})",
                before=self._port_mode(before, port),
                after=got,
            )

    def set_port_description(
        self, port: int, description: str, *, force: bool = False
    ) -> None:
        """Label ``port`` (``description '<text>'``), or clear it with ``""``.

        The command form is the firmware's own: a live GSM7252PS (10.1.5.22,
        2026-08-03) renders its 38 labelled ports in `show running-config` as
        ``description 'eth0.rpi5-pmod'`` -- single-quoted -- and the negation is
        the standard ``no description``.

        Cosmetic, so no ``switchport mode general`` preamble is needed (unlike
        the VLAN commands, whose effect depends on the port's mode) and it is
        not force-gated beyond the protected-port guard.
        """
        self._guard(port, force)

        def described() -> str | None:
            # NOT get_ports: `show port all` carries no description column, so
            # the reader honestly reports None there. This per-port command is
            # the only one that reports a label back.
            return parse.parse_port_description(
                self.session.run(self._spec.port_description_show(port))
            )

        before = described()
        write = description_write(port, description, before)
        self._in_mode(
            write,
            [self._spec.configure_cmd, self._spec.interface(port)],
            [self._spec.port_description(description)],
        )
        with write.read_back():
            after = described()
        want = description or None
        if after != want:
            raise WriteVerificationError(
                f"description for port {port} did not read back as {want!r} "
                f"(got {after!r})",
                before=before,
                after=after,
            )

    def _speed_config(self, port: int) -> PortSpeed | None:
        """``port``'s CONFIGURED speed, from `show port all`'s Physical Mode.

        Deliberately the Physical MODE column, not Physical Status: the latter
        is what the link negotiated and is blank on a down port, which is the
        only kind of port this writer is meant to touch.
        """
        status = next((p for p in self._reader.get_ports() if p.port == port), None)
        if status is None:
            raise CliCommandError(f"switch reports no port {port}")
        return status.speed_config

    def set_port_speed(
        self, port: int, speed: PortSpeed, *, force: bool = False
    ) -> None:
        """Force ``port``'s speed/duplex, or return it to auto-negotiation.

        DISRUPTIVE: changing either setting bounces the link, so this honours
        ``protected_ports`` exactly as ``set_pvid`` does.

        Both command forms were PROVEN BY EXECUTION on gsm7252ps 10.1.5.22 port
        1/0/8 (link-down, undescribed, 2026-08-03) and the port restored to a
        byte-identical running-config afterwards -- ``speed 100 full-duplex``
        moved Physical Mode to ``100 Full``, ``speed auto`` moved it back.

        A forced 1000 is refused HERE, before anything is sent, because it is
        not a rate this grammar has: 1000BASE-T makes auto-negotiation
        mandatory, and the firmware encodes that by omitting 1000 from the
        forced rates while keeping it among the advertised ones. Measured, not
        inferred -- ``speed 1000 full-duplex`` on the port above answered
        "% Invalid input detected at '^' marker." and left Physical Mode
        untouched. Refusing by name says WHY; letting it through would produce
        the same failure with none of the explanation.

        Every OTHER rate is sent unchecked, deliberately: the forced rates a
        port offers follow its PHY rather than the firmware (1/0/8 offered
        10/100/10G, an m4300-24x 10GBASE-T port offered 100/10G), so the switch
        is the only authority worth asking. One it rejects comes back as
        ``CliCommandError`` carrying the device's own words.
        """
        self._guard(port, force)
        if not speed.autonegotiate and speed.speed_mbps == 1000:
            raise CliCommandError(
                "1000 Mbit/s cannot be FORCED on this firmware -- 1000BASE-T "
                "requires auto-negotiation, so the CLI offers 1000 only as an "
                "advertised rate. Use PortSpeed.auto() instead."
            )
        before = self._speed_config(port)
        write = SentWrite(f"speed of port {port} -> {speed}", before)
        self._in_mode(
            write,
            [self._spec.configure_cmd, self._spec.interface(port)],
            [self._spec.port_speed(speed)],
        )
        with write.read_back():
            after = self._speed_config(port)
        if after != speed:
            raise WriteVerificationError(
                f"speed for port {port} did not read back as {speed} (got "
                f"{after if after is not None else 'an unreadable Physical Mode'})",
                before=before,
                after=after,
            )

    def set_flow_control(
        self, port: int, enabled: bool, *, force: bool = False
    ) -> None:
        """Turn IEEE 802.3x flow control on or off for ``port``.

        ``flowcontrol`` / ``no flowcontrol`` in interface config mode -- bare
        toggles, and PROVEN as a round trip on gsm7252ps 10.1.5.22 port 1/0/8
        (2026-08-03): the first added a ``flowcontrol`` line to running-config
        and moved Flow Mode from Disable to Enable, the second removed it and
        returned the column, with the port left byte-identical.

        Verified against `show port all`'s Flow Mode column, which is the
        CONFIGURED setting: it moved on a port whose link was DOWN throughout,
        so it cannot be reporting a negotiated result.

        Disruptive enough to honour ``protected_ports``: enabling pause frames
        changes how a link behaves under congestion.
        """
        self._guard(port, force)
        before = self._flow_control(port)
        write = SentWrite(f"flow control of port {port} -> {enabled}", before)
        self._in_mode(
            write,
            [self._spec.configure_cmd, self._spec.interface(port)],
            [self._spec.port_flow_control(enabled=enabled)],
        )
        with write.read_back():
            after = self._flow_control(port)
        if after is not enabled:
            raise WriteVerificationError(
                f"flow control for port {port} did not read back as {enabled}",
                before=before,
                after=after,
            )

    def _flow_control(self, port: int) -> bool | None:
        """``port``'s Flow Mode column, or raise if the switch has no such port."""
        status = next((p for p in self._reader.get_ports() if p.port == port), None)
        if status is None:
            raise CliCommandError(f"switch reports no port {port}")
        return status.flow_control

    def set_pvid(self, port: int, vlan: int, *, force: bool = False) -> None:
        """Set ``port``'s ingress PVID to ``vlan`` (``vlan pvid <vid>``).

        Changing a port's PVID re-homes its untagged traffic, so it is
        disruptive and honours ``protected_ports`` (mirroring
        ``SnmpWriter.set_pvid``). ``switchport mode general`` is sent first for
        the same reason as ``set_vlan_membership``: in access mode the port's
        PVID follows its access VLAN, so ``vlan pvid`` cannot take effect.

        Refuses up front if the VLAN does not exist, exactly as
        ``set_vlan_membership`` does -- a precondition failure, so no command is
        sent. This used to be left to the switch, on the assumption it would
        reject the command. That assumption does not hold generally: MEASURED on
        a GS728TPP (10.2.5.10, firmware 6.0.1.30), the equivalent write is
        ACCEPTED and reads back, leaving the port pointing at a VLAN that is not
        there -- which no amount of verify-after-write can catch.
        """
        self._guard(port, force)
        if vlan not in self._vlan_names():
            raise CliCommandError(f"VLAN {vlan} does not exist")
        before = dict(self._reader.get_pvids())
        write = SentWrite(f"PVID of port {port} -> {vlan}", before.get(port))
        self._in_mode(
            write,
            [self._spec.configure_cmd, self._spec.interface(port)],
            [*self._general_mode(), self._spec.vlan_pvid(vlan)],
        )
        with write.read_back():
            after = dict(self._reader.get_pvids())
        if after.get(port) != vlan:
            raise WriteVerificationError(
                f"PVID for port {port} did not read back as {vlan} "
                f"(got {after.get(port)})",
                before=before.get(port),
                after=after.get(port),
            )

    # --- PoE ----------------------------------------------------------------

    def _poe_status(self, port: int) -> PoEStatus | None:
        return next((p for p in self._reader.get_poe() if p.port == port), None)

    def _require_poe(self) -> None:
        """Refuse PoE ops on a model with NO PSE hardware.

        Not a CLI limitation and not an unimplemented op: the M4300-24X has no
        PoE ports (registry ``poe_port_count`` 0) and its firmware therefore
        does not carry the command at all -- probed live 2026-07-30 on 10.1.5.13,
        where ``poe ?`` in interface config mode answers::

            poe ?
            % Unrecognized command

        while the PoE-equipped M4300-16X on 10.1.5.20 answers with the full
        ``<cr>/detection/high-power/power/priority/reset/timer`` help. Same
        carve-out ``CliReader.get_poe`` already makes for reads.
        """
        if self.model.poe_port_count == 0:
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r} has no PSE ports, so its firmware has "
                "no 'poe' command (verified live: 'poe ?' -> '% Unrecognized "
                "command')"
            )

    def set_poe(
        self,
        port: int,
        on: bool,
        *,
        force: bool = False,
        timeouts: PoeCycleTimeouts | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Enable/disable PoE on ``port`` (``poe`` / ``no poe``).

        Verified through ``show poe port info all``, whose Status column reads
        ``Disabled`` for an admin-off port -- that command has NO admin column, so
        admin state is read from Status (see ``parse.parse_poe``).

        The read-back POLLS, and that is not defensive padding: Status is a
        DETECTION state, so it lags the admin write. Measured on the real
        M4300-16X (10.1.5.20, FASTPATH 12.0.19.15, 2026-07-30): immediately after
        ``poe`` re-enabled port 1/0/1 the table still said ``Disabled``, and the
        same port read ``Searching`` (admin enabled) moments later. A single
        immediate read therefore reported a WORKING write as a verification
        failure. Disabling is observable at once, but the same polled check
        covers both directions. ``sleep``/``clock`` are injectable so tests do
        not wait.
        """
        self._require_poe()
        if not on:
            self._guard(port, force)  # turning PoE off is disruptive
        limits = timeouts or _DEFAULT_POE_TIMEOUTS
        before = self._poe_status(port)
        write = SentWrite(f"PoE admin of port {port} -> {on}", before)
        self._in_mode(
            write,
            [self._spec.configure_cmd, self._spec.interface(port)],
            [self._spec.poe_admin(on=on)],
        )
        deadline = clock() + (limits.off_timeout if not on else limits.on_timeout)
        while True:
            with write.read_back():
                after = self._poe_status(port)
            if after is not None and after.admin_enabled == on:
                return
            if clock() >= deadline:
                raise WriteVerificationError(
                    f"PoE admin for port {port} did not read back as {on}",
                    before=before,
                    after=after,
                )
            sleep(limits.poll_interval)

    def _poe_reset(
        self,
        port: int,
        *,
        timeouts: PoeCycleTimeouts,
        sleep: Callable[[float], None],
        clock: Callable[[], float],
        recovered: Callable[[PoEStatus | None], bool],
        timeout_message: str,
    ) -> None:
        """Issue the device's own ``poe reset`` and POLL until ``recovered``.

        One command, not off-then-on: FASTPATH exposes ``poe reset`` precisely to
        re-arm a PSE port atomically (it is what the web UI's reset button does),
        so no failure between two commands can leave the port powered down. The
        polling contract matches ``SnmpWriter._poe_rearm``: detect transitions
        take seconds on real hardware, so an immediate re-read would
        false-negative; a port that never recovers raises WriteVerificationError.
        """
        self._require_poe()
        before = self._poe_status(port)
        write = SentWrite(f"PoE reset of port {port}", before)
        self._in_mode(
            write,
            [self._spec.configure_cmd, self._spec.interface(port)],
            [self._spec.poe_reset_cmd],
        )

        def status() -> PoEStatus | None:
            with write.read_back():
                return self._poe_status(port)

        deadline = clock() + timeouts.on_timeout
        while not recovered(status()):
            if clock() >= deadline:
                raise WriteVerificationError(
                    timeout_message.format(timeout=timeouts.on_timeout),
                    before=before,
                    after=status(),
                )
            sleep(timeouts.poll_interval)

    def cycle_poe(
        self,
        port: int,
        *,
        force: bool = False,
        timeouts: PoeCycleTimeouts | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Power-cycle PoE on ``port`` and wait for it to deliver again."""
        self._guard(port, force)
        self._poe_reset(
            port,
            timeouts=timeouts or _DEFAULT_POE_TIMEOUTS,
            sleep=sleep,
            clock=clock,
            recovered=lambda st: bool(st and st.delivering),
            timeout_message=(
                f"PoE port {port} did not return to delivering within {{timeout}}s"
            ),
        )

    def clear_poe_fault(
        self,
        port: int,
        *,
        force: bool = False,
        timeouts: PoeCycleTimeouts | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Clear a PoE fault on ``port``: re-arm detection, then poll until the
        port has LEFT the fault state (delivering or searching), exactly the
        recovery predicate ``SnmpWriter.clear_poe_fault`` uses."""
        self._guard(port, force)
        self._poe_reset(
            port,
            timeouts=timeouts or _DEFAULT_POE_TIMEOUTS,
            sleep=sleep,
            clock=clock,
            recovered=lambda st: (
                st is not None
                and st.detect in (PoEDetect.DELIVERING, PoEDetect.SEARCHING)
            ),
            timeout_message=(
                f"PoE port {port} still in FAULT after clear within {{timeout}}s"
            ),
        )

    # --- port admin state ---------------------------------------------------

    def set_port_enabled(
        self, port: int, enabled: bool, *, force: bool = False
    ) -> None:
        """Enable/disable ``port`` (``no shutdown`` / ``shutdown``).

        Command form confirmed on all four CLI models ("shutdown ?" -> <cr>).
        Verified through ``show port all``'s Admin Mode column.
        """
        if not enabled:
            self._guard(port, force)  # disabling a port is disruptive
        before = self._port_status(port)
        write = SentWrite(f"admin state of port {port} -> {enabled}", before)
        self._in_mode(
            write,
            [self._spec.configure_cmd, self._spec.interface(port)],
            [self._spec.port_admin(enabled=enabled)],
        )
        with write.read_back():
            after = self._port_status(port)
        if after is None or after.admin_enabled != enabled:
            raise WriteVerificationError(
                f"admin state for port {port} did not read back as {enabled}",
                before=before,
                after=after,
            )

    def _port_status(self, port: int) -> PortStatus | None:
        return next((p for p in self._reader.get_ports() if p.port == port), None)

    # --- host name -----------------------------------------------------------

    def set_hostname(self, name: str, *, force: bool = False) -> None:
        """Set the switch's host name, via global-config ``hostname <name>``.

        Not force-gated: renaming cannot strand the switch and is reversible by
        writing the old name back, unlike ``set_mgmt_ip`` below which drops the
        session that issues it. ``force`` is accepted so the signature matches
        every other writer.

        Verified by re-reading ``show hosts``. That command, rather than
        ``show running-config``, is deliberate and load-bearing here: the two
        report different values on real hardware (see
        ``protocols.cli.parse.parse_hostname``), and ``show hosts`` is the one
        that agrees with SNMP, so a CLI write verified this way is also
        observable over SNMP.

        Nothing is persisted -- no ``write memory`` -- exactly like every other
        write in this module.
        """
        del force  # accepted for a uniform writer signature; nothing to gate
        if not name.strip():
            # `hostname` with no argument is rejected by the device itself
            # ("Command not found / Incomplete command"), so sending it would
            # surface as a confusing CliCommandError from deep in _in_mode.
            # CLEARING a host name is a different operation -- FASTPATH spells
            # it `no hostname` -- and that has not been driven against real
            # hardware here, so it is not offered rather than guessed at.
            raise ValueError(
                "hostname must not be empty; clearing a switch's host name is "
                "`no hostname` on FASTPATH, which this library does not "
                "implement because it has not been verified on a device"
            )
        before = self._reader.get_hostname()
        write = SentWrite(f"host name -> {name!r}", before)
        self._in_mode(
            write,
            [self._spec.configure_cmd],
            [self._spec.hostname_config_cmd.format(name=name)],
        )
        with write.read_back():
            after = self._reader.get_hostname()
        if after != name:
            raise WriteVerificationError(
                f"`show hosts` reports {after!r} after setting hostname {name!r}",
                before=before,
                after=after,
            )

    # --- management IP + reboot --------------------------------------------

    def set_mgmt_ip(
        self, address: str, netmask: str, gateway: str, *, force: bool = False
    ) -> None:
        """Set the switch's own management IP.

        Per-model dialect (both confirmed against the devices' own help on
        2026-07-30 -- see ``CliModelSpec.mgmt_ip_*``):

        * gsm7252ps / gsm7228ps -- privileged EXEC
          ``network parms <ip> <mask> <gateway>``
        * m4300-24x / -16x -- global config ``ip management address <ip> <mask>``
          then ``ip default-gateway <gw>`` (these images have no
          ``network parms`` at all)

        ``force=True`` is required: unlike the SNMP path (whose write OIDs are
        placeholders), these commands are the switch's real documented ones --
        but the op can still strand the switch, and it will normally drop the
        very CLI session issuing it (the session is reached over the address
        being changed), so the read-back may itself fail. Deliberately NOT
        live-tested for that reason.
        """
        if not force:
            raise ProtectedPortError(
                "set_mgmt_ip can strand the switch (and drops the CLI session "
                "it is issued over); pass force=True to proceed"
            )
        exec_cmds, config_cmds = self._spec.mgmt_ip(address, netmask, gateway)
        before = self._reader.get_mgmt_ip()
        write = mgmt_ip_write(address, netmask, gateway, before)
        for command in exec_cmds:
            with write.step(command):
                self._run(command)
        if config_cmds:
            self._in_mode(write, [self._spec.configure_cmd], config_cmds)
        with write.read_back():
            after = self._reader.get_mgmt_ip()
        for field, want, got in (
            ("address", address, after.address),
            ("netmask", netmask, after.netmask),
            ("gateway", gateway, after.gateway),
        ):
            if got != want:
                raise WriteVerificationError(
                    f"management {field} did not read back as {want!r} (got {got!r})",
                    before=before,
                    after=after,
                )

    def reboot(self, *, force: bool = False) -> None:
        """Reboot the switch (``reload``, privileged EXEC).

        Command confirmed on all four models ("reload ?" -> ``<cr>`` /
        ``<unit>``). ``reload`` asks a ``(y/n)`` confirm.

        Never saves the configuration: if the switch asks whether to save unsaved
        changes, the answer is no, and they are lost.

        Returns only if the session was alive, the switch took the command and
        its confirm, and then closed the connection. A refusal raises
        ``CliCommandError`` with the switch's answer, and so does a question this
        library does not recognise, which it leaves unanswered. If the outcome is
        unknown -- no answer in time, or no confirm seen -- ``CliTransportError`` says
        so; ``reload`` was sent then, and is never sent twice. Over a serial console
        the outcome is always unknown (see ``ConsoleCliTransport``).

        HONESTY: a dropped session shows that the switch went down, not that it
        came back. This is also the one write deliberately NOT exercised on live
        hardware: these switches carry production traffic. Callers must re-poll
        the switch themselves.
        """
        if not force:
            raise ProtectedPortError("reboot is disruptive; pass force=True")
        # A session that an idle timeout ended must not look like a reboot, so
        # prove it alive with a read, on a new login if need be.
        try:
            self.session.run(self._spec.version_cmd)
        except CliConnectError:
            raise
        except CliTransportError:
            self.session.run(self._spec.version_cmd)
        self.session.run_reload(self._spec.reload_cmd)

    # --- remote logging -----------------------------------------------------

    def _syslog(self) -> SyslogConfig:
        return self._reader.get_syslog()

    def set_syslog_enabled(self, enabled: bool, *, force: bool = False) -> None:
        """Turn remote logging on or off (``logging syslog`` in global config).

        The positive form is VERBATIM from every switch's own
        ``show running-config`` (all four FASTPATH models print the bare line
        ``logging syslog``, read 2026-08-05). The negation is the standard
        FASTPATH ``no`` and is inferred -- see ``logging_no_syslog_cmd``; a
        wrong form is rejected by the device and raised, never swallowed.

        Not force-gated: it changes where log messages go, not how traffic is
        switched, and is reversible by writing the old value back.
        """
        del force
        before = self._syslog()
        write = SentWrite(f"remote logging -> {enabled}", before.enabled)
        self._in_mode(
            write,
            [self._spec.configure_cmd],
            [self._spec.logging_syslog(enabled=enabled)],
        )
        with write.read_back():
            after = self._syslog()
        if after.enabled is not enabled:
            raise WriteVerificationError(
                f"remote logging did not read back as enabled={enabled}",
                before=before.enabled,
                after=after.enabled,
            )

    def add_syslog_collector(
        self, host: str, *, port: int = 514, severity: int = 6, force: bool = False
    ) -> None:
        """Add a remote syslog collector.

        ``logging host "<address>" <ipv4|ipv6|dns> <port> <severity-word>``,
        which is VERBATIM the line all four FASTPATH models print in their own
        ``show running-config`` (read 2026-08-05 -- read-only, no `?`).

        Refuses up front if a collector for ``host`` already exists: FASTPATH
        would otherwise add a SECOND row for the same address, and the caller
        who asked for "send logs here" would silently get duplicate delivery.
        A precondition failure, so no command is sent (mirroring ``set_pvid``).

        Not force-gated, for the same reason as ``set_syslog_enabled``.
        """
        del force
        before = self._syslog()
        if any(s.host == host for s in before.servers):
            raise CliCommandError(f"a syslog collector for {host!r} already exists")
        write = SentWrite(f"addition of syslog collector {host!r}", before.servers)
        self._in_mode(
            write,
            [self._spec.configure_cmd],
            [self._spec.logging_host_add(host, port, severity)],
        )
        with write.read_back():
            after = self._syslog()
        added = next((s for s in after.servers if s.host == host), None)
        if added is None or added.port != port or added.severity != severity:
            raise WriteVerificationError(
                f"syslog collector {host!r} did not read back as "
                f"port={port} severity={severity}",
                before=before.servers,
                after=after.servers,
            )

    def remove_syslog_collector(self, host: str, *, force: bool = False) -> None:
        """Remove the remote syslog collector for ``host``.

        ``logging host remove <index>`` -- a SUBCOMMAND, not a negation, and
        addressed by the table's OWN Index column rather than by address. Read
        from a fresh table immediately before the write, never cached.

        THE INDEX IS SPARSE, and it is not the row's position. Measured on
        m4300-24x 10.1.5.13 (2026-08-05): after some churn the table held Index
        1 and Index 3, with nothing at 2. This method used to enumerate the
        rows and count -- which addressed Index 2, a row that did not exist.
        The switch ACCEPTED that removal as a no-op and the collector survived,
        so the bug was silent until the table was read column-wise.

        The obvious ``no logging host <index>`` is WRONG and was corrected the
        expensive way -- a live gsm7252ps rejected it, and every address
        spelling too, leaving a throwaway collector on the switch until
        ``logging host ?`` showed ``remove``/``reconfigure`` as subcommands.
        The verify-after-write did its job (the failure was loud and the state
        was recoverable), but the lesson is that a FASTPATH negation is not a
        safe inference.

        LIVE-VERIFIED 2026-08-05 on all four CLI models -- gsm7252ps 10.1.5.22,
        m4300-24x 10.1.5.13, m4300-16x 10.1.5.20 and gsm7228ps 10.1.5.11 (over
        telnet 60000) -- each by adding 192.0.2.1 (TEST-NET-1, routes nowhere),
        reading it back, removing it, and proving ``show logging hosts``
        byte-identical to its prior state with the production 10.1.5.1
        collector untouched throughout. No ``write memory``.

        Refuses up front if no such collector exists, rather than sending a
        removal for a row that is not there.
        """
        del force
        before = self._syslog()
        row = next((s for s in before.servers if s.host == host), None)
        if row is None:
            raise CliCommandError(f"no syslog collector for {host!r} to remove")
        index = row.index
        if index is None:
            # Cannot happen through the CLI reader, which always fills it; a
            # SyslogConfig from another backend would land here rather than
            # having an index invented for it.
            raise CliCommandError(
                f"the syslog collector for {host!r} carries no table index, so "
                "it cannot be addressed for removal"
            )
        write = SentWrite(f"removal of syslog collector {host!r}", before.servers)
        self._in_mode(
            write, [self._spec.configure_cmd], [self._spec.logging_host_remove(index)]
        )
        with write.read_back():
            after = self._syslog()
        if any(s.host == host for s in after.servers):
            raise WriteVerificationError(
                f"syslog collector {host!r} is still configured after removal",
                before=before.servers,
                after=after.servers,
            )
