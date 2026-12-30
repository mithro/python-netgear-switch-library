# Full interface parity: gaps and plan (30 December 2026)

The owner's goals, in short:

- (a) monitor and control everything over every interface: VLANs, port status,
  PoE, and the management services (HTTP, HTTPS, SSH, SNMP) with their
  certificates, keys and access settings;
- (b) an emulator complete enough to develop (a) without a switch;
- (c) the Python and Go libraries have the same functions and check each other;
- (d) full Sphinx documentation here, and godoc in the Go library;
- (e) everything verified against real hardware.

Measured on `main` at `8128311`.

## Gaps

`parity/capabilities.json` holds 825 model/backend/operation rows: 521
supported, 300 unsupported, 4 unverified. Leaving out operations tied to one
transport (`nsdp_device` and the certificate uploads), 86 rows refuse an
operation that another backend of the same model serves.

| Item | What exists | What is missing |
|---|---|---|
| VLANs | Read and membership on every backend, PVID on every backend but the web UI of the other FASTPATH models than the GSM7252PS | HTTP PVID on the M4300-16X (needs captures) and a live run of it on the S3300 and M4300-24X; HTTP create/delete on both M4300s (needs captures) and a live run of it on the S3300 and the GS110EMX (#24, that model only); SNMP create on the GS728TPP (its agent refuses it); GS110EMX HTTP faults are fixed in #17 and #19 |
| Port status | Link, speed, byte/packet/error counters; LLDP on the managed models | LLDP on the three Plus models (NSDP has no such tag; their web UIs have no known page); HTTP counters on the GS728TPP; the event log anywhere but SNMP on the GSM7252PS and S3300; forced speed over SNMP (#7) and over every web UI but the GS728TPP's; flow control over anything but the CLI |
| PoE | On/off, detection state, power drawn, cycle, fault clear | Configured mode, priority, power limit and class: `PoEStatus` has no field for them, although the captured web pages show them. The switch's power budget over the M4300-16X's CLI and web UI, the GS728TPP's and GS305EP's web UIs, and NSDP: not captured |
| Services, read | HTTP/HTTPS/SSH/telnet state over CLI and HTTP | SNMP; the S3300 over HTTP; the GS728TPP and all Plus models; no backend reports whether SNMP or NSDP is on (#25 covers NSDP) |
| Services, write | HTTPS off and on, only inside `upload_certificate_scp` | An operation to turn any service on or off |
| HTTPS certificate | Upload over HTTP (GS728TPP, S3300) or SCP (GSM7252PS, both M4300s) | The Plus models, M7300 and XS748T; reading back the installed certificate |
| SSH keys | Nothing | Host key generation or upload, and login keys |
| SNMP access | Nothing | Communities, v3 users, and allowed hosts, read and write |
| Emulator | SNMP, NSDP and HTTP sockets; CLI in process | SSH and telnet sockets; service state that takes effect, so that a disabled service stops answering |
| Go library | The same table except the event log | `get_event_log`, `oper_status` and the newer MCP changes; its cross-language suites are not in CI and point at a directory that no longer exists |
| Documentation | Sphinx, with support tables generated from the code | A page for each new area above |

## Order of work

1. **Shared table (this change).** `parity/capabilities.json`, kept current by
   `tests/test_parity.py`. Once the Go library reads this file instead of its
   own saved copy, an operation added here and not there fails its test.
2. **Land the open fixes.** #17, #19, #18, then #35. #17 and #19 make operations
   work that the table already claims.
3. **PoE configuration, read.** Add mode, priority, limit and class where a
   capture already shows them, then the emulator, then the writes.
4. **Service on/off.** One operation, `set_service_enabled(service, enabled)`.
   It must refuse to turn off the service carrying the session unless forced.
   HTTPS over the CLI is the only case with a proven command; the others need
   the captures listed below.
5. **SNMP access, then SSH keys.** Read first, so that a write can be verified.
   Secrets are never printed, logged or put in a fixture.
6. **The remaining refusals**, by operation: VLAN create/delete, port
   description, speed, flow control and port enable, host name and management
   IP, syslog, event log, users and services, statistics and sensors, and the
   GS305EP's PoE over NSDP.
7. **Emulator sockets for SSH and telnet**, so the Go suites can drive the
   Python CLI emulator and the other way round.

Each step covers every model it applies to, both facades, the CLI, the MCP
server, the emulator, tests, documentation and the Go library.

## What needs a real switch

Reads can be captured without changing anything:

- `show running-config` lines for services, SNMP and keys, with secrets removed;
- the certificate, SSH and SNMP pages of each web UI.

`docs/superpowers/specs/2026-08-02-snmp-surface-findings.md` records why the
commands that switch SSH, telnet and HTTP are not known: the help output did not
settle it, and no switch was safe to lose contact with. Proving them needs a
spare switch, named by the owner.

The CLI's context help (`<command> ?`) is not a read. A probe of that kind ran
the bare command and changed a live GSM7252PS (see
`src/netgear_switch/protocols/cli/commands.py`), and inside `line telnet` or
`line ssh` the same accident could cut off access. It belongs on the spare
switch too.
