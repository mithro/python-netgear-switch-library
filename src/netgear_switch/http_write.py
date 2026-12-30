"""Model-driven web-UI write operations with verify-after-write + guards.

Parallel to ``snmp_write.py``. Every mutating op: (1) enforces
``protected_ports`` on disruptive ports unless ``force=True``; (2) GETs the
target page to scrape the fresh CSRF ``hash``; (3) POSTs the encoded form;
(4) re-GETs and re-parses to confirm the change actually took — raising
``WriteVerificationError(before, after)`` on divergence, NEVER silently
succeeding.

``set_port_enabled``, ``set_mgmt_ip`` and ``clear_poe_fault`` used to raise
``UnsupportedCapabilityError`` for EVERY model. They were missing
implementations, not device limitations, and are now built:

* ``set_port_enabled`` — the managed models' ``portsConfiguration.html`` Admin
  Mode column (LIVE-VERIFIED on all four: gsm7252ps, gsm7228ps, m4300-24x,
  m4300-16x), and the GS110EMX's differently-shaped ``port_settings.html``
  Physical Mode POST (LIVE-VERIFIED on 10.1.5.26).
* ``clear_poe_fault`` — the managed PoE page's hidden write-only "Port Reset"
  column driven by its RESET button (LIVE-VERIFIED on gsm7252ps, gsm7228ps and
  m4300-16x), and the Plus UI's ``PoEPortConfig.cgi`` reset.
* ``set_mgmt_ip`` — each managed model's own management-IP form. The APPLY is
  deliberately NOT live-verified: doing so would move a real switch's
  management address and drop the session mid-write. See the method docstring
  for exactly what is and is not proven.

Where an op still raises for a model, the refusal names captured device output:
the M4300-24X's PoE page has zero rows because the SKU has no PSE, and the
GS110EMX has no PoE page at all. gsm7252ps used to be on that list -- its PoE
form was recorded as answering ``err_flag=1`` to every write -- and it did not
belong there: the body was missing the page's own list-unit field, and once it
rides along the write lands (see ``endpoints.py`` and
``forms.xui_row_apply_form``).

VLAN membership on the MANAGED (FASTPATH/Cheetah) models — gsm7252ps,
gsm7228ps/S3300 and both M4300 SKUs — goes through
``_set_fastpath_membership`` against the live-discovered
``switching/dot1q/vlan_port_cfg_rw.html`` endpoint; the Plus-class models keep
the ``8021qMembe.cgi`` path. That is a fifth step for these pages: they answer
HTTP 200 even when they REFUSE the write, reporting it in a hidden
``err_flag``/``err_msg`` pair, so the apply response is checked for that before
verification (see ``_raise_on_fastpath_err_flag``) and the switch's own message
is what the caller gets.

VLAN create and delete on those models use a different page, whose request is
established for gsm7252ps and gsm7228ps. It was run on a real gsm7252ps on
2026-12-30 (see ``HttpWriter._xui_create_vlan`` for what that run did not cover),
and NEVER on a real gsm7228ps, so the facades refuse it there (see
``unverified_vlan_write``).

The PVID page's write has run on a real gsm7252ps too, on the same day, and NEVER on a
real gsm7228ps or m4300-24x (see ``unverified_pvid_write``).
"""

from __future__ import annotations

import asyncio
import re
import time
from types import MappingProxyType
from typing import TYPE_CHECKING, NamedTuple
from xml.sax.saxutils import escape as _xml_escape

from . import _poe_cycle
from ._poe_cycle import PoeCycle, async_restoring, restoring
from ._read_back import (
    SentWrite,
    description_write,
    membership_write,
    mgmt_ip_write,
)
from .errors import (
    HttpError,
    HttpUnexpectedPageError,
    ProtectedPortError,
    UnsupportedCapabilityError,
    WriteVerificationError,
)
from .http_read import (
    _check_membership_is_for,
    _is_gs105pe_dialect,
    _membership_form,
    _membership_page_name,
    _parse_poe,
    _parse_vlan_ids,
    _require_csrf_hash,
    fastpath_membership_paths,
    vlan_select,
)
from .models import IpMode, VlanMode, poe_cycle_complete
from .protocols.http import forms, goahead, parse
from .protocols.http.endpoints import HtmlDialect, http_spec
from .protocols.http.session import MultipartFile

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

    from .models import PoEStatus, PortSpeed
    from .protocols.http.endpoints import HttpModelSpec, XuiMgmtIpFields
    from .protocols.http.session import AsyncHttpSession, HttpSession
    from .protocols.http.types import (
        FastpathMembership,
        Gs110emxVlanPage,
        XuiListPage,
        XuiRow,
        XuiVlanLayout,
    )
    from .registry import SwitchModel
    from .snmp_write import PoeCycleTimeouts


# Models whose real SSL-certificate upload mechanism is KNOWN but is NOT an HTTP
# form -- it is the FASTPATH ``copy scp://`` file-copy, implemented in this
# library as ``SyncSwitch.upload_certificate_scp`` (these keys are exactly the
# FASTPATH members of ``registry.SCP_CERT_PROFILES``). Keyed by registry model
# key -> a human name for the mechanism. The HTTP writer deliberately raises
# NotImplementedError here, NOT UnsupportedCapabilityError: the hardware
# genuinely CAN load a certificate (just not over this HTTP interface), so
# claiming it is unsupported / has no known mechanism would be a false
# statement -- see ``_reject_known_unimplemented_cert_upload``.
CERT_UPLOAD_KNOWN_UNIMPLEMENTED: Mapping[str, str] = MappingProxyType(
    {
        # The M4300 FASTPATH image takes the cert over SCP (``copy scp://.../
        # cert ...``), not an HTTP form -- a different transport entirely.
        "m4300-24x": "SCP file-copy to the switch (FastpathScpUpdater)",
        "m4300-16x": "SCP file-copy to the switch (FastpathScpUpdater)",
        # gsm7252ps is ALSO a FASTPATH SCP cert switch (in SCP_CERT_PROFILES):
        # its cert upload IS implemented, just over SCP not HTTP. The HTTP
        # writer must therefore NOT claim "no known mechanism" -- it points at
        # the SCP path, exactly like m4300.
        "gsm7252ps": "SCP file-copy to the switch (copy scp://)",
        # NOTE: gs728tpp used to live here, but its GoAhead XML-API upload is now
        # IMPLEMENTED -- see ``_cert_upload_xml`` and ``upload_certificate``'s
        # GOAHEAD_XML dispatch below.
    }
)

# The filename real S3300 firmware is sent (S3300Updater posts the combined
# cert+key PEM as ``certificate.pem``).
_CERT_FILENAME = "certificate.pem"


def _reject_known_unimplemented_cert_upload(model_key: str) -> None:
    """Raise NotImplementedError if ``model_key``'s cert-upload mechanism is
    known-but-unimplemented (see ``CERT_UPLOAD_KNOWN_UNIMPLEMENTED``)."""
    mechanism = CERT_UPLOAD_KNOWN_UNIMPLEMENTED.get(model_key)
    if mechanism is not None:
        raise NotImplementedError(
            f"SSL-certificate upload for {model_key!r} uses {mechanism}, which "
            "this HTTP writer does not perform; use "
            "SyncSwitch.upload_certificate_scp instead"
        )


def _combine_cert_key_pem(cert_pem: str, key_pem: str) -> str:
    """Concatenate the certificate and private-key PEMs into the single file
    S3300 firmware expects (mirrors S3300Updater: ``cert + b"\\n" + key``)."""
    return f"{cert_pem.rstrip(chr(10))}\n{key_pem}"


def _cert_upload_multipart(
    spec: HttpModelSpec, cert_pem: str, key_pem: str
) -> tuple[str, dict[str, str], MultipartFile]:
    """Return the (path, form fields, file part) for ``spec``'s grounded
    SSL-cert upload, or raise UnsupportedCapabilityError if it has none.

    Pure; shared by the sync and async writers so the wire shape (the exact
    field map + combined-PEM file) cannot drift between the two codebases.
    """
    if spec.cert_upload_path is None or spec.cert_upload_file_field is None:
        raise UnsupportedCapabilityError(
            f"model {spec.model_key!r} has no known SSL-certificate upload mechanism"
        )
    payload = MultipartFile(
        field=spec.cert_upload_file_field,
        filename=_CERT_FILENAME,
        content=_combine_cert_key_pem(cert_pem, key_pem).encode(),
        content_type="application/octet-stream",
    )
    return spec.cert_upload_path, dict(spec.cert_upload_form_fields), payload


def _rsa_pkcs1_pair(key_pem: str) -> tuple[str, str]:
    """Convert an RSA private key PEM to the PKCS#1 "traditional" pair the
    GS728TPP GoAhead API requires: ``(private_key_pkcs1, public_key_pkcs1)``.

    Mirrors GS728TPPUpdater._convert_to_rsa_format, but uses the ``cryptography``
    library instead of shelling out to ``openssl rsa -traditional`` /
    ``-RSAPublicKey_out``. The switch accepts ONLY RSA keys, so a non-RSA key
    (EC/Ed25519/DSA) raises ``ValueError`` with a clear message rather than
    posting a body the switch would reject.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    try:
        private_key = serialization.load_pem_private_key(
            key_pem.encode(), password=None
        )
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"could not parse the private key as an unencrypted PEM: {exc}"
        ) from exc
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError(
            "GS728TPP SSL-certificate upload requires an RSA private key; got "
            f"{type(private_key).__name__}"
        )
    private_pkcs1 = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pkcs1 = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.PKCS1,
        )
        .decode()
    )
    return private_pkcs1.strip(), public_pkcs1.strip()


def _build_gs728tpp_cert_xml(cert_pem: str, public_pem: str, private_pem: str) -> str:
    """Build the ``SSLCryptoCertificateImportList`` XML body (mirrors
    GS728TPPUpdater._build_cert_xml, XML-escaping each PEM block)."""

    def esc(text: str) -> str:
        return _xml_escape(text, {'"': "&quot;", "'": "&apos;"})

    return (
        "<?xml version='1.0' encoding='utf-8'?>"
        "<DeviceConfiguration>"
        '<SSLCryptoCertificateImportList action="set">'
        "<Entry><instance>1</instance>"
        f"<certificate>{esc(cert_pem)}</certificate>"
        f"<publicKey>{esc(public_pem)}</publicKey>"
        f"<privateKey>{esc(private_pem)}</privateKey>"
        "</Entry></SSLCryptoCertificateImportList>"
        "</DeviceConfiguration>"
    )


def _cert_upload_xml(
    spec: HttpModelSpec, cert_pem: str, key_pem: str
) -> tuple[str, str]:
    """Return the ``(path, xml_body)`` for ``spec``'s GoAhead XML-API SSL-cert
    upload, or raise UnsupportedCapabilityError if it has no upload endpoint.

    Pure; shared by the sync and async writers so the wire shape (the exact XML
    envelope + PKCS#1 conversion) cannot drift between the two codebases. Raises
    ``ValueError`` (via ``_rsa_pkcs1_pair``) for a non-RSA key.
    """
    if spec.cert_upload_path is None:
        raise UnsupportedCapabilityError(
            f"model {spec.model_key!r} has no known SSL-certificate upload mechanism"
        )
    private_pkcs1, public_pkcs1 = _rsa_pkcs1_pair(key_pem)
    body = _build_gs728tpp_cert_xml(cert_pem.strip(), public_pkcs1, private_pkcs1)
    return spec.cert_upload_path, body


_UPLOAD_STATUS_RE = re.compile(r"<statusCode>(\d+)</statusCode>")
_UPLOAD_STATUS_STRING_RE = re.compile(r"<statusString>([^<]*)</statusString>")


def _check_multipart_cert_response(text: str) -> None:
    """Raise ``HttpError`` unless an S3300 multipart cert-upload response
    reports success.

    The S3300 http_file_download page returns HTTP 200 even on a rejected
    certificate -- the real outcome is in the page BODY (mirrors the certbot
    hook's own check, live-confirmed on 10.1.5.11: a good upload renders
    "SSL PEM Server Certificate file download through HTTP is completed
    successfully"). Anything else (an error string, or the marker missing
    entirely) is surfaced rather than silently swallowed, so a bad cert/key or
    a wrong-endpoint POST can never look like success.
    """
    low = text.lower()
    if "completed successfully" in low:
        return
    err = re.search(r"(error[^<>\n]{0,80})", text, re.IGNORECASE)
    reason = err.group(1).strip() if err else "no 'completed successfully' marker"
    raise HttpError(f"S3300 SSL-certificate upload was not accepted: {reason}")


def _check_goahead_upload_response(text: str) -> None:
    """Raise ``HttpError`` if a GoAhead cert-upload response is not success.

    Success is ``<statusCode>0</statusCode>`` (mirrors GS728TPPUpdater); a
    non-zero code surfaces the ``<statusString>`` the switch returned.
    """
    match = _UPLOAD_STATUS_RE.search(text)
    if match is None:
        raise HttpError(
            "GS728TPP cert upload: response carried no <statusCode> "
            "(unexpected page -- not logged in, or wrong endpoint?)",
            unknown_because="the answer carries no <statusCode>",
        )
    if match.group(1) != "0":
        detail = _UPLOAD_STATUS_STRING_RE.search(text)
        reason = detail.group(1) if detail else "unknown error"
        raise HttpError(
            f"GS728TPP cert upload failed (statusCode={match.group(1)}): {reason}"
        )


#: What is still missing before HTTP ``create_vlan``/``delete_vlan`` can be
#: written for a FASTPATH model. This is a MISSING IMPLEMENTATION, not a device
#: limit: the web UI has a VLAN Configuration page. gsm7252ps and gsm7228ps are
#: absent because their requests are established (``HttpModelSpec.vlan_rows_path``).
#:
#: M4300: the -24X's scripts are captured, but its pages carry their own cell
#: metadata, so the page itself is needed.
#: ``tests/fixtures/http/fastpath_vlan_scripts.json`` lists the scripts by host
#: and SHA-256; the scripts themselves are NETGEAR's and are not included.
FASTPATH_VLAN_WRITE_MISSING: Mapping[str, str] = MappingProxyType(
    {
        "m4300-24x": "the served HTML of its VLAN Configuration page",
        "m4300-16x": (
            "the served HTML of its VLAN Configuration page, and its "
            "NetGearAppJS.js and NetGearGlobalJS.js"
        ),
    }
)


def csrf_write_refusal(spec: HttpModelSpec, model_key: str, op: str) -> str | None:
    """Why no HTTP VLAN writer can serve ``op`` here, or ``None``.

    Read by the writers and by ``capabilities``, so the two cannot drift apart.
    """
    from .protocols.http.endpoints import dialect_has_csrf_hash

    if spec.vlan_rows_path is not None or dialect_has_csrf_hash(spec.html_dialect):
        return None
    missing = FASTPATH_VLAN_WRITE_MISSING.get(model_key)
    if missing is not None:
        return (
            f"model {model_key!r}: HTTP {op} is not implemented. The switch's "
            "web UI offers it, but no capture establishes the request it sends; "
            f"still needed: {missing}"
        )
    return (
        f"model {model_key!r} web UI carries no CSRF 'hash' token, which "
        f"the HTTP {op} writer requires"
    )


def unverified_vlan_write(spec: HttpModelSpec, model_key: str, op: str) -> str | None:
    """Why the facades may not dispatch an implemented ``op`` yet, or ``None``.

    Read by both facades and by ``capabilities``. ``HttpWriter`` itself does not
    check it, so that the write can be driven directly for the live run.
    """
    if spec.vlan_rows_path is None or spec.vlan_rows_verified:
        return None
    return (
        f"model {model_key!r}: HTTP {op} is UNVERIFIED. It is built from the "
        "switch's own page and scripts and has only run against the emulator; "
        "no live write has been run"
    )


def _require_csrf_dialect(spec: HttpModelSpec, model_key: str, op: str) -> None:
    """Refuse a hash-scraping write on a dialect whose pages carry no token.

    This is a CAPABILITY refusal, not a surprise, so it raises
    UnsupportedCapabilityError rather than HttpUnexpectedPageError: the writer
    is built on the Plus form, and MEASURED probes of gsm7252ps and gs110emx
    found no ``<input name="hash">`` anywhere in their write pages. Saying so by
    type is what lets the facade, the capability table and the caller agree --
    and what stops a bare "unexpected page" from reading like a transient fault.
    """
    reason = csrf_write_refusal(spec, model_key, op)
    if reason is not None:
        raise UnsupportedCapabilityError(reason)


#: What is still missing before HTTP ``set_pvid`` can be written for a FASTPATH
#: model. A missing implementation, not a device limit: the switch has the page.
FASTPATH_PVID_WRITE_MISSING: Mapping[str, str] = MappingProxyType(
    {
        "m4300-16x": (
            "the served HTML of its /v1/portPvidConfiguration.html, and its "
            "NetGearAppJS.js and NetGearGlobalJS.js"
        ),
    }
)


def pvid_write_refusal(spec: HttpModelSpec, model_key: str) -> str | None:
    """Why HTTP ``set_pvid`` is not built for this model, or ``None``.

    Read by the writers and by ``capabilities``, so the two cannot drift apart.
    """
    if not _is_fastpath_dialect(spec) or spec.pvid_rows_verified is not None:
        return None
    missing = FASTPATH_PVID_WRITE_MISSING.get(model_key, "a capture of its PVID page")
    return (
        f"model {model_key!r}: HTTP set_pvid is not implemented. The switch's web UI "
        f"offers it, but no capture establishes the request it sends; needs {missing}"
    )


def unverified_pvid_write(spec: HttpModelSpec, model_key: str) -> str | None:
    """Why the facades may not dispatch an implemented ``set_pvid`` yet, or ``None``.

    Read by both facades and by ``capabilities``. ``HttpWriter`` itself does not
    check it, so that the write can be driven directly for the live run.
    """
    if spec.pvid_rows_verified is not False:
        return None
    return (
        f"model {model_key!r}: HTTP set_pvid is UNVERIFIED. It is built from the "
        "switch's own page and scripts and has only run against the emulator"
    )


def _require_pvid_write(spec: HttpModelSpec, model_key: str) -> None:
    refusal = pvid_write_refusal(spec, model_key)
    if refusal is not None:
        raise UnsupportedCapabilityError(refusal)


def _reboot_outcome_unknown(path: str, reply: str) -> HttpUnexpectedPageError:
    """The error for any reply to a reboot: see ``HttpWriter.reboot``."""
    return HttpUnexpectedPageError(
        f"POST {path} was sent, outcome unknown: no reply to a reboot was ever "
        f"captured from this model to compare with. The switch answered: "
        f"{reply[:300]!r}"
    )


def _csrf(html: str) -> str:
    token = parse.parse_csrf_hash(html)
    if token is None:
        raise HttpUnexpectedPageError("no CSRF 'hash' token on page before write")
    return token


def _require_path(model_key: str, path: str | None, op: str) -> str:
    """Return ``path`` or raise honestly if this model's spec has none for ``op``.

    The message says the SPEC has no path rather than "the web UI does not expose
    it", because those are different claims and only the per-model spec entry
    knows which one applies. Some Nones in ``endpoints.py`` are MEASURED absences
    (the gs110emx really has no PoE/LLDP/MAC page -- its own JS publishes 39
    pages, none of them those, and seven probed names each 404), while others are
    simply undiscovered, usually because the switch was unreachable. Asserting a
    device limitation for the second kind is what CLAUDE.md principle 4 forbids,
    so the wording sends the reader to the spec entry, where the evidence -- or
    its absence -- is recorded.
    """
    if path is None:
        raise UnsupportedCapabilityError(
            f"model {model_key!r} has no {op} page in its HTTP endpoint spec "
            "(see protocols/http/endpoints.py for whether that is a measured "
            "absence or an undiscovered page)"
        )
    return path


def _is_fastpath_dialect(spec: HttpModelSpec) -> bool:
    """True for the managed FASTPATH/Cheetah models (gsm7252ps, gsm7228ps/S3300
    and both M4300 SKUs), whose VLAN membership lives on
    ``switching/dot1q/vlan_port_cfg.html`` rather than a Plus-class
    ``8021qMembe.cgi``. Mirrors ``http_read._is_fastpath_dialect``."""
    return spec.html_dialect in (
        HtmlDialect.M4300,
        HtmlDialect.XE_FASTPATH,
        HtmlDialect.S3300,
    )


def _is_xml_api_dialect(spec: HttpModelSpec) -> bool:
    """True for a UI that writes by POSTing an XML body to one endpoint.

    Only the GS728TPP's GoAhead ``wcd`` API today. Kept as a predicate rather
    than an inline dialect comparison so the dispatch reads the same way as
    ``_is_fastpath_dialect`` and a second XML-API model joins in one place.
    """
    return spec.html_dialect is HtmlDialect.GOAHEAD_XML


#: The syslog page's Add/Apply and Delete buttons. Read off the served M4300
#: page: v_4_1_1 "Add" (client-side -- its action array has no target cell, it
#: just reveals the blank row), v_4_2_1 "Apply", v_4_3_1 "Delete", v_4_4_1
#: "Cancel". The APPLY button is what commits a filled template row.
_XUI_SYSLOG_APPLY = "v_4_2_1"
_XUI_SYSLOG_DELETE = "v_4_3_1"


#: The GS110EMX sysInfo name box carries maxlength="20"; its checkValidName()
#: additionally rejects anything outside printable ASCII. Both read off the
#: live page (10.1.5.27, 2026-08-05).
_EMX_NAME_MAX = 20


def _check_goahead_status(text: str, what: str) -> None:
    """Raise ``HttpError`` unless a ``wcd`` write reported success.

    Success is ``<statusCode>0</statusCode>`` -- the same convention the
    GS728TPP certificate upload already checks (it mirrors GS728TPPUpdater).
    A missing statusCode means the POST did not reach a write handler at all
    (not logged in, or wrong endpoint), which must never read as success.
    """
    match = _UPLOAD_STATUS_RE.search(text)
    if match is None:
        raise HttpError(
            f"{what}: response carried no <statusCode> (unexpected page -- "
            "not logged in, or wrong endpoint?)",
            unknown_because="the answer carries no <statusCode>",
        )
    if match.group(1) != "0":
        detail = _UPLOAD_STATUS_STRING_RE.search(text)
        reason = detail.group(1) if detail else "unknown error"
        raise HttpError(f"{what} failed (statusCode={match.group(1)}): {reason}")


def _raise_on_fastpath_err_flag(html: str, what: str) -> None:
    """Surface the switch's OWN rejection of a FASTPATH apply.

    These pages answer HTTP 200 even when they refuse the write and report it in
    two hidden fields the page's ``check_error()`` JS pops up:
    ``err_flag=1`` plus a human ``err_msg``. Without this check the only symptom
    was the generic verify-after-write failure, which hides the reason -- and the
    reason is what a caller needs.

    LIVE example (M4300-24X 10.1.5.13, 2026-07-30): applying membership for a
    port whose ``switchport mode`` is ``access`` returns

        err_flag=1
        err_msg='Unable to set VLAN membership for VLAN ( 4004 )'

    i.e. the FASTPATH precondition that a port only accepts explicit VLAN
    participation while in ``general`` mode. That is a device requirement to be
    reported, not a library limitation to be papered over.
    """
    flag = parse.parse_fastpath_err(html)
    if flag is None:
        return
    raise HttpError(f"switch refused {what}: {flag}")


def _require_fastpath_membership_for(
    page: FastpathMembership, vlan: int, path: str
) -> None:
    """Refuse to act on a membership page showing a DIFFERENT VLAN.

    Without this a rejected VLAN-select POST (the firmware answers by
    re-rendering whichever VLAN was already showing) would have this writer
    apply the caller's change to the WRONG VLAN.
    """
    if page.vlan_id is not None and page.vlan_id != vlan:
        raise HttpUnexpectedPageError(
            f"{path}: asked for VLAN {vlan} but the page shows VLAN "
            f"{page.vlan_id} -- refusing to write to the wrong VLAN"
        )


# FASTPATH XUI column coordinates, read off each page's OWN header row (and
# corroborated by the firmware's per-field metadata, e.g.
# ``xeData.xeleName_1_2_6 = "Admin <br/> Mode"``). Live-confirmed on all four
# managed switches 2026-07-30: the header cell ``id=1_2_6`` reads "Admin Mode"
# on gsm7252ps/gsm7228ps/m4300-24x/m4300-16x alike.
_XUI_PORT_ADMIN = "v_1_2_6"
_XUI_PORT_IFNAME = "v_1_2_1"
# poeInterfaceConfiguration.html. Column 20 is a HIDDEN, WRITE-ONLY enum the
# page never displays -- ``xeData.xp_1_2_20 = "write-only"``,
# ``xeData.xeleName_1_2_20 = "Port Reset"``,
# ``allWebEnums[...] = [ "None","Reset" ]`` -- and the RESET button's action
# array (``xeData.xa_2_1_3``) enables exactly ``1_2_20|g_1_2_20`` while
# disabling every config column, which is how the one page serves both APPLY
# and RESET.
_XUI_POE_IFNAME = "v_1_2_1"
_XUI_POE_ADMIN = "v_1_2_2"
# portPvidConfiguration.html on the gsm7252ps, gsm7228ps and m4300-24x.
_XUI_PVID_IFNAME = "v_1_2_1"
_XUI_PVID = "v_1_2_4"
# ``VlanMemberTag``: hidden and write-only. The m4300-24x serves it empty and its
# scripts fill in ``0`` before they submit; the S3300 serves ``0``; the gsm7252ps page
# does not have it.
_XUI_PVID_MEMBER_TAG = "v_1_2_40"
# VLAN Member and VLAN Tag. Where one of them says that the list is too long to show,
# the scripts of the pages that have them disable both.
_XUI_PVID_LISTS = ("v_1_2_41", "v_1_2_42")
_XUI_LIST_TOO_LONG = "Exceeded data limit to display"
_XUI_PVID_APPLY = "v_3_1_2"
# Current PVID, on the gsm7252ps only: what is in effect, 0 on a port in a LAG.
_XUI_PVID_CURRENT = "v_1_2_9"
_XUI_PVID_CURRENT_FILTERING = "v_1_2_10"
_XUI_PVID_DYNAMIC = "v_1_2_14"
_XUI_PVID_LABELS = {
    _XUI_PVID_IFNAME: "Interface",
    _XUI_PVID: "PVID",
    "v_1_2_5": "Acceptable Frame Types",
    "v_1_2_6": "Ingress Filtering",
    "v_1_2_8": "Port Priority",
    _XUI_PVID_CURRENT: "Current PVID",
    _XUI_PVID_CURRENT_FILTERING: "Current Ingress Filtering",
    "v_1_2_11": "Untagged VLANs",
    "v_1_2_12": "Tagged VLANs",
    "v_1_2_13": "Forbidden VLANs",
    _XUI_PVID_DYNAMIC: "Dynamic VLANs",
    "v_1_2_41": "VLAN Member",
    "v_1_2_42": "VLAN Tag",
}
_XUI_POE_RESET = "v_1_2_20"
_XUI_POE_RESET_VALUE = "Reset"
# The two buttons' own shed lists, read off the firmware's
# ``/scripts/_xe_poeInterfaceConfiguration.js`` (fetched live 2026-07-31 from
# gsm7252ps 10.1.5.22 and gsm7228ps 10.1.5.11). Index 14 of a button's action
# array is its DISABLE set and index 15 its ENABLE set -- ``xuiShed(2, ...)``
# sets ``disabled=true``, so a browser does not submit those inputs for that
# button:
#
#   xeData.xa_2_1_2 (APPLY) disable = "1_2_20|g_1_2_20"
#   xeData.xa_2_1_3 (RESET) disable = "1_2_2|1_2_3|...|1_2_18|g_1_2_2|...|g_1_2_18"
#
# So APPLY submits the config columns without the write-only Port Reset action,
# and RESET submits the Port Reset action without the config columns. Sending
# both at once is what the gsm7252ps error message called out by name -- its
# refusal listed 'Admin <br/> Mode' AND 'Port Reset' together, and dropping
# ``v_1_2_20`` from the apply removed exactly the 'Port Reset' line (live
# 2026-07-31, 10.1.5.22 port 1/0/35).
#
# The RESET set is the UNION of the two firmwares' lists: gsm7252ps stops at
# ``1_2_18`` (its Timer Schedule column 19 and Temperature column 22 stay
# enabled) while gsm7228ps/m4300 also disable ``1_2_19``. A column a row does not
# render is ignored by the builder, so one tuple serves every model.
_XUI_POE_APPLY_OMITS = (_XUI_POE_RESET,)
_XUI_POE_RESET_OMITS = tuple(f"v_1_2_{n}" for n in range(2, 20))
# ``Enable``/``Disable`` are the wire values of both admin-mode columns
# (rendered verbatim in the cells on every model).
_XUI_ENABLE = "Enable"
_XUI_DISABLE = "Disable"


def _xui_enabled(value: bool) -> str:
    return _XUI_ENABLE if value else _XUI_DISABLE


def _fastpath_ifnames(port: int) -> tuple[str, ...]:
    """The ifName spellings a FASTPATH page may use for physical ``port``.

    Two are in live use and they are NOT interchangeable: the Fully-Managed and
    M4300 firmwares write ``1/0/36`` while the Smart-Managed-Pro S3300 writes
    ``1/g12`` (and ``1/xg49`` for its 10G ports). Both are tried rather than
    keyed off the dialect, because the row is then confirmed by MATCHING the
    device's own cell -- never by computing a row index from the port number,
    which would address the wrong row on any page whose row order differs from
    port order (the PoE page of a 52-port switch has only 48 rows).
    """
    return (f"1/0/{port}", f"1/g{port}", f"1/xg{port}")


def _pvid_changes(row: XuiRow, vlan: int) -> dict[str, str]:
    """The columns a PVID write sets in ``row``."""
    changes = {_XUI_PVID: str(vlan)}
    if row.field(_XUI_PVID_MEMBER_TAG) is not None:
        changes[_XUI_PVID_MEMBER_TAG] = "0"
    return changes


def _pvid_omits(row: XuiRow) -> tuple[str, ...]:
    """The columns of ``row`` that its page would not send back with a new PVID."""
    too_long = any(row.field(c) == _XUI_LIST_TOO_LONG for c in _XUI_PVID_LISTS)
    return _XUI_PVID_LISTS if too_long else ()


def _vlan_ids(shown: str | None) -> frozenset[int] | None:
    """The VLANs of a cell like ``1,4-7``, or ``None`` if it is not such a list."""
    if shown is None:
        return None
    if shown == "None":
        return frozenset()
    if not re.fullmatch(r"\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*", shown):
        return None
    ids: set[int] = set()
    for part in shown.split(","):
        first, _, last = part.partition("-")
        ids.update(range(int(first), int(last or first) + 1))
    return frozenset(ids)


def _pvid_cell_is_fine(before: XuiRow, after: XuiRow, column: str) -> bool:
    """Whether ``column`` of a port's PVID row is unchanged, or changes by itself.

    ASSUMED, from what the columns are: none was seen to do it. Links and LAGs come
    and go during a write, and GVRP adds and removes VLANs, so these may differ:

    * Current Ingress Filtering and Dynamic VLANs, which show only what is in effect.
    * Current PVID, but only to 0, as on a port in a LAG, or to the port's PVID.
    * A VLAN in a VLAN list that Dynamic VLANs names before or after.

    ``VlanMemberTag`` is write-only and shows nothing.
    """
    old, new = before.field(column), after.field(column)
    if old == new or column in (
        _XUI_PVID_CURRENT_FILTERING,
        _XUI_PVID_DYNAMIC,
        _XUI_PVID_MEMBER_TAG,
    ):
        return old is not None and new is not None
    if column == _XUI_PVID_CURRENT:
        return new in ("0", after.field(_XUI_PVID))
    if column in ("v_1_2_11", "v_1_2_12", *_XUI_PVID_LISTS):
        was, now = _vlan_ids(old), _vlan_ids(new)
        if was is not None and now is not None:
            dynamic: frozenset[int] = frozenset()
            for row in (before, after):
                dynamic |= _vlan_ids(row.field(_XUI_PVID_DYNAMIC)) or frozenset()
            return was ^ now <= dynamic
    return False


def _verify_xui_pvids(
    before: XuiListPage, after: XuiListPage, target: XuiRow, port: int, vlan: int
) -> None:
    """Raise unless ``port`` has PVID ``vlan`` and every other cell is as it was.

    Every row of the page, since the request sends back more of the port than its
    PVID. See ``_pvid_cell_is_fine`` for the cells that may change by themselves.
    """

    def by_port(page: XuiListPage) -> dict[str, XuiRow]:
        return {row.field(_XUI_PVID_IFNAME) or row.prefix: row for row in page.rows}

    rows, now = by_port(before), by_port(after)
    name = target.field(_XUI_PVID_IFNAME) or target.prefix
    found = now[name].field(_XUI_PVID) if name in now else None
    was: dict[str, str | None] = {}
    got: dict[str, str | None] = {}
    if found != str(vlan):
        was[f"{name} PVID"], got[f"{name} PVID"] = target.field(_XUI_PVID), found
    if len(before.rows) != len(after.rows):
        was["rows"], got["rows"] = str(len(before.rows)), str(len(after.rows))
    for other in rows.keys() ^ now.keys():
        was[other] = "shown" if other in rows else None
        got[other] = "shown" if other in now else None
    for other in rows.keys() & now.keys():
        old, new = rows[other], now[other]
        columns = {k.removeprefix(old.prefix) for k in old.fields}
        columns |= {k.removeprefix(new.prefix) for k in new.fields}
        for column in columns:
            if (other, column) == (name, _XUI_PVID):
                continue
            if not _pvid_cell_is_fine(old, new, column):
                cell = f"{other} {_XUI_PVID_LABELS.get(column, column)}"
                was[cell], got[cell] = old.field(column), new.field(column)
    if not got:
        return
    others = "; ".join(
        f"{cell} went from {was[cell]!r} to {got[cell]!r}"
        for cell in sorted(got)
        if cell != f"{name} PVID"
    )
    what = f"PVID for port {port} "
    if found != str(vlan):
        what += f"did not read back as {vlan} on {before.action}"
        what += f", and more changed: {others}" if others else ""
    else:
        what += f"is {vlan}, but more changed than was asked: {others}"
    raise WriteVerificationError(what, before=was, after=got)


def _find_xui_row(page: XuiListPage, port: int, column: str, what: str) -> XuiRow:
    """The row of ``page`` whose ``column`` names physical ``port``, or raise."""
    for ifname in _fastpath_ifnames(port):
        row = page.row_for(column, ifname)
        if row is not None:
            return row
    rendered = sorted(str(r.field(column)) for r in page.rows)
    raise UnsupportedCapabilityError(
        f"{what}: port {port} is not on this page (it renders {rendered!r})"
    )


def _gs110emx_hidden_mem_with(
    html: str, port: int, mode: VlanMode, port_count: int, page: str
) -> tuple[VlanMode, str]:
    """``(this port's current mode, the page's hiddenMem with it set to mode)``.

    Only this port's code is replaced in the string the DEVICE rendered; nothing
    is rebuilt from parsed state, so every other position goes back exactly as
    it came.
    """
    if not 1 <= port <= port_count:
        raise ValueError(
            f"{page}: port {port} is not one of this switch's {port_count} ports"
        )
    states = parse.parse_membership(html, port_count, page=page)
    raw = parse.parse_hidden_mem(html, page=page)
    code = forms.membership_hidden_mem({1: mode}, 1)
    return states[port], raw[: port - 1] + code + raw[port:]


def _check_gs110emx_membership_apply(
    html: str, vlan: int, port: int, mode: VlanMode, page: str
) -> None:
    """Raise if a GS110EMX refused a membership apply.

    The refusal is an HTTP 200 with the page re-rendered UNCHANGED and the
    reason in ``errMsg``. MEASURED 2026-10-14 on gs110emx1 (10.1.5.25, firmware
    1.0.2.8), excluding port 2 from VLAN 4001 while its PVID was 4001:

        errMsg='You can not remove port 2 from this VLAN. Change its PVID first!'

    That is a device precondition to report in the device's words, not one to
    work around by moving the PVID on the caller's behalf.

    An EMPTY reply is not a refusal here. Empty replies were only measured for
    POSTs carrying no ``hiddenMem``, so one to an Apply does not say whether the
    change was made: the caller's read-back decides.
    """
    err = parse.parse_gs110emx_err_msg(html)
    if err:
        raise HttpError(
            f"{page}: switch refused VLAN {vlan} port {port} -> {mode.value}; "
            f"it said: {err!r}"
        )


def _empty_apply_reply_note(reply: str) -> str:
    """What to add to a failed verification when the Apply got an empty reply."""
    if reply.strip():
        return ""
    return f"; the switch answered the Apply with an empty body ({len(reply)} bytes)"


# The page's own limit on the id: ``checkForNumber(1,4094,event,this)``.
_GS110EMX_VLAN_MAX = 4094


def _require_gs110emx_vlan_id(vlan: int) -> None:
    """Refuse an id no VLAN write may name, before anything is requested."""
    if not 1 <= vlan <= _GS110EMX_VLAN_MAX:
        raise ValueError(f"VLAN {vlan} is out of range: 1 to {_GS110EMX_VLAN_MAX}")
    if vlan == 1:
        raise ValueError("VLAN 1 is the default VLAN: it is not created or deleted")


def _gs110emx_vlan_add_body(page: Gs110emxVlanPage, vlan: int) -> dict[str, str]:
    if vlan in page.vlans:
        raise HttpUnexpectedPageError(f"VLAN {vlan} already exists")
    return forms.gs110emx_vlan_add_form(page, vlan=vlan)


def _gs110emx_vlan_delete_body(page: Gs110emxVlanPage, vlan: int) -> dict[str, str]:
    if vlan not in page.vlans:
        raise HttpUnexpectedPageError(f"VLAN {vlan} not present to delete")
    return forms.gs110emx_vlan_delete_form(page, vlan=vlan)


def _require_no_gs110emx_pvid(html: str, vlan: int, port_count: int) -> None:
    """Refuse to delete a VLAN that is still some port's PVID.

    MEASURED for a membership change only: the switch will not take a port out of
    the VLAN its PVID names. That it treats a delete the same way is assumed, so
    the writer does not leave it to the switch.
    """
    pvids = dict(parse.parse_gs110emx_pvids(html))
    if set(pvids) != set(range(1, port_count + 1)):
        raise HttpUnexpectedPageError(
            f"vlan_pvidsetting.html: shows ports {sorted(pvids)}, not 1 to "
            f"{port_count}; cannot tell whether VLAN {vlan} is still a PVID"
        )
    users = sorted(port for port, pvid in pvids.items() if pvid == vlan)
    if users:
        raise HttpError(
            f"VLAN {vlan} is still the PVID of port(s) "
            f"{', '.join(map(str, users))}; change that first. Nothing was sent"
        )


def _gs110emx_vlan_changes(before: Gs110emxVlanPage, after: Gs110emxVlanPage) -> str:
    """What differs between two readings of the VLAN page, or ``""``."""
    changes = [
        f"VLAN {vid}: {before.vlans.get(vid, 'absent')!r} -> "
        f"{after.vlans.get(vid, 'absent')!r}"
        for vid in sorted({*before.vlans, *after.vlans})
        if before.vlans.get(vid) != after.vlans.get(vid)
    ]
    if after.status != before.status:
        changes.insert(0, f"802.1Q VLANs: {before.status!r} -> {after.status!r}")
    return "; ".join(changes)


def _gs110emx_said(reply: str) -> str:
    """The end of an error about a write that the switch answered with ``reply``."""
    err = parse.parse_gs110emx_err_msg(reply)
    return f". The switch said: {err!r}" if err else ""


def _check_gs110emx_vlan_write(
    before: Gs110emxVlanPage,
    after: Gs110emxVlanPage,
    expected: dict[int, str],
    what: str,
    reply: str,
) -> None:
    """Raise unless the switch accepted the write and did that and nothing else.

    Every VLAN's id and ports and the page's 802.1Q status are compared, not just
    the one VLAN: this page can also erase all of them. That holds for a refusal
    too. The form carries the 802.1Q status, so the switch might refuse the VLAN and
    still act on the rest; the caller hears both. ``reply`` is the answer to the
    write and ``after`` the page read afterwards.
    """
    err = parse.parse_gs110emx_err_msg(reply)
    changes = _gs110emx_vlan_changes(before, after)
    if err and not changes:
        raise HttpError(f"Cf8021q.html: switch refused to {what}; it said: {err!r}")
    if err or (after.status, after.vlans) != (before.status, expected):
        said = (
            f"the switch refused, saying {err!r}, but the VLAN table changed"
            if err
            else "the VLAN table did not read back as expected"
        )
        raise WriteVerificationError(
            f"{what}: {said}{_empty_apply_reply_note(reply)} "
            f"(changes: {changes or 'none'})",
            before=(before.status, before.vlans),
            after=(after.status, after.vlans),
        )


def _check_gs110emx_apply(text: str, what: str) -> None:
    """Raise unless a GS110EMX AJAX apply answered ``SUCCESS``.

    That page's own JS keys off exactly this: ``if (resText != "SUCCESS")`` it
    renders the error. The response is a bare body on an HTTP 200, so without
    this check a rejected write would look like a successful one.
    """
    if text.strip().upper().startswith("SUCCESS"):
        return
    raise HttpError(f"switch refused {what}: {text.strip()[:200]!r}")


def _require_xui_mgmt_fields(spec: HttpModelSpec) -> tuple[str, XuiMgmtIpFields]:
    """``(page path, field map)`` for this model's mgmt-IP write, or raise."""
    if spec.mgmt_ip_path is None or spec.mgmt_ip_fields is None:
        raise UnsupportedCapabilityError(
            f"model {spec.model_key!r} has no known web management-IP form "
            "(no mgmt_ip_path/mgmt_ip_fields in its endpoint spec)"
        )
    return spec.mgmt_ip_path, spec.mgmt_ip_fields


def _mgmt_ip_changes(
    fields: XuiMgmtIpFields, address: str, netmask: str, gateway: str
) -> dict[str, str]:
    """The field overrides for a STATIC mgmt-IP apply.

    The method field is set FIRST in the dict on purpose -- these forms are
    ordinary urlencoded bodies, but the firmware's own page switches the address
    boxes from disabled to enabled when the method radio changes (the page's
    ``xa_1_5_3`` / ``xa_1_8_1`` action arrays), so a body that says "static" is
    what makes the three address fields meaningful at all. Sending the addresses
    while the method still says DHCP is the FASTPATH ordering mistake principle
    4 warns about.
    """
    return {
        fields.mode: fields.static_value,
        fields.address: address,
        fields.netmask: netmask,
        fields.gateway: gateway,
    }


def _poe_reset_button(page: XuiListPage, model_key: str) -> str:
    """The PoE page's reset/power-cycle button field.

    ``v_2_1_3`` on every managed model, but its LABEL differs (``RESET`` on the
    gsm72xx pages, ``Power Cycle Port(s)`` on both M4300s -- live 2026-07-30),
    which is why only the field name is a constant and the value is echoed from
    the page. Raises if the page has no such button rather than inventing one.
    """
    if "v_2_1_3" not in page.buttons:
        raise UnsupportedCapabilityError(
            f"model {model_key!r} PoE page has no reset button "
            f"(it renders {sorted(page.buttons)!r})"
        )
    return "v_2_1_3"


# The VLAN Configuration page's own limits, from its validation messages:
# "The valid range is 1 to 4093" and "Name string may include alphabetic,
# numeric, dash, blank-space or underscore characters only. Size of the name
# string must be less than or equal to 32 characters."
_XUI_VLAN_MAX = 4093
_XUI_VLAN_NAME_RE = re.compile(r"[A-Za-z0-9 _-]{0,32}")


class _XuiVlanState(NamedTuple):
    """Everything a VLAN Configuration page shows that a write could change."""

    #: ``{VLAN id: (name, type)}``
    vlans: dict[str, tuple[str | None, str | None]]
    #: The page-level settings, and the reset control.
    settings: dict[str, str]


def _xui_vlan_state(page: XuiListPage) -> _XuiVlanState:
    vlans: dict[str, tuple[str | None, str | None]] = {}
    for row in page.rows:
        vid = row.field("v_2_1_1")
        if vid is None or vid in vlans:
            raise HttpUnexpectedPageError(
                f"{page.action}: row {row.prefix!r} shows VLAN id {vid!r}, which is "
                "missing or shown twice"
            )
        vlans[vid] = (row.field("v_2_1_2"), row.field("v_2_1_3"))
    return _XuiVlanState(vlans, dict(page.nav))


def _xui_vlan_layout(spec: HttpModelSpec) -> XuiVlanLayout:
    layout = spec.vlan_rows_layout
    if layout is None:
        raise UnsupportedCapabilityError(
            f"model {spec.model_key!r}: what its VLAN Configuration page sends is "
            "not recorded"
        )
    return layout


def _xui_vlan_add_body(
    page: XuiListPage, layout: XuiVlanLayout, vlan: int, name: str
) -> dict[str, str]:
    """The ADD body, after the checks the web page makes before submitting."""
    if not 1 <= vlan <= _XUI_VLAN_MAX:
        raise ValueError(f"VLAN {vlan} is out of range: 1 to {_XUI_VLAN_MAX}")
    if _XUI_VLAN_NAME_RE.fullmatch(name) is None:
        raise ValueError(
            f"VLAN name {name!r}: this web UI takes up to 32 letters, digits, "
            "dashes, spaces and underscores"
        )
    if not name and not layout.sends_blank_name:
        raise ValueError(
            f"VLAN {vlan}: this web UI cannot create a VLAN without a name. Its page "
            f"fills in 'VLAN{vlan:04d}'; pass that name to get the same"
        )
    if str(vlan) in _xui_vlan_state(page).vlans:
        raise HttpUnexpectedPageError(f"VLAN {vlan} already exists")
    try:
        return forms.xui_vlan_add_form(page, layout=layout, vlan=vlan, name=name)
    except KeyError as exc:
        raise HttpUnexpectedPageError(str(exc.args[0])) from exc


def _xui_vlan_delete_body(
    page: XuiListPage, layout: XuiVlanLayout, vlan: int
) -> dict[str, str]:
    row = page.row_for("v_2_1_1", str(vlan))
    if row is None:
        raise HttpUnexpectedPageError(f"VLAN {vlan} not present to delete")
    kind = row.field("v_2_1_3")
    if kind != "Static":
        raise UnsupportedCapabilityError(
            f"VLAN {vlan} has type {kind!r}; only the request that deletes a "
            "'Static' VLAN is established for this web UI"
        )
    try:
        return forms.xui_vlan_delete_form(page, row, layout=layout)
    except KeyError as exc:
        raise HttpUnexpectedPageError(str(exc.args[0])) from exc


def _verify_xui_vlans(
    before: _XuiVlanState,
    after: _XuiVlanState,
    expected: _XuiVlanState,
    what: str,
    answer: str,
) -> None:
    """Raise unless the whole page reads back exactly as ``expected``.

    Every VLAN's id, name and type, and the page's settings, not just the one
    VLAN: this page can also erase all of them, and every write sends the settings
    back, so a write that changed anything else must not pass. ``answer`` is the
    reply to the write, quoted when it was not one of this UI's pages.
    """
    if after != expected:
        odd = "" if "err_flag" in answer else f"; it answered {answer[:80]!r}"
        raise WriteVerificationError(
            f"{what}: the VLAN table did not read back as expected{odd}",
            before=before,
            after=after,
        )


def _require_membership_is_for(spec: HttpModelSpec, html: str, vlan: int) -> None:
    """The reader's wrong-VLAN check, and a page naming no VLAN is refused too.

    The reader tolerates that; a write must not, since it would replace
    ``vlan``'s ports with those of a page that may be any VLAN's.
    """
    _check_membership_is_for(spec, html, vlan)
    if parse.parse_selected_vlan(html) is None:
        raise HttpUnexpectedPageError(
            f"{spec.vlan_membership_path}: asked for VLAN {vlan} but the page does "
            "not say which VLAN it shows, so its ports cannot be trusted to be "
            f"VLAN {vlan}'s. Its VLAN options: {parse.vlan_options(html)}"
        )


def _vlan_checkbox_index(html: str, vlan: int) -> int | None:
    for m in re.finditer(r'name="vlanck(\d+)"[^>]*value="(\d+)"', html):
        if int(m.group(2)) == vlan:
            return int(m.group(1))
    return None


class HttpWriter:
    def __init__(
        self,
        session: HttpSession,
        model: SwitchModel,
        *,
        protected_ports: frozenset[int] = frozenset(),
    ) -> None:
        self._spec = http_spec(model)
        self.session = session
        self.model = model
        self.protected_ports = protected_ports

    def _guard(self, port: int, force: bool) -> None:
        if port in self.protected_ports and not force:
            raise ProtectedPortError(
                f"port {port} is protected on {self.model.key!r}; pass force=True"
            )

    # --- GoAhead XML API (GS728TPP) ---------------------------------------
    #
    # Every write on this UI is one POST of an XML body to a single endpoint;
    # the object name and action verb inside the body select the operation.
    # See protocols/http/goahead.py for where that wire shape comes from.

    def _goahead_write(
        self, body: str, what: str, *, within: float | None = None
    ) -> None:
        path = _require_path(
            self.model.key, self._spec.xml_write_path, "XML-API write endpoint"
        )
        _check_goahead_status(self.session.post_xml(path, body, within=within), what)

    def _goahead_membership(
        self,
    ) -> dict[int, tuple[frozenset[int], frozenset[int]]]:
        """``{vlan: (tagged, untagged)}`` as the switch reports it right now.

        Read from the per-port page the reader already uses: each port's inline
        JoinVLANList carries the complete membership, so this is the same view
        ``get_vlans`` is built from -- verification cannot pass against a
        different projection than the one callers see.
        """
        path = _require_path(
            self.model.key, self._spec.pvid_path, "port VLAN membership"
        )
        return parse.parse_goahead_port_vlan_membership(self.session.get_page(path))

    def _goahead_mode_of(self, vlan: int, port: int) -> VlanMode:
        tagged, untagged = self._goahead_membership().get(
            vlan, (frozenset(), frozenset())
        )
        if port in untagged:
            return VlanMode.UNTAGGED
        if port in tagged:
            return VlanMode.TAGGED
        return VlanMode.EXCLUDED

    def _goahead_vlan_ids(self) -> set[int]:
        path = _require_path(self.model.key, self._spec.vlan_config_path, "VLAN config")
        return set(parse.parse_goahead_vlan_names(self.session.get_page(path)))

    def _require_vlan_exists(self, vlan: int) -> None:
        """Refuse a PVID pointing at a VLAN this switch does not have.

        A precondition, so nothing is sent. The device will not catch it:
        MEASURED on the GS728TPP (10.2.5.10, firmware 6.0.1.30) an unknown PVID
        is ACCEPTED and reads back, creating no VLAN -- so verify-after-write
        passes while the port is left pointing at a VLAN that is not there.

        Skipped where this UI cannot enumerate VLANs at all (no vlan_config
        page): refusing on a list we cannot read would be worse than the risk.
        """
        if self._spec.vlan_config_path is None:
            return
        page = self.session.get_page(self._spec.vlan_config_path)
        known = (
            set(parse.parse_goahead_vlan_names(page))
            if _is_xml_api_dialect(self._spec)
            else set(_parse_vlan_ids(self._spec, page))
        )
        if vlan not in known:
            raise HttpUnexpectedPageError(
                f"VLAN {vlan} does not exist (known: {sorted(known)})"
            )

    def _goahead_create_vlan(self, vlan: int, name: str) -> None:
        before = self._goahead_vlan_ids()
        write = SentWrite(f"creation of VLAN {vlan}", sorted(before))
        with write.step():
            self._goahead_write(
                goahead.vlan_create_body(vlan, name), f"create VLAN {vlan}"
            )
        with write.read_back():
            after = self._goahead_vlan_ids()
        if vlan not in after:
            raise WriteVerificationError(
                f"VLAN {vlan} was not created",
                before=sorted(before),
                after=sorted(after),
            )

    def _goahead_delete_vlan(self, vlan: int) -> None:
        before = self._goahead_vlan_ids()
        write = SentWrite(f"deletion of VLAN {vlan}", sorted(before))
        with write.step():
            self._goahead_write(goahead.vlan_delete_body(vlan), f"delete VLAN {vlan}")
        with write.read_back():
            after = self._goahead_vlan_ids()
        if vlan in after:
            raise WriteVerificationError(
                f"VLAN {vlan} was not deleted",
                before=sorted(before),
                after=sorted(after),
            )

    def _goahead_poe_rearm(
        self,
        port: int,
        *,
        timeouts: PoeCycleTimeouts | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Power-cycle ``port`` by driving its adminEnable off then on.

        This UI publishes NO PoE reset control -- ``Behaviour/UnitsPoe.js`` has
        no reset/cycle/reboot action and the page's only buttons are Refresh,
        Cancel and Apply -- so a power cycle is an admin re-arm of the same
        field. That is not an invention: it is the mechanism SnmpWriter already
        uses on agents with no reset column, and it is what the switch itself
        can be made to do.

        Two SEPARATE writes, each verified, then a poll for the port to come
        back, using the same recovery rule as every other backend
        (``models.poe_cycle_complete``). A cycle that succeeds ends with PoE on,
        even if it was off before. One that fails or is interrupted restores what
        was there: see ``_poe_cycle``.
        """
        from .snmp_write import PoeCycleTimeouts

        limits = timeouts or PoeCycleTimeouts()
        before = self._poe_status(port)
        write = SentWrite(f"PoE power cycle of port {port}", before)

        def restore(on: bool) -> None:
            self._goahead_write(
                goahead.poe_admin_body(goahead.port_interface_name(port), on),
                f"PoE port {port} admin -> {on}",
                within=_poe_cycle.RESTORE_LIMIT,
            )

        def status() -> PoEStatus | None:
            with write.read_back():
                return self._poe_status(port)

        cycle = PoeCycle(self.model.key, port, before, write)
        with restoring(cycle, restore):
            with write.step("PoE off"):
                self._goahead_poe_admin(port, on=False)
            cycle.on_sent = True
            with write.step("PoE on"):
                self._goahead_poe_admin(port, on=True)
            deadline = clock() + limits.on_timeout
            while not poe_cycle_complete(before, status()):
                if clock() >= deadline:
                    raise WriteVerificationError(
                        f"PoE port {port} did not come back after the power cycle "
                        f"within {limits.on_timeout}s",
                        before=before,
                        after=status(),
                    )
                sleep(limits.poll_interval)

    def _poe_status(self, port: int) -> PoEStatus | None:
        path = _require_path(self.model.key, self._spec.poe_status_path, "PoE status")
        rows = _parse_poe(self.model, self._spec, self.session.get_page(path))
        return next((r for r in rows if r.port == port), None)

    def _goahead_poe_admin(self, port: int, on: bool) -> None:
        before = self._poe_admin(port)
        write = SentWrite(f"PoE admin of port {port} -> {on}", before)
        with write.step():
            self._goahead_write(
                goahead.poe_admin_body(goahead.port_interface_name(port), on),
                f"PoE port {port} admin -> {on}",
            )
        with write.read_back():
            after = self._poe_admin(port)
        if after != on:
            raise WriteVerificationError(
                f"PoE port {port} did not read back as on={on}",
                before=before,
                after=after,
            )

    def _set_goahead_port_enabled(self, path: str, port: int, enabled: bool) -> None:
        """Port admin state through the ports page's ``Standard802_3List``.

        ``path`` is the page the state is read back from -- the same one
        ``get_ports`` uses -- while the write itself goes to the single wcd
        endpoint like every other write on this UI.
        """
        before = next(
            (
                p.admin_enabled
                for p in parse.parse_goahead_ports(self.session.get_page(path))
                if p.port == port
            ),
            None,
        )
        write = SentWrite(f"admin state of port {port} -> {enabled}", before)
        with write.step():
            self._goahead_write(
                goahead.port_config_body(
                    goahead.port_interface_name(port), port, admin_enabled=enabled
                ),
                f"port {port} admin -> {enabled}",
            )
        with write.read_back():
            after = next(
                (
                    p.admin_enabled
                    for p in parse.parse_goahead_ports(self.session.get_page(path))
                    if p.port == port
                ),
                None,
            )
        if after is not enabled:
            raise WriteVerificationError(
                f"port {port} did not read back as enabled={enabled}",
                before=before,
                after=after,
            )

    def set_port_description(
        self, port: int, description: str, *, force: bool = False
    ) -> None:
        """Label a port through the ports page's ``interfaceDescription``.

        XML-API only for now: that page carries the field and the read side
        already parses it. The FASTPATH XUI port pages have a description column
        too, but its cell id has not been captured, and guessing one would post
        into an unknown cell.
        """
        self._guard(port, force)
        if not _is_xml_api_dialect(self._spec):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: no HTTP port-description write is "
                "built for this web UI dialect"
            )
        path = _require_path(
            self.model.key, self._spec.dashboard_path, "the ports page"
        )

        def described(body: str) -> str | None:
            rows = parse.parse_goahead_ports(body)
            return next((p.description for p in rows if p.port == port), None)

        before = described(self.session.get_page(path))
        write = description_write(port, description, before)
        with write.step():
            self._goahead_write(
                goahead.port_config_body(
                    goahead.port_interface_name(port), port, description=description
                ),
                f"port {port} description",
            )
        with write.read_back():
            after = described(self.session.get_page(path))
        want = description or None
        if after != want:
            raise WriteVerificationError(
                f"description for port {port} did not read back as {want!r}",
                before=before,
                after=after,
            )

    def _set_goahead_membership(self, vlan: int, port: int, mode: VlanMode) -> None:
        before = self._goahead_mode_of(vlan, port)
        write = membership_write(vlan, port, mode, before)
        with write.step():
            self._goahead_write(
                goahead.vlan_membership_body(
                    vlan, goahead.port_interface_name(port), mode
                ),
                f"VLAN {vlan} membership for port {port} -> {mode.value}",
            )
        with write.read_back():
            after = self._goahead_mode_of(vlan, port)
        if after is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value}",
                before=before,
                after=after,
            )

    def set_poe(self, port: int, on: bool, *, force: bool = False) -> None:
        # The XML-API check comes BEFORE the page requirement: that UI has no
        # per-op write page at all (one wcd endpoint, the body selects the op),
        # so demanding ``poe_config_path`` would refuse a write that works.
        if _is_xml_api_dialect(self._spec):
            self._guard(port, force)
            self._goahead_poe_admin(port, on)
            return
        path = _require_path(
            self.model.key, self._spec.poe_config_path, "web PoE config"
        )
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            self._xui_poe_admin(path, port, on)
            return
        before = self._poe_admin(port)
        page = self.session.get_page(path)
        form = forms.poe_apply_form(
            port=port, on=on, is_epx=self._spec.is_epx_poe, csrf_hash=_csrf(page)
        )
        write = SentWrite(f"PoE admin of port {port} -> {on}", before)
        with write.step():
            self.session.post_form(path, form)
        with write.read_back():
            after = self._poe_admin(port)
        if after != on:
            raise WriteVerificationError(
                f"PoE port {port} did not read back as on={on}",
                before=before,
                after=after,
            )

    def _xui_poe_admin(self, path: str, port: int, on: bool) -> None:
        """FASTPATH PoE admin mode through ``poeInterfaceConfiguration.html``.

        LIVE-PROVEN on gsm7228ps 10.1.5.11 (port ``1/g12``), m4300-16x
        10.1.5.20:49152 (port 1/0/15) 2026-07-30 and gsm7252ps 10.1.5.22 (port
        1/0/35) 2026-07-31, by driving this exact form builder through a real
        change and reading it back.

        The gsm7252ps needed two corrections the other two firmwares tolerated,
        both of them the page's own doing rather than the device's: its list
        ``nav`` block must ride along (see ``forms.xui_row_apply_form``), and the
        write-only Port Reset column must NOT (see ``_XUI_POE_APPLY_OMITS``).
        """
        page = parse.parse_xui_list_page(self.session.get_page(path), page=path)
        row = _find_xui_row(page, port, _XUI_POE_IFNAME, f"{self.model.key!r} PoE")
        before = row.field(_XUI_POE_ADMIN)
        write = SentWrite(f"PoE admin of port {port} -> {on}", before)
        with write.step():
            applied = self.session.post_form(
                page.action,
                forms.xui_row_apply_form(
                    page,
                    row,
                    {_XUI_POE_ADMIN: _xui_enabled(on)},
                    button="v_2_1_2",
                    omit=_XUI_POE_APPLY_OMITS,
                ),
            )
            _raise_on_fastpath_err_flag(applied, f"PoE port {port} admin -> {on}")
        with write.read_back():
            after = self._poe_admin(port)
        if after != on:
            raise WriteVerificationError(
                f"PoE port {port} did not read back as on={on} on {path}",
                before=before,
                after=after,
            )

    def cycle_poe(
        self,
        port: int,
        *,
        force: bool = False,
        timeouts: PoeCycleTimeouts | None = None,
    ) -> None:
        if _is_xml_api_dialect(self._spec):
            # This UI has no reset control at all, so a cycle is an admin
            # re-arm -- and unlike the reset-button dialects it CAN be verified,
            # so the timeouts are honoured rather than discarded.
            self._guard(port, force)
            self._goahead_poe_rearm(port, timeouts=timeouts)
            return
        # timeouts accepted-but-unused: matches SnmpWriter/NsdpWriter so the
        # facade's SnmpWriter | NsdpWriter | HttpWriter union call site typechecks.
        del timeouts
        path = _require_path(
            self.model.key, self._spec.poe_config_path, "web PoE config"
        )
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            self._xui_poe_reset(path, port)
            return
        page = self.session.get_page(path)
        write = SentWrite(f"PoE power cycle of port {port}")
        with write.step():
            self.session.post_form(
                path, forms.poe_reset_form(port=port, csrf_hash=_csrf(page))
            )

    def clear_poe_fault(
        self,
        port: int,
        *,
        force: bool = False,
        timeouts: PoeCycleTimeouts | None = None,
    ) -> None:
        """Clear a PoE fault on ``port`` by re-running the port's PoE detection.

        On the managed FASTPATH models this is the page's own hidden write-only
        "Port Reset" column driven by its RESET button -- the same mechanism the
        CLI backend uses (``poe reset``) and the same one ``SnmpWriter`` emulates
        with an admin off/on re-arm. On the Plus-class CGI UI it is the
        ``PoEPortConfig.cgi`` reset form, identical to ``cycle_poe``: a Plus
        switch has no separate "clear fault" action, the fault clears when
        detection re-runs.
        """
        if _is_xml_api_dialect(self._spec):
            # Same admin re-arm as cycle_poe -- this UI has no separate
            # clear-fault action either, and a fault clears when detection
            # re-runs (exactly as on the Plus CGI UI).
            self._guard(port, force)
            self._goahead_poe_rearm(port, timeouts=timeouts)
            return
        del timeouts  # accepted-but-unused; uniform writer surface (see cycle_poe).
        path = _require_path(
            self.model.key, self._spec.poe_config_path, "web PoE config"
        )
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            self._xui_poe_reset(path, port)
            return
        page = self.session.get_page(path)
        write = SentWrite(f"PoE fault clear on port {port}")
        with write.step():
            self.session.post_form(
                path, forms.poe_reset_form(port=port, csrf_hash=_csrf(page))
            )

    def _xui_poe_reset(self, path: str, port: int) -> None:
        """Press the FASTPATH PoE page's per-port RESET for ``port``.

        No verify-after-write, and that is not an omission: ``v_1_2_20`` is a
        WRITE-ONLY field (``xeData.xp_1_2_20 = "write-only"``) that re-runs PD
        detection -- it has no persistent state to read back, exactly like
        ``cycle_poe`` on every other backend. What IS checked is the page's own
        ``err_flag``/``err_msg``, so a refusal is raised rather than swallowed.

        The body carries the Port Reset action WITHOUT the config columns, which
        is what the RESET button's own shed list says (``_XUI_POE_RESET_OMITS``):
        a reset must not double as a rewrite of Admin Mode / priority / limits.
        """
        page = parse.parse_xui_list_page(self.session.get_page(path), page=path)
        row = _find_xui_row(page, port, _XUI_POE_IFNAME, f"{self.model.key!r} PoE")
        write = SentWrite(f"PoE reset of port {port}")
        with write.step():
            applied = self.session.post_form(
                page.action,
                forms.xui_row_apply_form(
                    page,
                    row,
                    {_XUI_POE_RESET: _XUI_POE_RESET_VALUE},
                    button=_poe_reset_button(page, self.model.key),
                    omit=_XUI_POE_RESET_OMITS,
                ),
            )
            _raise_on_fastpath_err_flag(applied, f"PoE reset of port {port}")

    def set_pvid(self, port: int, vlan: int, *, force: bool = False) -> None:
        self._guard(port, force)
        _require_pvid_write(self._spec, self.model.key)
        path = _require_path(self.model.key, self._spec.pvid_path, "port PVIDs")
        self._require_vlan_exists(vlan)
        if _is_xml_api_dialect(self._spec):
            before = dict(parse.parse_goahead_pvids(self.session.get_page(path)))
            write = SentWrite(f"PVID of port {port} -> {vlan}", before.get(port))
            with write.step():
                self._goahead_write(
                    goahead.pvid_body(goahead.port_interface_name(port), vlan),
                    f"PVID for port {port} -> {vlan}",
                )
            with write.read_back():
                now = dict(parse.parse_goahead_pvids(self.session.get_page(path)))
            if now.get(port) != vlan:
                raise WriteVerificationError(
                    f"PVID for port {port} did not read back as {vlan}",
                    before=before.get(port),
                    after=now.get(port),
                )
            return
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            self._set_gs110emx_pvid(path, port, vlan)
            return
        if _is_fastpath_dialect(self._spec):
            self._set_fastpath_pvid(path, port, vlan)
            return
        page = self.session.get_page(path)
        write = SentWrite(f"PVID of port {port} -> {vlan}")
        with write.step():
            self.session.post_form(
                path, forms.pvid_form(port=port, vlan=vlan, csrf_hash=_csrf(page))
            )
        with write.read_back():
            after = dict(parse.parse_pvids(self.session.get_page(path)))
        if after.get(port) != vlan:
            raise WriteVerificationError(
                f"PVID for port {port} did not read back as {vlan}",
                before=None,
                after=after.get(port),
            )

    def _set_fastpath_pvid(self, path: str, port: int, vlan: int) -> None:
        """Set one port's PVID through ``portPvidConfiguration.html``.

        The request is what the captured pages of the GSM7252PS, the S3300 and the
        M4300-24X send when the switch's own scripts run them in a browser:
        ``tests/browser_pvid_form.py`` records it in
        ``fixtures/http/fastpath_pvid_submitted_forms.json``.

        Run on a GSM7252PS (10.1.5.23, firmware 10.0.0.53) on 2026-12-30: port
        1/0/45, link-down and not in a LAG, PVID 1 -> 4001 -> 1, sync and async. It
        answered with the page again and ``err_flag`` 0, both PVID columns followed,
        and over SNMP none of these changed otherwise: VLANs, PVIDs, and the ports'
        admin state, descriptions and PoE admin state. One call took 9 to 12 seconds.
        **UNVERIFIED on the S3300 and the M4300-24X: never run on either.**

        No refusal was seen on any model, so one is expected in ``err_msg``, as from
        the switch's other pages.

        The rest of the row goes back as the page showed it. Over the CLI, the PVID
        of a port in access mode is accepted and does nothing on the M4300 and the
        S3300; if that is so here, this raises ``WriteVerificationError``. The
        GSM7252PS has no switchport modes.

        The whole page is then compared with what it was, and anything else that
        changed is a ``WriteVerificationError`` too, unless it may change by itself
        (``_pvid_cell_is_fine``).

        Not known until a live run on an M4300: whether a new PVID moves the VLAN
        lists of a trunk there. On 10.1.5.13 (12.0.13.8) the trunks with PVID 1 show
        Tagged VLANs ``2-4093``, every VLAN but the PVID. If the list follows the
        PVID, a good write there raises "more changed".

        On the GSM7252PS only the Configured PVID is checked. The page's Current
        PVID, the one in effect, was 0 on both LAG ports of 10.1.5.22, so on a port
        in a LAG this may succeed and have no effect. It does not say when that is so.
        """
        page = parse.parse_xui_list_page(self.session.get_page(path), page=path)
        row = _find_xui_row(page, port, _XUI_PVID_IFNAME, f"{self.model.key!r} PVID")
        body = forms.xui_row_apply_form(
            page,
            row,
            _pvid_changes(row, vlan),
            button=_XUI_PVID_APPLY,
            omit=_pvid_omits(row),
        )
        write = SentWrite(f"PVID of port {port} -> {vlan}", row.field(_XUI_PVID))
        with write.step():
            applied = self.session.post_form(page.action, body)
            _raise_on_fastpath_err_flag(applied, f"PVID of port {port} -> {vlan}")
        with write.read_back():
            after = parse.parse_xui_list_page(self.session.get_page(path), page=path)
        _verify_xui_pvids(page, after, row, port, vlan)

    def _set_gs110emx_pvid(self, path: str, port: int, vlan: int) -> None:
        """Set one port's PVID on the GS110EMX's ``vlan_pvidsetting.html``.

        The page's own Apply (``forms.gs110emx_pvid_form``), then the switch's
        answer is read before anything is verified: a refusal is an HTTP 200
        with the table unchanged and the reason in ``errMsg``. MEASURED
        2026-10-14 on gs110emx1 (10.1.5.25, firmware 1.0.2.8):

            PVID naming a VLAN the port is not in -> 'Port 3 is not a member
                                                      of VLAN 4001!'
            PVID naming a VLAN the switch lacks   -> 'VLAN 4094 does not exist.'

        The second never reaches the switch (``set_pvid`` checks the VLAN list
        first); the first is the device's rule to report, in its words --
        the port has to be put in the VLAN before its PVID can name it.
        """
        page = _membership_page_name(path)
        before = dict(parse.parse_gs110emx_pvids(self.session.get_page(path)))
        if port not in before:
            raise ValueError(
                f"{page}: port {port} is not one of this switch's ports "
                f"({sorted(before)})"
            )
        write = SentWrite(f"PVID of port {port} -> {vlan}", before[port])
        with write.step():
            reply = self.session.post_form(
                path, forms.gs110emx_pvid_form(port=port, vlan=vlan)
            )
            err = parse.parse_gs110emx_err_msg(reply)
            if err:
                raise HttpError(
                    f"{page}: switch refused PVID for port {port} -> {vlan}; "
                    f"it said: {err!r}"
                )
        with write.read_back():
            after = dict(parse.parse_gs110emx_pvids(self.session.get_page(path)))
        if after.get(port) != vlan:
            raise WriteVerificationError(
                f"PVID for port {port} did not read back as {vlan} on {page}",
                before=before.get(port),
                after=after.get(port),
            )

    def set_vlan_membership(
        self, vlan: int, port: int, mode: VlanMode, *, force: bool = False
    ) -> None:
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            self._set_fastpath_membership(vlan, port, mode)
            return
        if _is_xml_api_dialect(self._spec):
            self._set_goahead_membership(vlan, port, mode)
            return
        path = _require_path(
            self.model.key, self._spec.vlan_membership_path, "VLAN membership"
        )
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            self._set_gs110emx_membership(path, vlan, port, mode)
            return
        html = self._read_plus_membership(path, vlan)
        states = parse.parse_membership(html, self.model.port_count)
        before = states.get(port)
        states[port] = mode
        hidden = forms.membership_hidden_mem(states, self.model.port_count)
        write = membership_write(vlan, port, mode, before)
        with write.step():
            self.session.post_form(
                path,
                forms.membership_form(
                    vlan=vlan, hidden_mem=hidden, csrf_hash=_csrf(html)
                ),
            )
        with write.read_back():
            verify = self._read_plus_membership(path, vlan)
            after = parse.parse_membership(verify, self.model.port_count)
        if after.get(port) is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value}",
                before=before,
                after=after.get(port),
            )

    def _create_gs110emx_vlan(self, vlan: int) -> None:
        """Create a VLAN with the Add button of ``Cf8021q.html``.

        NEVER RUN ON A REAL SWITCH. Built from the captured page and the switch's
        own scripts (10.1.5.25-27) and driven only against the emulator, so the
        facades refuse to dispatch it until ``HttpModelSpec.vlan_rows_verified`` is
        set. The first live run should use a throwaway VLAN id.

        The new VLAN must read back with NO ports. That is what a VLAN made over
        NSDP showed on 10.1.5.25; for one made here it is assumed, and if the switch
        does put ports in it, this raises rather than hide the change.

        NOT ATOMIC. The form carries the 802.1Q status, as the browser's does. It
        is sent only as ``Enable`` and only if the page shows ``Enable``, so it
        changes nothing -- unless someone turns 802.1Q VLANs off between that read
        and this write, when it may turn them back on.
        """
        path = _require_path(self.model.key, self._spec.vlan_rows_path, "VLAN rows")
        _require_gs110emx_vlan_id(vlan)
        before = parse.parse_gs110emx_vlan_page(self.session.get_page(path))
        what = f"create VLAN {vlan}"
        body = _gs110emx_vlan_add_body(before, vlan)
        expected = {**before.vlans, vlan: ""}
        write = SentWrite(what, (before.status, before.vlans))
        with write.step():
            reply = self.session.post_form(path, body)
        with write.read_back():
            write.hint = _gs110emx_said(reply)
            after = parse.parse_gs110emx_vlan_page(self.session.get_page(path))
        _check_gs110emx_vlan_write(before, after, expected, what, reply)

    def _delete_gs110emx_vlan(self, vlan: int) -> None:
        """Delete a VLAN with the Delete button of ``Cf8021q.html``.

        NEVER RUN ON A REAL SWITCH, and not atomic; see ``_create_gs110emx_vlan``.
        The PVIDs are read first, so that the VLAN page is read immediately before
        the write.
        """
        path = _require_path(self.model.key, self._spec.vlan_rows_path, "VLAN rows")
        pvid_path = _require_path(self.model.key, self._spec.pvid_path, "PVID")
        _require_gs110emx_vlan_id(vlan)
        _require_no_gs110emx_pvid(
            self.session.get_page(pvid_path), vlan, self.model.port_count
        )
        before = parse.parse_gs110emx_vlan_page(self.session.get_page(path))
        what = f"delete VLAN {vlan}"
        body = _gs110emx_vlan_delete_body(before, vlan)
        expected = {vid: ports for vid, ports in before.vlans.items() if vid != vlan}
        write = SentWrite(what, (before.status, before.vlans))
        with write.step():
            reply = self.session.post_form(path, body)
        with write.read_back():
            write.hint = _gs110emx_said(reply)
            after = parse.parse_gs110emx_vlan_page(self.session.get_page(path))
        _check_gs110emx_vlan_write(before, after, expected, what, reply)

    def _set_gs110emx_membership(
        self, path: str, vlan: int, port: int, mode: VlanMode
    ) -> None:
        """Set one port's participation in ``vlan`` on vlanMembership.html.

        1. Refuse a VLAN the switch does not list -- the page renders one as
           all-excluded, so it cannot say so itself.
        2. Read the VLAN's page: the GET if it is the VLAN shown, else the
           browser's select (see ``http_read._membership_form``).
        3. POST the device's own ``hiddenMem`` with ONLY this port's code
           changed (``forms.gs110emx_membership_apply_form``).
        4. Surface the switch's refusal, then re-read and verify. An empty reply
           is no refusal: the re-read decides.

        LIVE-VERIFIED 2026-10-14 on gs110emx1 (10.1.5.25, firmware 1.0.2.8).
        """
        page = _membership_page_name(path)
        self._require_vlan_exists(vlan)
        before_html = self._read_gs110emx_membership(path, vlan)
        before, hidden = _gs110emx_hidden_mem_with(
            before_html, port, mode, self.model.port_count, page
        )
        write = membership_write(vlan, port, mode, before)
        with write.step():
            applied = self.session.post_form(
                path, forms.gs110emx_membership_apply_form(vlan=vlan, hidden_mem=hidden)
            )
            _check_gs110emx_membership_apply(applied, vlan, port, mode, page)
        with write.read_back():
            after_html = self._read_gs110emx_membership(path, vlan)
            after = parse.parse_membership(after_html, self.model.port_count, page=page)
        if after.get(port) is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value} on {page}"
                f"{_empty_apply_reply_note(applied)}",
                before=before,
                after=after.get(port),
            )

    def _read_gs110emx_membership(self, path: str, vlan: int) -> str:
        """``vlan``'s membership page, checked to really be that VLAN."""
        html = self.session.get_page(path)
        shown = parse.parse_gs110emx_shown_vlan(html)
        if shown != vlan:
            form = _membership_form(self._spec, vlan, shown=shown)
            with vlan_select(self._spec, path):
                html = self.session.post_form(path, form)
        # An empty reply is named by the parser; a wrong VLAN is caught here.
        parse.parse_hidden_mem(html, page=_membership_page_name(path))
        _check_membership_is_for(self._spec, html, vlan)
        return html

    def _set_fastpath_membership(self, vlan: int, port: int, mode: VlanMode) -> None:
        """Set one port's participation in ``vlan`` on the managed FASTPATH web UI.

        Wire flow, all live-confirmed (see ``parse.parse_fastpath_membership``):

        1. Read the VLAN's membership page (GET, then the browser's own
           ``submt=0`` re-render POST if another VLAN is showing).
        2. Replace ONLY this port's code in the ``hiddenMem`` string the device
           rendered -- every other slot, including the LAG pseudo-interfaces this
           library does not model, is preserved verbatim.
        3. POST it back with ``submt=16`` (what the page's own ``submitform()``
           sets), ``hiddenTagged``/``hiddenUnTagged`` cleared exactly as
           ``resethidden()`` does.
        4. Re-read and verify.

        Verification reads the page's ``configured`` view (``hiddenMem``), NOT its
        ``hiddenTagged``/``hiddenUnTagged`` egress lists. That is not a weaker
        check, it is the only correct one: those lists are the CURRENT
        (operational) view, and a port that is configured into a VLAN but not
        currently participating is absent from them -- live-proven on gsm7252ps
        VLAN 1, where ``1/0/50``/``1/0/51`` are ``Configured: Include`` yet
        ``Current: Exclude``. Verifying against the current view would report a
        successful write as failed for exactly the link-down ports a caller is
        most likely to be configuring.
        """
        get_path, post_path = fastpath_membership_paths(self._spec, self.model.key)
        before = self._read_fastpath_membership(vlan, get_path, post_path)
        hidden = parse.fastpath_hidden_mem_with(before, port, mode)
        write = SentWrite(
            f"VLAN {vlan} membership of port {port} -> {mode.value}",
            before.configured.get(port),
        )
        with write.step():
            applied = self.session.post_form(
                post_path,
                forms.fastpath_membership_form(
                    before, vlan=vlan, hidden_mem=hidden, apply=True
                ),
            )
            _raise_on_fastpath_err_flag(
                applied, f"VLAN {vlan} port {port} -> {mode.value}"
            )
        with write.read_back():
            after = self._read_fastpath_membership(vlan, get_path, post_path)
        if after.configured.get(port) is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value} on "
                f"{post_path} (hiddenMem slot "
                f"{before.port_slots.get(port)})",
                before=before.configured.get(port),
                after=after.configured.get(port),
            )

    def _read_fastpath_membership(
        self, vlan: int, get_path: str, post_path: str
    ) -> FastpathMembership:
        page = parse.parse_fastpath_membership(self.session.get_page(get_path))
        if page.vlan_id == vlan:
            return page
        body = forms.fastpath_membership_form(page, vlan=vlan)
        with vlan_select(self._spec, post_path):
            html = self.session.post_form(post_path, body)
        shown = parse.parse_fastpath_membership(html)
        _require_fastpath_membership_for(shown, vlan, post_path)
        return shown

    def _xui_vlan_page(self, path: str) -> XuiListPage:
        return parse.parse_xui_list_page(self.session.get_page(path), page=path)

    def _xui_create_vlan(self, path: str, vlan: int, name: str) -> None:
        """Create a VLAN with the VLAN Configuration page's ADD button.

        LIVE-VERIFIED 2026-12-30 on gsm7252ps 10.1.5.23, firmware 10.0.0.53:
        VLAN 4001 was created and then deleted, once by each writer. SNMP showed
        no change to any other VLAN, to the PVIDs, or to the ports' admin state,
        descriptions and PoE admin state; nothing else was compared. The new VLAN is
        ``Static`` and has no member port, and it must read back as ``Static`` here.

        Not measured: how the switch reports a refusal, and a blank name. That is
        sent blank, and must read back blank or this raises.

        gsm7228ps: NEVER RUN ON A REAL SWITCH. Its form is what its own page sent
        in a browser (with stand-ins for nine scripts that were never captured; that
        the real ones change no field is assumed), tried only against the emulator,
        so the facades refuse it until ``HttpModelSpec.vlan_rows_verified`` is set.
        It sends the page's Reset Configuration control, set to "Disable"; nothing is
        sent if the page shows that control as anything else. A blank name is
        refused, because the page never sends one.
        """
        page = self._xui_vlan_page(path)
        before = _xui_vlan_state(page)
        what = f"create VLAN {vlan}"
        body = _xui_vlan_add_body(page, _xui_vlan_layout(self._spec), vlan, name)
        write = SentWrite(what, before)
        with write.step():
            applied = self.session.post_form(page.action, body)
            _raise_on_fastpath_err_flag(applied, what)
        with write.read_back():
            after = _xui_vlan_state(self._xui_vlan_page(path))
        created = {str(vlan): (name, "Static")}
        expected = before._replace(vlans=before.vlans | created)
        _verify_xui_vlans(before, after, expected, what, applied)

    def _xui_delete_vlan(self, path: str, vlan: int) -> None:
        """Delete a VLAN with the VLAN Configuration page's DELETE button.

        LIVE-VERIFIED with the create on gsm7252ps, and NEVER RUN on a real
        gsm7228ps; see ``_xui_create_vlan``. The VLAN deleted there had no
        member ports; deleting one that has some is not measured. Only ``Static``
        VLANs: the request differs for the other types.

        NOT ATOMIC. The request names a row of the table by index, and also
        carries the VLAN id. If someone else adds or deletes a VLAN between the
        read and the write, the index may point at another VLAN, and which of the
        two the firmware obeys is unknown. The read comes immediately before the
        write, which shortens that window but cannot close it. The read-back
        raises if another VLAN went instead; it cannot bring that VLAN back.
        """
        page = self._xui_vlan_page(path)
        before = _xui_vlan_state(page)
        what = f"delete VLAN {vlan}"
        body = _xui_vlan_delete_body(page, _xui_vlan_layout(self._spec), vlan)
        write = SentWrite(what, before)
        with write.step():
            applied = self.session.post_form(page.action, body)
            _raise_on_fastpath_err_flag(applied, what)
        with write.read_back():
            after = _xui_vlan_state(self._xui_vlan_page(path))
        rest = {vid: cells for vid, cells in before.vlans.items() if vid != str(vlan)}
        expected = before._replace(vlans=rest)
        _verify_xui_vlans(before, after, expected, what, applied)

    def _read_plus_membership(self, path: str, vlan: int) -> str:
        """``vlan``'s 8021qMembe.cgi page, or raise: never another VLAN's.

        A write sends the whole port list, so starting from the wrong page
        overwrites ``vlan`` with some other VLAN's membership. The selection is
        the reader's (``HttpReader.get_vlans``): the GS105PE needs the page's
        ``hash``, and closes the connection when asked for the VLAN it is
        already showing.
        """
        csrf = shown = None
        if _is_gs105pe_dialect(self._spec):
            html = self.session.get_page(path)
            csrf = _require_csrf_hash(html)
            shown = parse.parse_selected_vlan(html)
        if shown != vlan:
            form = _membership_form(self._spec, vlan, csrf)
            with vlan_select(self._spec, path):
                html = self.session.post_form(path, form)
        _require_membership_is_for(self._spec, html, vlan)
        return html

    def create_vlan(self, vlan: int, name: str, *, force: bool = False) -> None:
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            # No name field on the page, and NSDP cannot store one either: the
            # name is ignored, as NsdpWriter.create_vlan ignores it.
            del name, force  # an empty VLAN disturbs no port
            self._create_gs110emx_vlan(vlan)
            return
        if _is_xml_api_dialect(self._spec):
            del force
            self._goahead_create_vlan(vlan, name)
            return
        if self._spec.vlan_rows_path is not None:
            del force  # an empty VLAN disturbs no port
            self._xui_create_vlan(self._spec.vlan_rows_path, vlan, name)
            return
        _require_csrf_dialect(self._spec, self.model.key, "create_vlan")
        del name, force  # web UI 8021qCf.cgi has no VLAN-name field (GROUNDED).
        path = _require_path(self.model.key, self._spec.vlan_config_path, "VLAN config")
        page = self.session.get_page(path)
        write = SentWrite(f"creation of VLAN {vlan}")
        with write.step():
            self.session.post_form(
                path, forms.vlan_add_form(vlan=vlan, csrf_hash=_csrf(page))
            )
        with write.read_back():
            after = parse.parse_vlan_ids(self.session.get_page(path))
        if vlan not in after:
            raise WriteVerificationError(
                f"VLAN {vlan} was not created", before=None, after=after
            )

    def delete_vlan(self, vlan: int, *, force: bool = False) -> None:
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            del force  # the facade guards protected member ports
            self._delete_gs110emx_vlan(vlan)
            return
        if _is_xml_api_dialect(self._spec):
            del force  # membership disruptiveness is guarded per-member elsewhere
            self._goahead_delete_vlan(vlan)
            return
        if self._spec.vlan_rows_path is not None:
            del force  # the facade guards protected member ports
            self._xui_delete_vlan(self._spec.vlan_rows_path, vlan)
            return
        _require_csrf_dialect(self._spec, self.model.key, "delete_vlan")
        del force  # VLAN delete disruptiveness is guarded per-member elsewhere.
        path = _require_path(self.model.key, self._spec.vlan_config_path, "VLAN config")
        page = self.session.get_page(path)
        idx = _vlan_checkbox_index(page, vlan)
        if idx is None:
            raise HttpUnexpectedPageError(f"VLAN {vlan} not present to delete")
        write = SentWrite(f"deletion of VLAN {vlan}")
        with write.step():
            self.session.post_form(
                path,
                forms.vlan_delete_form(
                    vlan=vlan, checkbox_index=idx, csrf_hash=_csrf(page)
                ),
            )
        with write.read_back():
            after = parse.parse_vlan_ids(self.session.get_page(path))
        if vlan in after:
            raise WriteVerificationError(
                f"VLAN {vlan} was not deleted", before=None, after=after
            )

    def reboot(self, *, force: bool = False) -> None:
        """Ask the web UI to reboot the switch. ALWAYS raises, once it was sent.

        No model's reply to this POST was ever captured, so there is no page that
        shows the reboot was accepted, and none is guessed at. The error says "was
        sent, outcome unknown" and quotes the reply, or names the transport error
        if the connection dropped (as a reboot itself may cause). The POST is never
        sent twice. Once a reply is captured, return on that page.
        """
        # Capability check BEFORE the force gate: a model with no reboot endpoint
        # must raise the (accurate) UnsupportedCapabilityError, not ProtectedPortError.
        reboot_path = _require_path(
            self.model.key, self._spec.reboot_path, "web reboot"
        )
        if not force:
            raise ProtectedPortError("reboot is disruptive; pass force=True")
        landing = self._spec.vlan_config_path or self._spec.dashboard_path
        page = self.session.get_page(
            _require_path(self.model.key, landing, "web reboot")
        )
        reply = self.session.post_form(
            reboot_path, forms.reboot_form(csrf_hash=_csrf(page))
        )
        raise _reboot_outcome_unknown(reboot_path, reply)

    def set_port_enabled(
        self, port: int, enabled: bool, *, force: bool = False
    ) -> None:
        """Set port ``port``'s admin mode through ``portsConfiguration.html``.

        LIVE-VERIFIED 2026-07-30 on ALL FOUR managed switches, each on a
        link-down, undescribed port, as disable -> re-read -> enable -> re-read:
        gsm7252ps 10.1.5.22 port 36, gsm7228ps 10.1.5.11 port 12 (``1/g12``),
        m4300-24x 10.1.5.13 port 16, m4300-16x 10.1.5.20:49152 port 15. In every
        case the apply answered ``err_flag=0`` and a full re-read of the table
        showed the target row's Admin Mode cell changed and EVERY other cell of
        every other row byte-identical.
        """
        self._guard(port, force)
        if _is_xml_api_dialect(self._spec):
            # No per-op write page (see set_poe); the state is read back from
            # the same ports page ``get_ports`` uses.
            self._set_goahead_port_enabled(
                _require_path(
                    self.model.key, self._spec.dashboard_path, "the ports page"
                ),
                port,
                enabled,
            )
            return
        path = _require_path(
            self.model.key, self._spec.port_config_path, "the port-configuration page"
        )
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            self._set_gs110emx_port_enabled(path, port, enabled)
            return
        page = parse.parse_xui_list_page(self.session.get_page(path), page=path)
        row = _find_xui_row(
            page, port, _XUI_PORT_IFNAME, f"{self.model.key!r} port configuration"
        )
        before = row.field(_XUI_PORT_ADMIN)
        write = SentWrite(f"admin state of port {port} -> {enabled}", before)
        with write.step():
            applied = self.session.post_form(
                page.action,
                forms.xui_row_apply_form(
                    page,
                    row,
                    {_XUI_PORT_ADMIN: _xui_enabled(enabled)},
                    button="v_2_1_2",
                ),
            )
            _raise_on_fastpath_err_flag(applied, f"port {port} admin mode -> {enabled}")
        with write.read_back():
            after = _find_xui_row(
                parse.parse_xui_list_page(self.session.get_page(path), page=path),
                port,
                _XUI_PORT_IFNAME,
                f"{self.model.key!r} port configuration",
            ).field(_XUI_PORT_ADMIN)
        if after != _xui_enabled(enabled):
            raise WriteVerificationError(
                f"port {port} admin mode did not read back as "
                f"{_xui_enabled(enabled)!r} on {path}",
                before=before,
                after=after,
            )

    def _set_gs110emx_port_enabled(self, path: str, port: int, enabled: bool) -> None:
        """Port admin mode on the GS110EMX's ``port_settings.html``.

        A different mechanism from the FASTPATH grid, so it gets its own path
        rather than a shared one that happens to fit: this page has no admin
        column at all -- disabling a port means POSTing its Physical Mode as
        ``Disable`` (``PORT_CTRL_MODE=3``), and the reply is a bare ``SUCCESS``
        body, not a re-rendered page. See ``forms.gs110emx_port_admin_form``.

        LIVE-VERIFIED 2026-07-31 on a real GS110EMX (10.1.5.26) against port 7
        (link-down, no description): disable -> re-read -> enable -> re-read,
        each step confirmed by re-reading the page.
        """
        rows = parse.parse_gs110emx_port_form_fields(self.session.get_page(path))
        if port not in rows:
            raise UnsupportedCapabilityError(
                f"{self.model.key!r} port configuration: port {port} is not on "
                f"this page (it renders {sorted(rows)!r})"
            )
        before = parse.parse_gs110emx_port_status(self.session.get_page(path))
        was = next((p.admin_enabled for p in before if p.port == port), None)
        write = SentWrite(f"admin state of port {port} -> {enabled}", was)
        with write.step():
            self.session.post_form(
                path,
                forms.gs110emx_port_admin_form(
                    port=port,
                    enabled=enabled,
                    flow_control_mode=rows[port].get("FLOW_CONTROL_MODE", "0"),
                ),
            )
        with write.read_back():
            after = parse.parse_gs110emx_port_status(self.session.get_page(path))
            got = next((p.admin_enabled for p in after if p.port == port), None)
        if got is not enabled:
            raise WriteVerificationError(
                f"port {port} admin mode did not read back as {enabled} on {path}",
                before=was,
                after=got,
            )

    def set_mgmt_ip(
        self, address: str, netmask: str, gateway: str, *, force: bool = False
    ) -> None:
        """Set the switch's STATIC management address through its web UI.

        The page and field names are per model (see ``XuiMgmtIpFields``), both
        live-captured 2026-07-30. Disruptive by definition -- it moves the
        address the caller is talking to -- so it needs ``force=True``, and the
        capability is resolved BEFORE the force gate exactly like ``reboot``.

        **The APPLY on this page is UNVERIFIED against live hardware, and
        deliberately so.** Every other write in this file was proven by doing it
        to a real switch and reading it back; this one was not, because applying
        it to any of the four reachable switches would have moved that switch's
        management address, dropped the session mid-write and risked stranding a
        device on a network nobody could reach. What IS verified live on all
        four: the page exists and is the right one, its field names/values are
        the device's own (read back through ``get_mgmt_ip``), and the surrounding
        machinery -- the ``submit_flag=8`` apply flag, the whole-form echo, the
        button field, the ``err_flag`` refusal check -- is the same machinery
        proven by ``set_port_enabled`` and ``set_vlan_membership`` on these exact
        pages. The verify-after-write below is therefore real: if the switch
        refuses, the caller is told.
        """
        path, fields = _require_xui_mgmt_fields(self._spec)
        if not force:
            raise ProtectedPortError(
                "set_mgmt_ip moves the address this session is using and can "
                "leave the switch unreachable; pass force=True"
            )
        page = parse.parse_xui_form_page(self.session.get_page(path), page=path)
        was = tuple(
            page.fields.get(name)
            for name in (fields.address, fields.netmask, fields.gateway)
        )
        write = mgmt_ip_write(address, netmask, gateway, was)
        with write.step():
            applied = self.session.post_form(
                page.action,
                forms.xui_form_apply_form(
                    page,
                    _mgmt_ip_changes(fields, address, netmask, gateway),
                    button=fields.apply_button,
                ),
            )
            _raise_on_fastpath_err_flag(
                applied, f"management IP -> {address}/{netmask}"
            )
        with write.read_back():
            after = parse.parse_xui_form_page(self.session.get_page(path), page=path)
            got = (
                after.fields.get(fields.address),
                after.fields.get(fields.netmask),
                after.fields.get(fields.gateway),
            )
        if got != (address, netmask, gateway):
            raise WriteVerificationError(
                f"management IP did not read back as {address}/{netmask} via "
                f"{gateway} on {path}",
                before=was,
                after=got,
            )

    def upload_certificate(
        self, cert_pem: str, key_pem: str, *, force: bool = False
    ) -> None:
        """Upload an HTTPS SSL server certificate (combined cert+key PEM).

        GROUNDED for gsm7228ps/S3300 (multipart form) and gs728tpp (GoAhead
        XML-API) -- see endpoints.py and ``_cert_upload_xml``. A model whose
        real mechanism is a non-HTTP SCP copy (m4300/gsm7252ps) raises
        NotImplementedError pointing at ``upload_certificate_scp``; a model with
        no known mechanism raises
        UnsupportedCapabilityError. Disruptive (replaces the running
        certificate), so ``force=True`` is required -- capability is resolved
        BEFORE the force gate, mirroring ``reboot``.
        """
        _reject_known_unimplemented_cert_upload(self.model.key)
        if self._spec.html_dialect is HtmlDialect.GOAHEAD_XML:
            path, body = _cert_upload_xml(self._spec, cert_pem, key_pem)
            if not force:
                raise ProtectedPortError(
                    "SSL-certificate upload replaces the switch's running "
                    "certificate and is disruptive; pass force=True"
                )
            write = SentWrite("HTTPS certificate upload")
            with write.step():
                _check_goahead_upload_response(self.session.post_xml(path, body))
            return
        path, fields, payload = _cert_upload_multipart(self._spec, cert_pem, key_pem)
        if not force:
            raise ProtectedPortError(
                "SSL-certificate upload replaces the switch's running "
                "certificate and is disruptive; pass force=True"
            )
        write = SentWrite("HTTPS certificate upload")
        with write.step():
            _check_multipart_cert_response(
                self.session.post_multipart(path, fields, payload)
            )

    def _poe_admin(self, port: int) -> bool:
        path = _require_path(self.model.key, self._spec.poe_status_path, "PoE status")
        # Dialect-aware, via the READER's own dispatcher: the FASTPATH PoE page
        # is an XE grid, not a Plus ``portID``-row CGI, so hard-coding
        # parse_poe_status here made verify-after-write raise
        # HttpUnexpectedPageError on every managed model.
        rows = _parse_poe(self.model, self._spec, self.session.get_page(path))
        for r in rows:
            if r.port == port:
                return r.admin_enabled
        return False

    def set_hostname(self, name: str, *, force: bool = False) -> None:
        """Set the host name, where this dialect's identity page carries one.

        Two dialects, and they are nothing alike:

        * GoAhead XML API -- ``DeviceBasicInfo/deviceName`` IS the host name
          (MEASURED: it reads byte-for-byte what SNMP reports through sysName).
        * GS110EMX -- an ordinary form POST, but the host name shares that form
          with the MANAGEMENT ADDRESS, so it is a read-modify-write. See
          ``_set_gs110emx_hostname``.

        Every other dialect is refused by name rather than returned empty: an
        empty answer here would be indistinguishable from a switch that
        genuinely has none.
        """
        del force  # renaming cannot strand a switch; reversible by writing back
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            self._set_gs110emx_hostname(name)
            return
        if not _is_xml_api_dialect(self._spec):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: this backend does not expose a "
                "host-name write"
            )
        path = _require_path(
            self.model.key, self._spec.sysinfo_path, "the system-information page"
        )
        before = parse.parse_goahead_hostname(self.session.get_page(path))
        # DeviceBasicInfo is a SCALAR section, so the body carries the field
        # directly rather than a repeated <Entry>. The page's own JS rejects
        # '&' in this field client-side; the value is XML-escaped here, and the
        # switch's verdict is what the statusCode check reports.
        write = SentWrite(f"host name -> {name!r}", before)
        with write.step():
            self._goahead_write(
                goahead.write_body("DeviceBasicInfo", "set", [{"deviceName": name}]),
                f"hostname -> {name!r}",
            )
        with write.read_back():
            after = parse.parse_goahead_hostname(self.session.get_page(path))
        if after != name:
            raise WriteVerificationError(
                f"hostname did not read back as {name!r}", before=before, after=after
            )

    def _set_gs110emx_hostname(self, name: str) -> None:
        """Rename a GS110EMX through its sysInfo form, without moving its address.

        THE DANGEROUS ONE. That page posts the host name in the SAME form as
        ``dhcp_mode``/``IP_ADDRESS``/``SUBNET_MASK``/``GATEWAY_ADDRESS``, so a
        rename is unavoidably a read-modify-write: the current addressing is
        read from the page and echoed back verbatim, and the write is only
        considered done once a re-read shows the new name AND every addressing
        field unchanged. Getting that wrong does not fail the rename, it
        reconfigures the address the caller is talking to.

        The envelope is the page's own ``submitSwitchInfoForm()`` (read from the
        live switch's ``/function.js``, 2026-08-05) -- see
        ``forms.gs110emx_switch_info_form``.

        LIVE-VERIFIED 2026-08-05 on gs110emx3 (10.1.5.27, firmware 1.0.2.8):
        renamed to a throwaway, confirmed the addressing was byte-identical,
        restored the original name and confirmed again.
        """
        # The page's own checkValidName() builds its allowed set from
        # `for (var i = 32; i < 127; i++)` -- so ASCII 32..126, and nothing
        # else. The input carries maxlength="20". Enforced here so the caller
        # gets a reason rather than a silently blanked field (that validator
        # sets the box to "" and pops an alert on failure).
        #
        # isascii() AND isprintable(), not isprintable() alone: the latter is
        # Unicode-aware, so an em dash passes it and would have been posted to
        # a page that rejects it.
        if (
            not name
            or len(name) > _EMX_NAME_MAX
            or not (name.isascii() and name.isprintable())
        ):
            raise UnsupportedCapabilityError(
                f"GS110EMX host name {name!r} is not acceptable to this page: it "
                f"takes 1-{_EMX_NAME_MAX} printable ASCII characters"
            )
        path = _require_path(
            self.model.key, self._spec.sysinfo_path, "the system-information page"
        )
        before = parse.parse_sysinfo(self.session.get_page(path))
        addressing = (
            before.ip_mode,
            before.ip_address,
            before.subnet_mask,
            before.gateway_address,
        )
        write = SentWrite(f"host name -> {name!r}", before.switch_name)
        with write.step():
            self.session.post_form(
                path,
                forms.gs110emx_switch_info_form(
                    switch_name=name,
                    dhcp_mode=(
                        forms.EMX_DHCP_ON
                        if before.ip_mode is IpMode.DHCP
                        else forms.EMX_DHCP_OFF
                    ),
                    ip_address=before.ip_address,
                    subnet_mask=before.subnet_mask,
                    gateway_address=before.gateway_address,
                ),
            )
        with write.read_back():
            after = parse.parse_sysinfo(self.session.get_page(path))
            # The addressing check comes FIRST and is the one that matters: a
            # rename that moved the management address is a far worse outcome than
            # a rename that did not happen, and the caller must hear about it even
            # if the name did change.
            now = (
                after.ip_mode,
                after.ip_address,
                after.subnet_mask,
                after.gateway_address,
            )
        if now != addressing:
            raise WriteVerificationError(
                "the host-name write CHANGED this switch's management "
                "addressing -- it may be unreachable at the old address",
                before=addressing,
                after=now,
            )
        if after.switch_name != name:
            raise WriteVerificationError(
                f"hostname did not read back as {name!r}",
                before=before.switch_name,
                after=after.switch_name,
            )

    def set_port_speed(
        self, port: int, speed: PortSpeed, *, force: bool = False
    ) -> None:
        """Set a port's speed/duplex through the ports page's admin fields.

        XML-API only. That page's ``Standard802_3List`` carries
        ``autoNegotiationAdminEnabled``/``speedAdmin``/``duplexAdminMode``, the
        read side already parses them, and the exact encoding is transcribed
        from the page's own submit JS (see ``goahead.port_speed_body``). The
        FASTPATH XUI port pages have a Speed control too, but its cell id has
        not been captured, and guessing one would post into an unknown cell.

        A rate the page's own dropdown does not offer is refused by name.
        That list is device evidence, not a house rule: the ``slctPortSpeed``
        ``<option>`` set is 10/100 half-or-full, 1000 FULL ONLY, and Auto. Note
        this UI DOES offer a forced 1000 where the FASTPATH CLI does not --
        which is exactly why that refusal lives in ``CliWriter`` and not in
        ``PortSpeed``.

        Disruptive -- applying a speed bounces the link -- so it honours
        ``protected_ports``.
        """
        self._guard(port, force)
        if not _is_xml_api_dialect(self._spec):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: no HTTP speed/duplex write form has "
                "been captured for this web UI dialect"
            )
        if (
            not speed.autonegotiate
            and (speed.speed_mbps, speed.full_duplex)
            not in goahead.GOAHEAD_FORCED_SPEEDS
        ):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: this web UI offers no "
                f"{speed} choice (its Speed control lists 10/100 half or full, "
                "1000 full, and Auto)"
            )
        path = _require_path(
            self.model.key, self._spec.dashboard_path, "the ports page"
        )

        def configured(body: str) -> PortSpeed | None:
            rows = parse.parse_goahead_ports(body)
            return next((p.speed_config for p in rows if p.port == port), None)

        before = configured(self.session.get_page(path))
        write = SentWrite(f"speed of port {port} -> {speed}", before)
        with write.step():
            self._goahead_write(
                goahead.port_speed_body(goahead.port_interface_name(port), port, speed),
                f"port {port} speed -> {speed}",
            )
        with write.read_back():
            after = configured(self.session.get_page(path))
        if after != speed:
            raise WriteVerificationError(
                f"speed for port {port} did not read back as {speed}",
                before=before,
                after=after,
            )

    def set_flow_control(
        self, port: int, enabled: bool, *, force: bool = False
    ) -> None:
        """This backend cannot configure flow control on this UI.

        Refused by name, and this one is a MEASURED absence rather than an
        unsearched one. The GoAhead ports page publishes
        ``flowControlAdminType``/``flowControlOperType`` but has no control
        for either: its ``slct*`` selects are Admin Mode and Port Speed
        only, and its submit builder emits no flow-control field at all
        (see tests/fixtures/http/gs728tpp_ports.xml). Flow control lives on
        a different page of that UI which has not been captured, and the
        FASTPATH XUI equivalent has not either.
        """
        raise UnsupportedCapabilityError(
            f"model {self.model.key!r}: this web UI's ports page reports flow "
            "control but carries no control to change it"
        )

    def _syslog_path(self) -> str:
        return _require_path(
            self.model.key, self._spec.syslog_path, "remote-logging configuration"
        )

    def _syslog_page(self) -> XuiListPage:
        """The syslog page as an XUI list, or refuse by name.

        Only the two M4300 pages inline the cell metadata this write depends on
        and render the template row; gsm7252ps/gsm7228ps declare nine xeData
        entries and load the rest from a resource no capture has followed, so
        their coordinates are NOT established and they are refused here rather
        than posted at on the assumption they match.
        """
        if self._spec.html_dialect is not HtmlDialect.M4300:
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: no syslog-collector row write is "
                "grounded for this web UI dialect (only the M4300 pages render "
                "the template row and declare their cell metadata)"
            )
        page = parse.parse_xui_list_page(
            self.session.get_page(self._syslog_path()), page="syslog configuration"
        )
        if not page.template:
            raise HttpUnexpectedPageError(
                "the syslog page renders no v_g_* template row, so a collector "
                "cannot be added through it"
            )
        return page

    def add_syslog_collector(
        self, host: str, *, port: int = 514, severity: int = 6, force: bool = False
    ) -> None:
        """This UI will not accept a collector ADD -- established, not assumed.

        The template row is real and reachable: the page renders
        ``v_g_2_1_1``..``v_g_2_1_7`` in the served HTML, and this library can
        build the body. What the FIRMWARE does with it, driven live against
        m4300-24x 10.1.5.13 on 2026-08-05, is refuse -- HTTP 200 with
        ``Error! Failed to Set '<field>' with '<value>'`` lines, and the
        collector table unchanged (checked through the switch's own CLI, which
        is an independent witness):

        * the body as first built  -> failed on 'Host Address' and 'Port'
        * plus IP Address Type "IPv4" -> those two passed; the two ENUMS then
          failed ('IP Address Type', 'Severity Filter')
        * plus enums as INDICES instead of labels (xa_2_1_4 lists
          Emergency..Debug in standard syslog order, xa_2_1_7 lists
          Unknown,IPv4,IPv6,DNS, so IPv4 = 1) -> the enums passed and
          'Host Address' failed again
        * plus row-status "Add" instead of "Active" (the page's own
          xeleValue_2_1_5) -> unchanged

        So three of the four fields can be made to stick and the address cannot,
        which says something in the create path is still unaccounted for. Rather
        than keep guessing at a production switch -- the trial-and-error
        principle 4 exists to stop -- this refuses, and the remaining step is
        ONE capture of a real browser Add submission to diff against.

        The DELETE path on the same page DOES work and is live-verified; see
        ``remove_syslog_collector``. Add over a CLI backend.
        """
        raise UnsupportedCapabilityError(
            f"model {self.model.key!r}: this web UI refuses a collector add "
            "(measured: HTTP 200 + \"Failed to Set 'Host Address'\"); the page's "
            "delete works, and the CLI backend adds"
        )

    def remove_syslog_collector(self, host: str, *, force: bool = False) -> None:
        """Remove a collector by marking its row-status ``Delete``.

        The page's Delete action array writes ``"Delete"`` into the same
        write-only cell an Add sets to ``"Active"`` (``xa_4_3_1`` ->
        ``"2_1_5|g_2_1_5"``). The row is addressed by its OWN rendered fields
        and checkbox, so no index arithmetic is involved -- unlike the CLI and
        SNMP routes, whose sparse table index bit once already.
        """
        del force
        page = self._syslog_page()
        before = parse.parse_xui_syslog(self.session.get_page(self._syslog_path()))
        if not any(s.host == host for s in before.servers):
            raise HttpUnexpectedPageError(f"no syslog collector for {host!r} to remove")
        row = page.row_for(f"v_{parse.SYSLOG_HOST_ADDRESS}", host)
        if row is None:
            raise HttpUnexpectedPageError(
                f"the syslog page renders no row for {host!r}"
            )
        write = SentWrite(f"removal of syslog collector {host!r}", before.servers)
        with write.step():
            self.session.post_form(
                page.action,
                forms.xui_row_delete_form(
                    page,
                    row,
                    status_column=parse.SYSLOG_HOST_ROW_STATUS,
                    button=_XUI_SYSLOG_DELETE,
                ),
            )
        with write.read_back():
            after = parse.parse_xui_syslog(self.session.get_page(self._syslog_path()))
        if any(s.host == host for s in after.servers):
            raise WriteVerificationError(
                f"syslog collector {host!r} is still configured after delete",
                before=before.servers,
                after=after.servers,
            )

    def set_syslog_enabled(self, enabled: bool, *, force: bool = False) -> None:
        """This backend does not serve a remote-logging toggle.

        Refused by name rather than returned empty: an empty answer here
        would be indistinguishable from a switch that genuinely has none.
        """
        raise UnsupportedCapabilityError(
            f"model {self.model.key!r}: this backend does not expose "
            "a remote-logging toggle"
        )


class AsyncHttpWriter:
    def __init__(
        self,
        session: AsyncHttpSession,
        model: SwitchModel,
        *,
        protected_ports: frozenset[int] = frozenset(),
    ) -> None:
        self._spec = http_spec(model)
        self.session = session
        self.model = model
        self.protected_ports = protected_ports

    def _guard(self, port: int, force: bool) -> None:
        if port in self.protected_ports and not force:
            raise ProtectedPortError(
                f"port {port} is protected on {self.model.key!r}; pass force=True"
            )

    async def _poe_admin(self, port: int) -> bool:
        path = _require_path(self.model.key, self._spec.poe_status_path, "PoE status")
        rows = _parse_poe(self.model, self._spec, await self.session.get_page(path))
        for r in rows:
            if r.port == port:
                return r.admin_enabled
        return False

    # --- GoAhead XML API: async twins of SnmpWriter's -- see the sync writer
    # for where every body shape comes from. They exist because the capability
    # table does not distinguish sync from async: an op the sync writer can do
    # and the async one cannot would be a claim this codebase cannot honour.

    async def _goahead_write(self, body: str, what: str) -> None:
        path = _require_path(
            self.model.key, self._spec.xml_write_path, "XML-API write endpoint"
        )
        _check_goahead_status(await self.session.post_xml(path, body), what)

    async def _poe_status(self, port: int) -> PoEStatus | None:
        path = _require_path(self.model.key, self._spec.poe_status_path, "PoE status")
        rows = _parse_poe(self.model, self._spec, await self.session.get_page(path))
        return next((r for r in rows if r.port == port), None)

    async def _goahead_poe_admin(self, port: int, on: bool) -> None:
        before = await self._poe_admin(port)
        write = SentWrite(f"PoE admin of port {port} -> {on}", before)
        with write.step():
            await self._goahead_write(
                goahead.poe_admin_body(goahead.port_interface_name(port), on),
                f"PoE port {port} admin -> {on}",
            )
        with write.read_back():
            after = await self._poe_admin(port)
        if after != on:
            raise WriteVerificationError(
                f"PoE port {port} did not read back as on={on}",
                before=before,
                after=after,
            )

    async def _goahead_poe_rearm(
        self,
        port: int,
        *,
        timeouts: PoeCycleTimeouts | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        from .snmp_write import PoeCycleTimeouts

        limits = timeouts or PoeCycleTimeouts()
        before = await self._poe_status(port)
        write = SentWrite(f"PoE power cycle of port {port}", before)

        async def restore(on: bool) -> None:
            await self._goahead_write(
                goahead.poe_admin_body(goahead.port_interface_name(port), on),
                f"PoE port {port} admin -> {on}",
            )

        async def status() -> PoEStatus | None:
            with write.read_back():
                return await self._poe_status(port)

        cycle = PoeCycle(self.model.key, port, before, write)
        async with async_restoring(cycle, restore):
            with write.step("PoE off"):
                await self._goahead_poe_admin(port, on=False)
            cycle.on_sent = True
            with write.step("PoE on"):
                await self._goahead_poe_admin(port, on=True)
            deadline = clock() + limits.on_timeout
            while not poe_cycle_complete(before, await status()):
                if clock() >= deadline:
                    raise WriteVerificationError(
                        f"PoE port {port} did not come back after the power cycle "
                        f"within {limits.on_timeout}s",
                        before=before,
                        after=await status(),
                    )
                await sleep(limits.poll_interval)

    async def _goahead_membership(
        self,
    ) -> dict[int, tuple[frozenset[int], frozenset[int]]]:
        path = _require_path(
            self.model.key, self._spec.pvid_path, "port VLAN membership"
        )
        return parse.parse_goahead_port_vlan_membership(
            await self.session.get_page(path)
        )

    async def _goahead_mode_of(self, vlan: int, port: int) -> VlanMode:
        tagged, untagged = (await self._goahead_membership()).get(
            vlan, (frozenset(), frozenset())
        )
        if port in untagged:
            return VlanMode.UNTAGGED
        return VlanMode.TAGGED if port in tagged else VlanMode.EXCLUDED

    async def set_port_description(
        self, port: int, description: str, *, force: bool = False
    ) -> None:
        """Async twin of ``HttpWriter.set_port_description`` -- see it."""
        self._guard(port, force)
        if not _is_xml_api_dialect(self._spec):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: no HTTP port-description write is "
                "built for this web UI dialect"
            )
        path = _require_path(
            self.model.key, self._spec.dashboard_path, "the ports page"
        )

        def described(body: str) -> str | None:
            rows = parse.parse_goahead_ports(body)
            return next((p.description for p in rows if p.port == port), None)

        before = described(await self.session.get_page(path))
        write = description_write(port, description, before)
        with write.step():
            await self._goahead_write(
                goahead.port_config_body(
                    goahead.port_interface_name(port), port, description=description
                ),
                f"port {port} description",
            )
        with write.read_back():
            after = described(await self.session.get_page(path))
        want = description or None
        if after != want:
            raise WriteVerificationError(
                f"description for port {port} did not read back as {want!r}",
                before=before,
                after=after,
            )

    async def _set_goahead_membership(
        self, vlan: int, port: int, mode: VlanMode
    ) -> None:
        before = await self._goahead_mode_of(vlan, port)
        write = membership_write(vlan, port, mode, before)
        with write.step():
            await self._goahead_write(
                goahead.vlan_membership_body(
                    vlan, goahead.port_interface_name(port), mode
                ),
                f"VLAN {vlan} membership for port {port} -> {mode.value}",
            )
        with write.read_back():
            after = await self._goahead_mode_of(vlan, port)
        if after is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value}",
                before=before,
                after=after,
            )

    async def _goahead_vlan_ids(self) -> set[int]:
        path = _require_path(self.model.key, self._spec.vlan_config_path, "VLAN config")
        return set(parse.parse_goahead_vlan_names(await self.session.get_page(path)))

    async def _set_goahead_port_enabled(
        self, path: str, port: int, enabled: bool
    ) -> None:
        def admin_of(body: str) -> bool | None:
            rows = parse.parse_goahead_ports(body)
            return next((p.admin_enabled for p in rows if p.port == port), None)

        before = admin_of(await self.session.get_page(path))
        write = SentWrite(f"admin state of port {port} -> {enabled}", before)
        with write.step():
            await self._goahead_write(
                goahead.port_config_body(
                    goahead.port_interface_name(port), port, admin_enabled=enabled
                ),
                f"port {port} admin -> {enabled}",
            )
        with write.read_back():
            after = admin_of(await self.session.get_page(path))
        if after is not enabled:
            raise WriteVerificationError(
                f"port {port} did not read back as enabled={enabled}",
                before=before,
                after=after,
            )

    async def set_poe(self, port: int, on: bool, *, force: bool = False) -> None:
        if _is_xml_api_dialect(self._spec):
            self._guard(port, force)
            await self._goahead_poe_admin(port, on)
            return
        path = _require_path(
            self.model.key, self._spec.poe_config_path, "web PoE config"
        )
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            await self._xui_poe_admin(path, port, on)
            return
        before = await self._poe_admin(port)
        page = await self.session.get_page(path)
        form = forms.poe_apply_form(
            port=port, on=on, is_epx=self._spec.is_epx_poe, csrf_hash=_csrf(page)
        )
        write = SentWrite(f"PoE admin of port {port} -> {on}", before)
        with write.step():
            await self.session.post_form(path, form)
        with write.read_back():
            after = await self._poe_admin(port)
        if after != on:
            raise WriteVerificationError(
                f"PoE port {port} did not read back as on={on}",
                before=before,
                after=after,
            )

    async def _xui_poe_admin(self, path: str, port: int, on: bool) -> None:
        """Async twin of ``HttpWriter._xui_poe_admin`` (see its docs)."""
        page = parse.parse_xui_list_page(await self.session.get_page(path), page=path)
        row = _find_xui_row(page, port, _XUI_POE_IFNAME, f"{self.model.key!r} PoE")
        before = row.field(_XUI_POE_ADMIN)
        write = SentWrite(f"PoE admin of port {port} -> {on}", before)
        with write.step():
            applied = await self.session.post_form(
                page.action,
                forms.xui_row_apply_form(
                    page,
                    row,
                    {_XUI_POE_ADMIN: _xui_enabled(on)},
                    button="v_2_1_2",
                    omit=_XUI_POE_APPLY_OMITS,
                ),
            )
            _raise_on_fastpath_err_flag(applied, f"PoE port {port} admin -> {on}")
        with write.read_back():
            after = await self._poe_admin(port)
        if after != on:
            raise WriteVerificationError(
                f"PoE port {port} did not read back as on={on} on {path}",
                before=before,
                after=after,
            )

    async def cycle_poe(
        self,
        port: int,
        *,
        force: bool = False,
        timeouts: PoeCycleTimeouts | None = None,
    ) -> None:
        if _is_xml_api_dialect(self._spec):
            self._guard(port, force)
            await self._goahead_poe_rearm(port, timeouts=timeouts)
            return
        del timeouts  # accepted-but-unused; uniform writer surface (see sync).
        path = _require_path(
            self.model.key, self._spec.poe_config_path, "web PoE config"
        )
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            await self._xui_poe_reset(path, port)
            return
        page = await self.session.get_page(path)
        write = SentWrite(f"PoE power cycle of port {port}")
        with write.step():
            await self.session.post_form(
                path, forms.poe_reset_form(port=port, csrf_hash=_csrf(page))
            )

    async def clear_poe_fault(
        self,
        port: int,
        *,
        force: bool = False,
        timeouts: PoeCycleTimeouts | None = None,
    ) -> None:
        """Async twin of ``HttpWriter.clear_poe_fault`` (see its docs)."""
        if _is_xml_api_dialect(self._spec):
            self._guard(port, force)
            await self._goahead_poe_rearm(port, timeouts=timeouts)
            return
        del timeouts  # accepted-but-unused; uniform writer surface (see sync).
        path = _require_path(
            self.model.key, self._spec.poe_config_path, "web PoE config"
        )
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            await self._xui_poe_reset(path, port)
            return
        page = await self.session.get_page(path)
        write = SentWrite(f"PoE fault clear on port {port}")
        with write.step():
            await self.session.post_form(
                path, forms.poe_reset_form(port=port, csrf_hash=_csrf(page))
            )

    async def _xui_poe_reset(self, path: str, port: int) -> None:
        """Async twin of ``HttpWriter._xui_poe_reset`` (see its docs)."""
        page = parse.parse_xui_list_page(await self.session.get_page(path), page=path)
        row = _find_xui_row(page, port, _XUI_POE_IFNAME, f"{self.model.key!r} PoE")
        write = SentWrite(f"PoE reset of port {port}")
        with write.step():
            applied = await self.session.post_form(
                page.action,
                forms.xui_row_apply_form(
                    page,
                    row,
                    {_XUI_POE_RESET: _XUI_POE_RESET_VALUE},
                    button=_poe_reset_button(page, self.model.key),
                    omit=_XUI_POE_RESET_OMITS,
                ),
            )
            _raise_on_fastpath_err_flag(applied, f"PoE reset of port {port}")

    async def _require_vlan_exists(self, vlan: int) -> None:
        """Async twin of ``HttpWriter._require_vlan_exists`` (see its docs)."""
        if self._spec.vlan_config_path is None:
            return
        page = await self.session.get_page(self._spec.vlan_config_path)
        known = (
            set(parse.parse_goahead_vlan_names(page))
            if _is_xml_api_dialect(self._spec)
            else set(_parse_vlan_ids(self._spec, page))
        )
        if vlan not in known:
            raise HttpUnexpectedPageError(
                f"VLAN {vlan} does not exist (known: {sorted(known)})"
            )

    async def set_pvid(self, port: int, vlan: int, *, force: bool = False) -> None:
        self._guard(port, force)
        _require_pvid_write(self._spec, self.model.key)
        path = _require_path(self.model.key, self._spec.pvid_path, "port PVIDs")
        await self._require_vlan_exists(vlan)
        if _is_xml_api_dialect(self._spec):
            before = dict(parse.parse_goahead_pvids(await self.session.get_page(path)))
            write = SentWrite(f"PVID of port {port} -> {vlan}", before.get(port))
            with write.step():
                await self._goahead_write(
                    goahead.pvid_body(goahead.port_interface_name(port), vlan),
                    f"PVID for port {port} -> {vlan}",
                )
            with write.read_back():
                now = dict(parse.parse_goahead_pvids(await self.session.get_page(path)))
            if now.get(port) != vlan:
                raise WriteVerificationError(
                    f"PVID for port {port} did not read back as {vlan}",
                    before=before.get(port),
                    after=now.get(port),
                )
            return
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            await self._set_gs110emx_pvid(path, port, vlan)
            return
        if _is_fastpath_dialect(self._spec):
            await self._set_fastpath_pvid(path, port, vlan)
            return
        page = await self.session.get_page(path)
        write = SentWrite(f"PVID of port {port} -> {vlan}")
        with write.step():
            await self.session.post_form(
                path, forms.pvid_form(port=port, vlan=vlan, csrf_hash=_csrf(page))
            )
        with write.read_back():
            after = dict(parse.parse_pvids(await self.session.get_page(path)))
        if after.get(port) != vlan:
            raise WriteVerificationError(
                f"PVID for port {port} did not read back as {vlan}",
                before=None,
                after=after.get(port),
            )

    async def _set_fastpath_pvid(self, path: str, port: int, vlan: int) -> None:
        """Async twin of ``HttpWriter._set_fastpath_pvid`` (see its docs)."""
        page = parse.parse_xui_list_page(await self.session.get_page(path), page=path)
        row = _find_xui_row(page, port, _XUI_PVID_IFNAME, f"{self.model.key!r} PVID")
        body = forms.xui_row_apply_form(
            page,
            row,
            _pvid_changes(row, vlan),
            button=_XUI_PVID_APPLY,
            omit=_pvid_omits(row),
        )
        write = SentWrite(f"PVID of port {port} -> {vlan}", row.field(_XUI_PVID))
        with write.step():
            applied = await self.session.post_form(page.action, body)
            _raise_on_fastpath_err_flag(applied, f"PVID of port {port} -> {vlan}")
        with write.read_back():
            after = parse.parse_xui_list_page(
                await self.session.get_page(path), page=path
            )
        _verify_xui_pvids(page, after, row, port, vlan)

    async def _set_gs110emx_pvid(self, path: str, port: int, vlan: int) -> None:
        """Async twin of ``HttpWriter._set_gs110emx_pvid`` (see its docs)."""
        page = _membership_page_name(path)
        before = dict(parse.parse_gs110emx_pvids(await self.session.get_page(path)))
        if port not in before:
            raise ValueError(
                f"{page}: port {port} is not one of this switch's ports "
                f"({sorted(before)})"
            )
        write = SentWrite(f"PVID of port {port} -> {vlan}", before[port])
        with write.step():
            reply = await self.session.post_form(
                path, forms.gs110emx_pvid_form(port=port, vlan=vlan)
            )
            err = parse.parse_gs110emx_err_msg(reply)
            if err:
                raise HttpError(
                    f"{page}: switch refused PVID for port {port} -> {vlan}; "
                    f"it said: {err!r}"
                )
        with write.read_back():
            after = dict(parse.parse_gs110emx_pvids(await self.session.get_page(path)))
        if after.get(port) != vlan:
            raise WriteVerificationError(
                f"PVID for port {port} did not read back as {vlan} on {page}",
                before=before.get(port),
                after=after.get(port),
            )

    async def set_vlan_membership(
        self, vlan: int, port: int, mode: VlanMode, *, force: bool = False
    ) -> None:
        self._guard(port, force)
        if _is_fastpath_dialect(self._spec):
            await self._set_fastpath_membership(vlan, port, mode)
            return
        if _is_xml_api_dialect(self._spec):
            await self._set_goahead_membership(vlan, port, mode)
            return
        path = _require_path(
            self.model.key, self._spec.vlan_membership_path, "VLAN membership"
        )
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            await self._set_gs110emx_membership(path, vlan, port, mode)
            return
        html = await self._read_plus_membership(path, vlan)
        states = parse.parse_membership(html, self.model.port_count)
        before = states.get(port)
        states[port] = mode
        hidden = forms.membership_hidden_mem(states, self.model.port_count)
        write = membership_write(vlan, port, mode, before)
        with write.step():
            await self.session.post_form(
                path,
                forms.membership_form(
                    vlan=vlan, hidden_mem=hidden, csrf_hash=_csrf(html)
                ),
            )
        with write.read_back():
            verify = await self._read_plus_membership(path, vlan)
            after = parse.parse_membership(verify, self.model.port_count)
        if after.get(port) is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value}",
                before=before,
                after=after.get(port),
            )

    async def _create_gs110emx_vlan(self, vlan: int) -> None:
        """Async twin of ``HttpWriter._create_gs110emx_vlan`` (see its docs)."""
        path = _require_path(self.model.key, self._spec.vlan_rows_path, "VLAN rows")
        _require_gs110emx_vlan_id(vlan)
        before = parse.parse_gs110emx_vlan_page(await self.session.get_page(path))
        what = f"create VLAN {vlan}"
        body = _gs110emx_vlan_add_body(before, vlan)
        expected = {**before.vlans, vlan: ""}
        write = SentWrite(what, (before.status, before.vlans))
        with write.step():
            reply = await self.session.post_form(path, body)
        with write.read_back():
            write.hint = _gs110emx_said(reply)
            after = parse.parse_gs110emx_vlan_page(await self.session.get_page(path))
        _check_gs110emx_vlan_write(before, after, expected, what, reply)

    async def _delete_gs110emx_vlan(self, vlan: int) -> None:
        """Async twin of ``HttpWriter._delete_gs110emx_vlan`` (see its docs)."""
        path = _require_path(self.model.key, self._spec.vlan_rows_path, "VLAN rows")
        pvid_path = _require_path(self.model.key, self._spec.pvid_path, "PVID")
        _require_gs110emx_vlan_id(vlan)
        _require_no_gs110emx_pvid(
            await self.session.get_page(pvid_path), vlan, self.model.port_count
        )
        before = parse.parse_gs110emx_vlan_page(await self.session.get_page(path))
        what = f"delete VLAN {vlan}"
        body = _gs110emx_vlan_delete_body(before, vlan)
        expected = {vid: ports for vid, ports in before.vlans.items() if vid != vlan}
        write = SentWrite(what, (before.status, before.vlans))
        with write.step():
            reply = await self.session.post_form(path, body)
        with write.read_back():
            write.hint = _gs110emx_said(reply)
            after = parse.parse_gs110emx_vlan_page(await self.session.get_page(path))
        _check_gs110emx_vlan_write(before, after, expected, what, reply)

    async def _set_gs110emx_membership(
        self, path: str, vlan: int, port: int, mode: VlanMode
    ) -> None:
        """Async twin of ``HttpWriter._set_gs110emx_membership``."""
        page = _membership_page_name(path)
        await self._require_vlan_exists(vlan)
        before_html = await self._read_gs110emx_membership(path, vlan)
        before, hidden = _gs110emx_hidden_mem_with(
            before_html, port, mode, self.model.port_count, page
        )
        write = membership_write(vlan, port, mode, before)
        with write.step():
            applied = await self.session.post_form(
                path, forms.gs110emx_membership_apply_form(vlan=vlan, hidden_mem=hidden)
            )
            _check_gs110emx_membership_apply(applied, vlan, port, mode, page)
        with write.read_back():
            after_html = await self._read_gs110emx_membership(path, vlan)
            after = parse.parse_membership(after_html, self.model.port_count, page=page)
        if after.get(port) is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value} on {page}"
                f"{_empty_apply_reply_note(applied)}",
                before=before,
                after=after.get(port),
            )

    async def _read_gs110emx_membership(self, path: str, vlan: int) -> str:
        """Async twin of ``HttpWriter._read_gs110emx_membership``."""
        html = await self.session.get_page(path)
        shown = parse.parse_gs110emx_shown_vlan(html)
        if shown != vlan:
            form = _membership_form(self._spec, vlan, shown=shown)
            with vlan_select(self._spec, path):
                html = await self.session.post_form(path, form)
        # An empty reply is named by the parser; a wrong VLAN is caught here.
        parse.parse_hidden_mem(html, page=_membership_page_name(path))
        _check_membership_is_for(self._spec, html, vlan)
        return html

    async def _set_fastpath_membership(
        self, vlan: int, port: int, mode: VlanMode
    ) -> None:
        """Async twin of ``HttpWriter._set_fastpath_membership`` -- same wire flow
        and the same configured-view verification (see its docstring)."""
        get_path, post_path = fastpath_membership_paths(self._spec, self.model.key)
        before = await self._read_fastpath_membership(vlan, get_path, post_path)
        hidden = parse.fastpath_hidden_mem_with(before, port, mode)
        write = SentWrite(
            f"VLAN {vlan} membership of port {port} -> {mode.value}",
            before.configured.get(port),
        )
        with write.step():
            applied = await self.session.post_form(
                post_path,
                forms.fastpath_membership_form(
                    before, vlan=vlan, hidden_mem=hidden, apply=True
                ),
            )
            _raise_on_fastpath_err_flag(
                applied, f"VLAN {vlan} port {port} -> {mode.value}"
            )
        with write.read_back():
            after = await self._read_fastpath_membership(vlan, get_path, post_path)
        if after.configured.get(port) is not mode:
            raise WriteVerificationError(
                f"VLAN {vlan} port {port} did not read back as {mode.value} on "
                f"{post_path} (hiddenMem slot {before.port_slots.get(port)})",
                before=before.configured.get(port),
                after=after.configured.get(port),
            )

    async def _read_fastpath_membership(
        self, vlan: int, get_path: str, post_path: str
    ) -> FastpathMembership:
        page = parse.parse_fastpath_membership(await self.session.get_page(get_path))
        if page.vlan_id == vlan:
            return page
        body = forms.fastpath_membership_form(page, vlan=vlan)
        with vlan_select(self._spec, post_path):
            html = await self.session.post_form(post_path, body)
        shown = parse.parse_fastpath_membership(html)
        _require_fastpath_membership_for(shown, vlan, post_path)
        return shown

    async def _xui_vlan_page(self, path: str) -> XuiListPage:
        return parse.parse_xui_list_page(await self.session.get_page(path), page=path)

    async def _xui_create_vlan(self, path: str, vlan: int, name: str) -> None:
        """Async twin of ``HttpWriter._xui_create_vlan`` (see its docs)."""
        page = await self._xui_vlan_page(path)
        before = _xui_vlan_state(page)
        what = f"create VLAN {vlan}"
        body = _xui_vlan_add_body(page, _xui_vlan_layout(self._spec), vlan, name)
        write = SentWrite(what, before)
        with write.step():
            applied = await self.session.post_form(page.action, body)
            _raise_on_fastpath_err_flag(applied, what)
        with write.read_back():
            after = _xui_vlan_state(await self._xui_vlan_page(path))
        created = {str(vlan): (name, "Static")}
        expected = before._replace(vlans=before.vlans | created)
        _verify_xui_vlans(before, after, expected, what, applied)

    async def _xui_delete_vlan(self, path: str, vlan: int) -> None:
        """Async twin of ``HttpWriter._xui_delete_vlan`` (see its docs)."""
        page = await self._xui_vlan_page(path)
        before = _xui_vlan_state(page)
        what = f"delete VLAN {vlan}"
        body = _xui_vlan_delete_body(page, _xui_vlan_layout(self._spec), vlan)
        write = SentWrite(what, before)
        with write.step():
            applied = await self.session.post_form(page.action, body)
            _raise_on_fastpath_err_flag(applied, what)
        with write.read_back():
            after = _xui_vlan_state(await self._xui_vlan_page(path))
        rest = {vid: cells for vid, cells in before.vlans.items() if vid != str(vlan)}
        expected = before._replace(vlans=rest)
        _verify_xui_vlans(before, after, expected, what, applied)

    async def _read_plus_membership(self, path: str, vlan: int) -> str:
        """Async twin of ``HttpWriter._read_plus_membership``."""
        csrf = shown = None
        if _is_gs105pe_dialect(self._spec):
            html = await self.session.get_page(path)
            csrf = _require_csrf_hash(html)
            shown = parse.parse_selected_vlan(html)
        if shown != vlan:
            form = _membership_form(self._spec, vlan, csrf)
            with vlan_select(self._spec, path):
                html = await self.session.post_form(path, form)
        _require_membership_is_for(self._spec, html, vlan)
        return html

    async def create_vlan(self, vlan: int, name: str, *, force: bool = False) -> None:
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            # No name field on the page, and NSDP cannot store one either: the
            # name is ignored, as NsdpWriter.create_vlan ignores it.
            del name, force  # an empty VLAN disturbs no port
            await self._create_gs110emx_vlan(vlan)
            return
        if _is_xml_api_dialect(self._spec):
            del force
            before = await self._goahead_vlan_ids()
            write = SentWrite(f"creation of VLAN {vlan}", sorted(before))
            with write.step():
                await self._goahead_write(
                    goahead.vlan_create_body(vlan, name), f"create VLAN {vlan}"
                )
            with write.read_back():
                after_ids = await self._goahead_vlan_ids()
            if vlan not in after_ids:
                raise WriteVerificationError(
                    f"VLAN {vlan} was not created",
                    before=sorted(before),
                    after=sorted(after_ids),
                )
            return
        if self._spec.vlan_rows_path is not None:
            del force  # an empty VLAN disturbs no port
            await self._xui_create_vlan(self._spec.vlan_rows_path, vlan, name)
            return
        _require_csrf_dialect(self._spec, self.model.key, "create_vlan")
        del name, force
        path = _require_path(self.model.key, self._spec.vlan_config_path, "VLAN config")
        page = await self.session.get_page(path)
        write = SentWrite(f"creation of VLAN {vlan}")
        with write.step():
            await self.session.post_form(
                path, forms.vlan_add_form(vlan=vlan, csrf_hash=_csrf(page))
            )
        with write.read_back():
            after = parse.parse_vlan_ids(await self.session.get_page(path))
        if vlan not in after:
            raise WriteVerificationError(
                f"VLAN {vlan} was not created", before=None, after=after
            )

    async def delete_vlan(self, vlan: int, *, force: bool = False) -> None:
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            del force  # the facade guards protected member ports
            await self._delete_gs110emx_vlan(vlan)
            return
        if _is_xml_api_dialect(self._spec):
            del force
            before = await self._goahead_vlan_ids()
            write = SentWrite(f"deletion of VLAN {vlan}", sorted(before))
            with write.step():
                await self._goahead_write(
                    goahead.vlan_delete_body(vlan), f"delete VLAN {vlan}"
                )
            with write.read_back():
                after_ids = await self._goahead_vlan_ids()
            if vlan in after_ids:
                raise WriteVerificationError(
                    f"VLAN {vlan} was not deleted",
                    before=sorted(before),
                    after=sorted(after_ids),
                )
            return
        if self._spec.vlan_rows_path is not None:
            del force  # the facade guards protected member ports
            await self._xui_delete_vlan(self._spec.vlan_rows_path, vlan)
            return
        _require_csrf_dialect(self._spec, self.model.key, "delete_vlan")
        del force
        path = _require_path(self.model.key, self._spec.vlan_config_path, "VLAN config")
        page = await self.session.get_page(path)
        idx = _vlan_checkbox_index(page, vlan)
        if idx is None:
            raise HttpUnexpectedPageError(f"VLAN {vlan} not present to delete")
        write = SentWrite(f"deletion of VLAN {vlan}")
        with write.step():
            await self.session.post_form(
                path,
                forms.vlan_delete_form(
                    vlan=vlan, checkbox_index=idx, csrf_hash=_csrf(page)
                ),
            )
        with write.read_back():
            after = parse.parse_vlan_ids(await self.session.get_page(path))
        if vlan in after:
            raise WriteVerificationError(
                f"VLAN {vlan} was not deleted", before=None, after=after
            )

    async def reboot(self, *, force: bool = False) -> None:
        # Capability check BEFORE the force gate (see sync reboot).
        reboot_path = _require_path(
            self.model.key, self._spec.reboot_path, "web reboot"
        )
        if not force:
            raise ProtectedPortError("reboot is disruptive; pass force=True")
        landing = self._spec.vlan_config_path or self._spec.dashboard_path
        page = await self.session.get_page(
            _require_path(self.model.key, landing, "web reboot")
        )
        reply = await self.session.post_form(
            reboot_path, forms.reboot_form(csrf_hash=_csrf(page))
        )
        raise _reboot_outcome_unknown(reboot_path, reply)

    async def set_port_enabled(
        self, port: int, enabled: bool, *, force: bool = False
    ) -> None:
        """Async twin of ``HttpWriter.set_port_enabled`` (see its docs)."""
        self._guard(port, force)
        if _is_xml_api_dialect(self._spec):
            await self._set_goahead_port_enabled(
                _require_path(
                    self.model.key, self._spec.dashboard_path, "the ports page"
                ),
                port,
                enabled,
            )
            return
        path = _require_path(
            self.model.key, self._spec.port_config_path, "the port-configuration page"
        )
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            await self._set_gs110emx_port_enabled(path, port, enabled)
            return
        page = parse.parse_xui_list_page(await self.session.get_page(path), page=path)
        row = _find_xui_row(
            page, port, _XUI_PORT_IFNAME, f"{self.model.key!r} port configuration"
        )
        before = row.field(_XUI_PORT_ADMIN)
        write = SentWrite(f"admin state of port {port} -> {enabled}", before)
        with write.step():
            applied = await self.session.post_form(
                page.action,
                forms.xui_row_apply_form(
                    page,
                    row,
                    {_XUI_PORT_ADMIN: _xui_enabled(enabled)},
                    button="v_2_1_2",
                ),
            )
            _raise_on_fastpath_err_flag(applied, f"port {port} admin mode -> {enabled}")
        with write.read_back():
            after = _find_xui_row(
                parse.parse_xui_list_page(await self.session.get_page(path), page=path),
                port,
                _XUI_PORT_IFNAME,
                f"{self.model.key!r} port configuration",
            ).field(_XUI_PORT_ADMIN)
        if after != _xui_enabled(enabled):
            raise WriteVerificationError(
                f"port {port} admin mode did not read back as "
                f"{_xui_enabled(enabled)!r} on {path}",
                before=before,
                after=after,
            )

    async def _set_gs110emx_port_enabled(
        self, path: str, port: int, enabled: bool
    ) -> None:
        """Async twin of ``HttpWriter._set_gs110emx_port_enabled`` (see its docs)."""
        rows = parse.parse_gs110emx_port_form_fields(await self.session.get_page(path))
        if port not in rows:
            raise UnsupportedCapabilityError(
                f"{self.model.key!r} port configuration: port {port} is not on "
                f"this page (it renders {sorted(rows)!r})"
            )
        before = parse.parse_gs110emx_port_status(await self.session.get_page(path))
        was = next((p.admin_enabled for p in before if p.port == port), None)
        write = SentWrite(f"admin state of port {port} -> {enabled}", was)
        with write.step():
            await self.session.post_form(
                path,
                forms.gs110emx_port_admin_form(
                    port=port,
                    enabled=enabled,
                    flow_control_mode=rows[port].get("FLOW_CONTROL_MODE", "0"),
                ),
            )
        with write.read_back():
            after = parse.parse_gs110emx_port_status(await self.session.get_page(path))
            got = next((p.admin_enabled for p in after if p.port == port), None)
        if got is not enabled:
            raise WriteVerificationError(
                f"port {port} admin mode did not read back as {enabled} on {path}",
                before=was,
                after=got,
            )

    async def set_mgmt_ip(
        self, address: str, netmask: str, gateway: str, *, force: bool = False
    ) -> None:
        """Async twin of ``HttpWriter.set_mgmt_ip`` -- INCLUDING its honesty
        caveat: the apply is unverified against live hardware, because verifying
        it would have moved a real switch's management address. See the sync
        twin's docstring for exactly what is and is not proven."""
        path, fields = _require_xui_mgmt_fields(self._spec)
        if not force:
            raise ProtectedPortError(
                "set_mgmt_ip moves the address this session is using and can "
                "leave the switch unreachable; pass force=True"
            )
        page = parse.parse_xui_form_page(await self.session.get_page(path), page=path)
        was = tuple(
            page.fields.get(name)
            for name in (fields.address, fields.netmask, fields.gateway)
        )
        write = mgmt_ip_write(address, netmask, gateway, was)
        with write.step():
            applied = await self.session.post_form(
                page.action,
                forms.xui_form_apply_form(
                    page,
                    _mgmt_ip_changes(fields, address, netmask, gateway),
                    button=fields.apply_button,
                ),
            )
            _raise_on_fastpath_err_flag(
                applied, f"management IP -> {address}/{netmask}"
            )
        with write.read_back():
            after = parse.parse_xui_form_page(
                await self.session.get_page(path), page=path
            )
            got = (
                after.fields.get(fields.address),
                after.fields.get(fields.netmask),
                after.fields.get(fields.gateway),
            )
        if got != (address, netmask, gateway):
            raise WriteVerificationError(
                f"management IP did not read back as {address}/{netmask} via "
                f"{gateway} on {path}",
                before=was,
                after=got,
            )

    async def upload_certificate(
        self, cert_pem: str, key_pem: str, *, force: bool = False
    ) -> None:
        # Async twin of HttpWriter.upload_certificate -- same capability-before-
        # force ordering and same grounded wire shape (shared pure helpers).
        _reject_known_unimplemented_cert_upload(self.model.key)
        if self._spec.html_dialect is HtmlDialect.GOAHEAD_XML:
            path, body = _cert_upload_xml(self._spec, cert_pem, key_pem)
            if not force:
                raise ProtectedPortError(
                    "SSL-certificate upload replaces the switch's running "
                    "certificate and is disruptive; pass force=True"
                )
            write = SentWrite("HTTPS certificate upload")
            with write.step():
                _check_goahead_upload_response(await self.session.post_xml(path, body))
            return
        path, fields, payload = _cert_upload_multipart(self._spec, cert_pem, key_pem)
        if not force:
            raise ProtectedPortError(
                "SSL-certificate upload replaces the switch's running "
                "certificate and is disruptive; pass force=True"
            )
        write = SentWrite("HTTPS certificate upload")
        with write.step():
            _check_multipart_cert_response(
                await self.session.post_multipart(path, fields, payload)
            )

    async def set_hostname(self, name: str, *, force: bool = False) -> None:
        """Async twin of ``HttpWriter.set_hostname`` (see its docs)."""
        del force  # renaming cannot strand a switch; reversible by writing back
        if self._spec.html_dialect is HtmlDialect.GS110EMX:
            await self._set_gs110emx_hostname(name)
            return
        if not _is_xml_api_dialect(self._spec):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: this backend does not expose a "
                "host-name write"
            )
        path = _require_path(
            self.model.key, self._spec.sysinfo_path, "the system-information page"
        )
        before = parse.parse_goahead_hostname(await self.session.get_page(path))
        # DeviceBasicInfo is a SCALAR section, so the body carries the field
        # directly rather than a repeated <Entry>. The page's own JS rejects
        # '&' in this field client-side; the value is XML-escaped here, and the
        # switch's verdict is what the statusCode check reports.
        write = SentWrite(f"host name -> {name!r}", before)
        with write.step():
            await self._goahead_write(
                goahead.write_body("DeviceBasicInfo", "set", [{"deviceName": name}]),
                f"hostname -> {name!r}",
            )
        with write.read_back():
            after = parse.parse_goahead_hostname(await self.session.get_page(path))
        if after != name:
            raise WriteVerificationError(
                f"hostname did not read back as {name!r}", before=before, after=after
            )

    async def _set_gs110emx_hostname(self, name: str) -> None:
        """Async twin of ``HttpWriter._set_gs110emx_hostname`` (see its docs)."""
        # The page's own checkValidName() builds its allowed set from
        # `for (var i = 32; i < 127; i++)` -- so ASCII 32..126, and nothing
        # else. The input carries maxlength="20". Enforced here so the caller
        # gets a reason rather than a silently blanked field (that validator
        # sets the box to "" and pops an alert on failure).
        #
        # isascii() AND isprintable(), not isprintable() alone: the latter is
        # Unicode-aware, so an em dash passes it and would have been posted to
        # a page that rejects it.
        if (
            not name
            or len(name) > _EMX_NAME_MAX
            or not (name.isascii() and name.isprintable())
        ):
            raise UnsupportedCapabilityError(
                f"GS110EMX host name {name!r} is not acceptable to this page: it "
                f"takes 1-{_EMX_NAME_MAX} printable ASCII characters"
            )
        path = _require_path(
            self.model.key, self._spec.sysinfo_path, "the system-information page"
        )
        before = parse.parse_sysinfo(await self.session.get_page(path))
        addressing = (
            before.ip_mode,
            before.ip_address,
            before.subnet_mask,
            before.gateway_address,
        )
        write = SentWrite(f"host name -> {name!r}", before.switch_name)
        with write.step():
            await self.session.post_form(
                path,
                forms.gs110emx_switch_info_form(
                    switch_name=name,
                    dhcp_mode=(
                        forms.EMX_DHCP_ON
                        if before.ip_mode is IpMode.DHCP
                        else forms.EMX_DHCP_OFF
                    ),
                    ip_address=before.ip_address,
                    subnet_mask=before.subnet_mask,
                    gateway_address=before.gateway_address,
                ),
            )
        with write.read_back():
            after = parse.parse_sysinfo(await self.session.get_page(path))
            # The addressing check comes FIRST and is the one that matters: a
            # rename that moved the management address is a far worse outcome than
            # a rename that did not happen, and the caller must hear about it even
            # if the name did change.
            now = (
                after.ip_mode,
                after.ip_address,
                after.subnet_mask,
                after.gateway_address,
            )
        if now != addressing:
            raise WriteVerificationError(
                "the host-name write CHANGED this switch's management "
                "addressing -- it may be unreachable at the old address",
                before=addressing,
                after=now,
            )
        if after.switch_name != name:
            raise WriteVerificationError(
                f"hostname did not read back as {name!r}",
                before=before.switch_name,
                after=after.switch_name,
            )

    async def set_port_speed(
        self, port: int, speed: PortSpeed, *, force: bool = False
    ) -> None:
        """Async twin of ``HttpWriter.set_port_speed`` -- see it."""
        self._guard(port, force)
        if not _is_xml_api_dialect(self._spec):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: no HTTP speed/duplex write form has "
                "been captured for this web UI dialect"
            )
        if (
            not speed.autonegotiate
            and (speed.speed_mbps, speed.full_duplex)
            not in goahead.GOAHEAD_FORCED_SPEEDS
        ):
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: this web UI offers no "
                f"{speed} choice (its Speed control lists 10/100 half or full, "
                "1000 full, and Auto)"
            )
        path = _require_path(
            self.model.key, self._spec.dashboard_path, "the ports page"
        )

        def configured(body: str) -> PortSpeed | None:
            rows = parse.parse_goahead_ports(body)
            return next((p.speed_config for p in rows if p.port == port), None)

        before = configured(await self.session.get_page(path))
        write = SentWrite(f"speed of port {port} -> {speed}", before)
        with write.step():
            await self._goahead_write(
                goahead.port_speed_body(goahead.port_interface_name(port), port, speed),
                f"port {port} speed -> {speed}",
            )
        with write.read_back():
            after = configured(await self.session.get_page(path))
        if after != speed:
            raise WriteVerificationError(
                f"speed for port {port} did not read back as {speed}",
                before=before,
                after=after,
            )

    async def set_flow_control(
        self, port: int, enabled: bool, *, force: bool = False
    ) -> None:
        """This backend cannot configure flow control on this UI.

        Refused by name, and this one is a MEASURED absence rather than an
        unsearched one. The GoAhead ports page publishes
        ``flowControlAdminType``/``flowControlOperType`` but has no control
        for either: its ``slct*`` selects are Admin Mode and Port Speed
        only, and its submit builder emits no flow-control field at all
        (see tests/fixtures/http/gs728tpp_ports.xml). Flow control lives on
        a different page of that UI which has not been captured, and the
        FASTPATH XUI equivalent has not either.
        """
        raise UnsupportedCapabilityError(
            f"model {self.model.key!r}: this web UI's ports page reports flow "
            "control but carries no control to change it"
        )

    def _syslog_path(self) -> str:
        return _require_path(
            self.model.key, self._spec.syslog_path, "remote-logging configuration"
        )

    async def _syslog_page(self) -> XuiListPage:
        """Async twin of ``HttpWriter._syslog_page`` (see its docs)."""
        if self._spec.html_dialect is not HtmlDialect.M4300:
            raise UnsupportedCapabilityError(
                f"model {self.model.key!r}: no syslog-collector row write is "
                "grounded for this web UI dialect (only the M4300 pages render "
                "the template row and declare their cell metadata)"
            )
        page = parse.parse_xui_list_page(
            await self.session.get_page(self._syslog_path()),
            page="syslog configuration",
        )
        if not page.template:
            raise HttpUnexpectedPageError(
                "the syslog page renders no v_g_* template row, so a collector "
                "cannot be added through it"
            )
        return page

    async def add_syslog_collector(
        self, host: str, *, port: int = 514, severity: int = 6, force: bool = False
    ) -> None:
        """Refused, as by ``HttpWriter.add_syslog_collector`` (see its docs)."""
        raise UnsupportedCapabilityError(
            f"model {self.model.key!r}: this web UI refuses a collector add "
            "(measured: HTTP 200 + \"Failed to Set 'Host Address'\"); the page's "
            "delete works, and the CLI backend adds"
        )

    async def remove_syslog_collector(self, host: str, *, force: bool = False) -> None:
        """Async twin of ``HttpWriter.remove_syslog_collector`` (see its docs)."""
        del force
        page = await self._syslog_page()
        before = parse.parse_xui_syslog(
            await self.session.get_page(self._syslog_path())
        )
        if not any(s.host == host for s in before.servers):
            raise HttpUnexpectedPageError(f"no syslog collector for {host!r} to remove")
        row = page.row_for(f"v_{parse.SYSLOG_HOST_ADDRESS}", host)
        if row is None:
            raise HttpUnexpectedPageError(
                f"the syslog page renders no row for {host!r}"
            )
        write = SentWrite(f"removal of syslog collector {host!r}", before.servers)
        with write.step():
            await self.session.post_form(
                page.action,
                forms.xui_row_delete_form(
                    page,
                    row,
                    status_column=parse.SYSLOG_HOST_ROW_STATUS,
                    button=_XUI_SYSLOG_DELETE,
                ),
            )
        with write.read_back():
            after = parse.parse_xui_syslog(
                await self.session.get_page(self._syslog_path())
            )
        if any(s.host == host for s in after.servers):
            raise WriteVerificationError(
                f"syslog collector {host!r} is still configured after delete",
                before=before.servers,
                after=after.servers,
            )

    async def set_syslog_enabled(self, enabled: bool, *, force: bool = False) -> None:
        """This backend does not serve a remote-logging toggle.

        Refused by name rather than returned empty: an empty answer here
        would be indistinguishable from a switch that genuinely has none.
        """
        raise UnsupportedCapabilityError(
            f"model {self.model.key!r}: this backend does not expose "
            "a remote-logging toggle"
        )
