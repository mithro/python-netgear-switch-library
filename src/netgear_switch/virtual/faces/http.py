"""A real ``http.server`` web-UI face serving a ``VirtualSwitchState``.

Binds a ``ThreadingHTTPServer`` to an ephemeral TCP port on ``127.0.0.1`` and
serves the login CGI + read/write CGI pages from device state via
``virtual.web``. Both httpx transport clients (sync + async) are exercised
end-to-end against it with no hardware.

A real switch never fabricates a 200 for a capability it doesn't have, so
this face 404s any request whose path is not one of this model's *populated*
``HttpModelSpec`` fields, before ever calling into ``virtual.web`` — that
module's ``render_page`` has a deliberately permissive catch-all (see its
docstring) that is only safe to reach for a path this spec actually
advertises.

Teardown is deterministic: ``stop()`` calls ``shutdown()`` (unblocks
``serve_forever``), joins the server thread, then ``server_close()`` closes the
listening socket — so nothing leaks under ``-W error::ResourceWarning``.
"""

from __future__ import annotations

import dataclasses
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs

from ...protocols.http.crypt import merge_hash_md5
from ...protocols.http.endpoints import HtmlDialect, HttpModelSpec, LoginScheme
from .. import (
    web,
    web_fastpath_vlan,
    web_fastpath_xui,
    web_gs105pe,
    web_gs110emx,
    web_gs728tpp,
    web_gsm7228ps,
    web_gsm7228ps_vlan,
    web_gsm7252ps,
    web_gsm7252ps_vlan,
    web_m4300,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from ..state import VirtualSwitchState

# A virtual (non-real) session token issued to a token-session (GAMBIT)
# login on the mock face -- analogous to `_cookie` below for cookie-session
# models. Any non-empty string works: real hardware generates one per login,
# but the mock's job is proving the *shape* of the exchange (see
# `parse.parse_gambit_token`), not producing a cryptographically-real value.
_VIRTUAL_TOKEN = "virtual-gambit-session-token-0123456789abcdef"

# Every path-shaped field an HttpModelSpec may populate, other than
# login_path/login_post_path (both handled separately as the login
# handshake, never as a generically-servable read/write page). A model that
# leaves one of the rest None does not serve that endpoint at all.
#
# Derived from the dataclass itself (rather than hand-maintained) so a future
# spec field ending in "_path" is picked up automatically instead of silently
# 404ing forever.
_PATH_FIELDS: tuple[str, ...] = tuple(
    f.name
    for f in dataclasses.fields(HttpModelSpec)
    if f.name.endswith("_path") and f.name not in ("login_path", "login_post_path")
)


# The XUI write pages a managed model serves, plus their POST targets. On real
# firmware every one of these pages GETs at ``<page>.html`` and POSTs to
# ``<page>.html/a1`` (its second form's ACTION), so the mock must serve BOTH or
# a faithful writer's apply would 404 against it while working on hardware.
_XUI_WRITE_PATH_FIELDS = (
    "port_config_path",
    "poe_config_path",
    "mgmt_ip_path",
    # The syslog page posts collector row add/delete to its own /a1.
    "syslog_path",
    "vlan_rows_path",
)


def _xui_write_paths(spec: HttpModelSpec) -> dict[str, str]:
    """``{"<page>.html/a1": "<page>.html"}`` for every XUI write page."""
    paths = [getattr(spec, name) for name in _XUI_WRITE_PATH_FIELDS]
    if spec.pvid_rows_verified is not None:
        # Only where a capture settles what the page sends; 404 for the others.
        paths.append(spec.pvid_path)
    return {f"{path}/a1": path for path in paths if path is not None}


def _known_paths(spec: HttpModelSpec) -> set[str]:
    """The set of paths ``spec`` actually serves (populated fields only)."""
    paths = {
        value for name in _PATH_FIELDS if (value := getattr(spec, name)) is not None
    }
    return paths | set(_xui_write_paths(spec))


def _parse_multipart(
    raw: bytes, boundary: str
) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    """Minimal ``multipart/form-data`` parser for the mock face.

    Returns ``(fields, files)`` where ``fields`` maps each plain part's name to
    its text value and ``files`` maps each file part's name to
    ``(filename, content_bytes)``. Deliberately small (test infra only); it is
    enough to validate the field names and record the uploaded certificate.
    """
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    delim = b"--" + boundary.encode("latin-1")
    for chunk in raw.split(delim):
        # Trim only the ONE framing CRLF each side (never .strip(), which would
        # also eat an empty-value part's body separator -> the field would look
        # absent). The preamble ("") and the closing "--"/"--\r\n" have no
        # header block and fall through the ``\r\n\r\n`` check below.
        part = chunk[2:] if chunk.startswith(b"\r\n") else chunk
        if part.endswith(b"\r\n"):
            part = part[:-2]
        if b"\r\n\r\n" not in part:
            continue
        head, _, body = part.partition(b"\r\n\r\n")
        headers = head.decode("latin-1")
        name_m = re.search(r'name="([^"]*)"', headers)
        if name_m is None:
            continue
        name = name_m.group(1)
        file_m = re.search(r'filename="([^"]*)"', headers)
        if file_m is not None:
            files[name] = (file_m.group(1), body)
        else:
            fields[name] = body.decode("latin-1")
    return fields, files


class VirtualHttpFace:
    """A ``ThreadingHTTPServer`` web-UI face serving a ``VirtualSwitchState``."""

    def __init__(
        self,
        state: VirtualSwitchState,
        spec: HttpModelSpec,
        *,
        host: str = "127.0.0.1",
        password: str = "password",
        rand: str = "1234",
        port: int = 0,
        lock: threading.Lock | None = None,
        on_change: Callable[[], None] = lambda: None,
    ) -> None:
        self.state = state
        self.spec = spec
        self.host = host
        # Requested bind port (0 = ephemeral); the bound port is returned by
        # ``start()`` and read off ``server.server_address``.
        self.port = port
        self.password = password
        self.rand = rand
        self._known_paths = _known_paths(spec)
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._cookie = f"{spec.cookie_name}=virtualsid"
        self._token = _VIRTUAL_TOKEN
        # Token-session (GS110EMX) logins currently held. A login takes a
        # slot, a logout gives it back, and with none left the login is
        # refused -- see ``_token_login``. ``_token`` is whichever of them
        # the request being rendered carries. A cookie-session model's session
        # ids are held here too, with no limit: none was ever measured.
        self._sessions: list[str] = []
        self._logins = 0
        # Fixed per-session path the GoAhead XML_API login redirect advertises
        # (real firmware mints a fresh one per login; the mock proves the shape,
        # not the randomness -- like ``_token`` for the GAMBIT scheme).
        self._session_path = "cs0000face"
        # ThreadingHTTPServer runs one thread per request; do_GET/do_POST
        # mutate shared VirtualSwitchState via web.render_page/apply_form
        # with no lock of their own, so two overlapping requests (e.g. a
        # sync and an async client hitting the same VirtualSwitch) would
        # race. Serialize just the render/apply critical section on this
        # single lock rather than the whole request. ``VirtualSwitch`` passes the
        # lock its CLI sessions use too.
        self._lock = lock if lock is not None else threading.Lock()
        # Called, under the lock, after a POST that may have changed the state.
        self._on_change = on_change

    def start(self) -> int:
        face = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:  # silence stderr
                return

            def _raw(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0"))
                return self.rfile.read(length) if length else b""

            def _body(self, raw: bytes) -> dict[str, str]:
                # Blank fields are kept: a server receives them, and a page can
                # tell "sent blank" from "not sent".
                fields = parse_qs(raw.decode("latin-1"), keep_blank_values=True)
                return {k: v[0] for k, v in fields.items()}

            def _send(
                self, text: str, status: int = 200, *, cookie: bool = False
            ) -> None:
                data = text.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                if cookie:
                    self.send_header("Set-Cookie", f"{face._new_cookie()}; path=/")
                self.end_headers()
                self.wfile.write(data)

            def _cookie_ok(self) -> bool:
                """Whether a cookie-session model holds this request's session;
                if not, answer as the switch does.

                The M4300-16X was seen redirecting such a read to its login page.
                ASSUMED, never captured: that the M4300-24X does too, that the
                GSM7252PS and GSM7228PS answer with the login page itself, that
                the GS305EP and GS105PE answer with a "Redirect to Login" page,
                and that every model answers a POST as it does a GET."""
                if face.spec.session_token_field is not None:
                    return True
                sent = self.headers.get("Cookie", "").split("; ")
                with face._lock:
                    if any(c in sent for c in face._sessions):
                        return True
                if face.spec.scheme is LoginScheme.CHEETAH_V1:
                    self.send_response(302)
                    self.send_header("Location", face.spec.login_path)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif face.spec.scheme is LoginScheme.CHEETAH_FORM:
                    self._send(web.render_cheetah_login(face.spec))
                else:
                    self._send(web.render_redirect_to_login())
                return False

            def _referer_ok(self, *, is_post: bool = False) -> bool:
                """Mirror real hardware's CSRF guard: a model with
                ``needs_referer`` (the M4300 /v1 UI) answers 403 to any request
                without a Referer, so a transport that stopped sending it would
                be caught here rather than passing silently.

                The AV-era M4300-16X firmware (the ``secure`` M4300 spec, HTTPS
                on :49152) additionally demands an ``Origin`` header on POSTs and
                answers ``403 Forbidden`` without one -- isolated live on
                10.1.5.20:49152 (2026-07-30): the SAME POST body returned 403 with
                Referer alone and 200 once Origin was added, and dropping Referer
                while keeping Origin went back to 403. Reproduced here because it
                is exactly the kind of refusal a lenient mock would hide: with it
                missing, the whole VLAN-membership write path looked impossible on
                that SKU (every POST 403'd) while the pages GET fine.
                """
                if not face.spec.needs_referer:
                    return True
                if "Referer" not in self.headers:
                    return False
                if is_post and face.spec.secure:
                    return "Origin" in self.headers
                return True

            def _goahead_get(self) -> None:
                """Serve the GoAhead XML_API GET flow: GET / -> 302 to the
                session path; ``<sess>/System.xml?action=login`` -> statusCode +
                sessionID header; ``<sess>/wcd?{..}`` -> the rendered data
                block. Any other path 404s (the mock never fabricates a page)."""
                from urllib.parse import parse_qs, unquote

                path_only = self.path.split("?", 1)[0]
                query = self.path[len(path_only) + 1 :] if "?" in self.path else ""
                if path_only == "/":
                    self.send_response(302)
                    self.send_header("Location", f"/{face._session_path}/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path_only.endswith("/System.xml") and "action=login" in query:
                    params = {k: v[0] for k, v in parse_qs(query).items()}
                    ok = (
                        params.get("user") == face.spec.username
                        and params.get("password") == face.password
                    )
                    code = "0" if ok else "1"
                    body = (
                        '<?xml version="1.0" encoding="UTF-8" ?>'
                        f"<ResponseData><statusCode>{code}</statusCode>"
                        "</ResponseData>"
                    )
                    data = body.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/xml")
                    if ok:
                        self.send_header("sessionID", "virtualsid")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                decoded = unquote(self.path)
                if "wcd?" in decoded:
                    # Real hardware answers an unauthenticated wcd read with
                    # HTTP 200 and statusCode 4 -- NOT a redirect (captured; see
                    # web_gs728tpp.unauthenticated_response). The transport sets
                    # sessionID=virtualsid as a cookie post-login.
                    if "sessionID=virtualsid" not in self.headers.get("Cookie", ""):
                        self._send(web_gs728tpp.unauthenticated_response())
                        return
                    with face._lock:
                        page = web_gs728tpp.render_wcd(
                            face.state, decoded[decoded.find("wcd?") :]
                        )
                    if page is None:
                        self._send("<html><body>Not Found</body></html>", 404)
                    else:
                        self._send(page)
                    return
                self._send("<html><body>Not Found</body></html>", 404)

            def _goahead_post(self) -> None:
                """Serve the GoAhead XML_API write flow.

                EVERY write on this UI is a POST of an XML body to
                ``<sess>/wcd``; the object name and ``action`` attribute inside
                the body select the operation -- VLAN create/delete, VLAN
                membership, PVID, PoE admin, port admin, certificate import.
                A POST to any other path 404s (the mock never fabricates a
                page)."""
                path_only = self.path.split("?", 1)[0]
                # Real hardware answers an unauthenticated write the same way it
                # answers an unauthenticated read: HTTP 200, statusCode 4.
                if "sessionID=virtualsid" not in self.headers.get("Cookie", ""):
                    self._send(web_gs728tpp.unauthenticated_response())
                    return
                if not path_only.endswith("/wcd"):
                    self._send("<html><body>Not Found</body></html>", 404)
                    return
                raw = self._raw()
                with face._lock:
                    response = web_gs728tpp.apply_write(face.state, raw.decode("utf-8"))
                    face._on_change()
                self._send(response)

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if not self._referer_ok():
                    self._send("403 Forbidden", 403)
                    return
                if face.spec.html_dialect is HtmlDialect.GOAHEAD_XML:
                    self._goahead_get()
                    return
                if path == face.spec.login_path:
                    if face.spec.session_token_field is not None:
                        self._send(web_gs110emx.render_login(face.rand))
                    elif face.spec.password_field == "pwd":
                        self._send(web.render_cheetah_login(face.spec))
                    else:
                        self._send(web.render_login(face.rand))
                    return
                if path not in face._known_paths:
                    self._send("<html><body>Not Found</body></html>", 404)
                    return
                if not self._cookie_ok():
                    return
                if face.spec.session_token_field is not None:
                    query = parse_qs(self.path.partition("?")[2])
                    token = query.get(face.spec.session_token_field, [""])[0]
                    if path == face.spec.logout_path:
                        self._send(face._token_logout(token))
                        return
                    if not face._token_live(token):
                        self._send(web_gs110emx.render_session_lost())
                        return
                if path == face.spec.logout_path:
                    face._cookie_logout(self.headers.get("Cookie", ""))
                with face._lock:
                    if (fp := face._render_fastpath_vlan_page(path, {})) is not None:
                        page = fp
                    elif (xw := face._render_fastpath_xui_page(path, {})) is not None:
                        page = xw
                    elif face.spec.session_token_field is not None:
                        page = face._render_token_page(path, {})
                    elif (gs105 := face._render_gs105pe_page(path, {})) is not None:
                        page = gs105
                    elif (m43 := face._render_m4300_page(path)) is not None:
                        page = m43
                    elif (s33 := face._render_s3300_page(path)) is not None:
                        page = s33
                    elif (xe := face._render_xe_page(path)) is not None:
                        page = xe
                    else:
                        page = web.render_page(face.state, face.spec, path, {})
                self._send(page)

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                if not self._referer_ok(is_post=True):
                    self._send("403 Forbidden", 403)
                    return
                if face.spec.html_dialect is HtmlDialect.GOAHEAD_XML:
                    # The only GoAhead write wired is the SSL-cert import (a raw
                    # XML POST to <sess>/wcd); _goahead_post 404s anything else.
                    self._goahead_post()
                    return
                raw = self._raw()
                content_type = self.headers.get("Content-Type", "")
                # SSL-cert upload: a multipart POST to this model's grounded
                # cert-upload endpoint. Handle it BEFORE the urlencoded body
                # parse (a multipart body is not urlencoded) so the mock records
                # the certificate exactly as real firmware would receive it.
                if path == face.spec.cert_upload_path and content_type.startswith(
                    "multipart/form-data"
                ):
                    if not self._cookie_ok():
                        return
                    status, page = face._handle_cert_upload(content_type, raw)
                    self._send(page, status)
                    return
                form = self._body(raw)
                login_post_path = face.spec.login_post_path or face.spec.login_path
                if path == login_post_path:
                    ok = face._login_response(form) == "OK"
                    if face.spec.session_token_field is not None:
                        self._send(face._token_login(ok))
                    else:
                        self._send("OK" if ok else "Login failed", cookie=ok)
                    return
                if path not in face._known_paths:
                    self._send("<html><body>Not Found</body></html>", 404)
                    return
                if not self._cookie_ok():
                    return
                if face.spec.session_token_field is not None and not face._token_live(
                    form.get(face.spec.session_token_field, "")
                ):
                    self._send(web_gs110emx.render_session_lost())
                    return
                with face._lock:
                    if (fp := face._render_fastpath_vlan_page(path, form)) is not None:
                        page = fp
                    elif (xw := face._render_fastpath_xui_page(path, form)) is not None:
                        page = xw
                    elif face.spec.session_token_field is not None:
                        page = face._render_token_page(path, form)
                    elif (gs105 := face._render_gs105pe_page(path, form)) is not None:
                        page = gs105
                    elif (m43 := face._render_m4300_page(path)) is not None:
                        page = m43
                    elif (s33 := face._render_s3300_page(path)) is not None:
                        page = s33
                    elif (xe := face._render_xe_page(path)) is not None:
                        page = xe
                    else:
                        web.apply_form(face.state, face.spec, path, form)
                        page = web.render_page(face.state, face.spec, path, form)
                    face._on_change()
                if page is web_gs105pe.NO_REPLY:
                    self.close_connection = True
                    return
                self._send(page)

        server = ThreadingHTTPServer((self.host, self.port), Handler)
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            # ``stop()`` waits for up to one interval, by default half a second.
            kwargs={"poll_interval": 0.02},
            name="virtual-http-face",
            daemon=True,
        )
        self._thread.start()
        return int(server.server_address[1])

    def _render_gs105pe_page(self, path: str, form: dict[str, str]) -> str | None:
        """Apply ``form`` (empty for a GET) and render a GS105PE page from state,
        or ``None`` if this model is not gs105pe (so the caller falls through to
        the generic renderer).

        Without this, a gs105pe VirtualSwitch fell through to ``web.render_page``
        whose permissive catch-all returns a fabricated 200 -- the mock silently
        reported every port DOWN while the seed had ports 3 and 5 UP, exactly
        the "mock must never fabricate" rule this face's docstring states.
        """
        from ...protocols.http.endpoints import HtmlDialect

        if self.spec.html_dialect is not HtmlDialect.GS105PE:
            return None
        web_gs105pe.apply_write(self.state, self.spec, path, form)
        if path == self.spec.dashboard_path:
            return web_gs105pe.render_status(self.state)
        if path == self.spec.stats_path:
            return web_gs105pe.render_port_statistics(self.state)
        if path == self.spec.pvid_path:
            return web_gs105pe.render_pvid(self.state)
        if path == self.spec.vlan_config_path:
            return web_gs105pe.render_vlan_config(self.state)
        if path == self.spec.sysinfo_path:
            return web_gs105pe.render_switch_info(self.state)
        if path == self.spec.vlan_membership_path:
            return web_gs105pe.handle_vlan_membership(self.state, form)
        return None

    def _render_fastpath_xui_page(self, path: str, form: dict[str, str]) -> str | None:
        """Serve a managed model's XUI write page, applying the form first.

        Covers ``portsConfiguration.html`` (set_port_enabled),
        ``poeInterfaceConfiguration.html`` (set_poe / cycle_poe /
        clear_poe_fault) and the model's management-IP page -- both the GET page
        and its ``/a1`` POST target, which is where real firmware's second form
        submits. ``None`` = not one of these, so the caller falls through.

        The apply happens BEFORE the re-render and its refusal (``err_msg``) is
        rendered onto the page as ``err_flag=1`` on a **200**, which is how these
        pages report a rejection -- never an HTTP error status.
        """
        if self.spec.html_dialect is HtmlDialect.GS110EMX:
            return None  # not an XUI web UI: ``_render_token_page`` serves it
        writes = _xui_write_paths(self.spec)
        page_path = writes.get(path, path)
        if page_path == self.spec.syslog_path:
            # Collector row add/delete. Only the M4300 pages carry the metadata
            # the writer depends on, and the writer refuses the other dialects,
            # so the fake must not accept them either.
            if self.spec.html_dialect is not HtmlDialect.M4300:
                return None
            err = web_fastpath_xui.apply_syslog_rows(self.state, form)
            return web_fastpath_xui.render_syslog(self.state, page_path, err_msg=err)
        if page_path == self.spec.vlan_rows_path:
            if self.spec.html_dialect is HtmlDialect.S3300:
                return web_gsm7228ps_vlan.respond(self.state, page_path, form)
            return web_gsm7252ps_vlan.respond(self.state, page_path, form)
        if page_path not in (
            self.spec.port_config_path,
            self.spec.poe_config_path,
            self.spec.mgmt_ip_path,
        ) and not (page_path == self.spec.pvid_path and path in writes):
            return None
        dialect = self.spec.html_dialect
        if dialect is HtmlDialect.M4300:
            module: Any = web_m4300
        elif dialect is HtmlDialect.S3300:
            module = web_gsm7228ps
        elif dialect is HtmlDialect.XE_FASTPATH:
            module = web_gsm7252ps
        else:
            return None
        if page_path == self.spec.mgmt_ip_path:
            if self.spec.mgmt_ip_fields is None:
                return None
            err = web_fastpath_xui.apply_mgmt_ip(self.state, self.spec, form)
            return web_fastpath_xui.render_mgmt_ip(self.state, self.spec, err_msg=err)
        # `module` is deliberately Any -- it is one of three per-dialect renderer
        # modules chosen at runtime -- so the renderers' return type has to be
        # restated here for mypy. All of them are declared `-> str`.
        if page_path == self.spec.port_config_path:
            err = module.apply_ports(self.state, form)
            ports_html: str = module.render_ports(self.state, err_msg=err)
            return ports_html
        if page_path == self.spec.pvid_path:
            err = module.apply_pvids(self.state, form)
            pvids_html: str = module.render_pvids(self.state, err_msg=err)
            return pvids_html
        err = module.apply_poe(self.state, form)
        poe_html: str = module.render_poe(self.state, err_msg=err)
        return poe_html

    def _render_fastpath_vlan_page(self, path: str, form: dict[str, str]) -> str | None:
        """Serve the managed FASTPATH VLAN Membership page (GET page or its
        ``_rw.html`` form target), applying the form first when it carries the
        apply flag. ``None`` = not that page, so the caller falls through.

        Checked BEFORE the per-dialect renderers because all three managed
        dialects (XE_FASTPATH / S3300 / M4300) serve the SAME page from the same
        state -- see ``web_fastpath_vlan``.
        """
        if path not in (
            self.spec.vlan_membership_path,
            self.spec.vlan_membership_post_path,
        ):
            return None
        if self.state.vlan_membership_page is None:
            # A model with no MEASURED page geometry must not get a fabricated
            # page (principle 5); 404 is what the face does for any endpoint the
            # device does not serve.
            return None
        # Resolve the refusal BEFORE applying: a refused apply must change
        # nothing and come back as err_flag=1 + err_msg on a 200 page, exactly
        # as the M4300 firmware answers a port that is not in general mode.
        err = web_fastpath_vlan.refusal(self.state, form) or ""
        web_fastpath_vlan.apply_membership(self.state, form)
        return web_fastpath_vlan.render_membership(
            self.state, self.spec, form, err_msg=err
        )

    def _service_for(self, path: str) -> str | None:
        """Which management service ``path`` is the config page for, if any."""
        from ...protocols.http.parse import SERVICE_NAMES

        for service in SERVICE_NAMES:
            configured = getattr(self.spec, f"{service}_service_path")
            if configured is not None and path == configured:
                return service if service in self.state.services else None
        return None

    def _render_m4300_page(self, path: str) -> str | None:
        """Render an M4300 Cheetah /v1 read page from state, or ``None`` if
        this model is not an M4300 (so the caller falls through)."""
        from ...protocols.http.endpoints import HtmlDialect

        if self.spec.html_dialect is not HtmlDialect.M4300:
            return None
        if path == self.spec.dashboard_path:
            return web_m4300.render_ports(self.state)
        if path == self.spec.stats_path:
            return web_m4300.render_port_statistics(self.state)
        if path == self.spec.pvid_path:
            return web_m4300.render_pvids(self.state)
        if path == self.spec.vlan_config_path:
            return web_m4300.render_vlans(self.state)
        if path == self.spec.mac_table_path:
            return web_m4300.render_mac_table(self.state)
        if path == self.spec.sysinfo_path:
            return web_m4300.render_sysinfo(self.state)
        if path == self.spec.syslog_path:
            return web_fastpath_xui.render_syslog(self.state, path)
        if path == self.spec.users_path:
            return web_fastpath_xui.render_users(self.state, path)
        # The M4300 serves http/https as PLAIN named forms and ssh/telnet as
        # XUI -- measured, see web_fastpath_xui._SERVICE_FORM_FIELDS.
        service = self._service_for(path)
        if service is not None:
            if service in ("http", "https"):
                return web_fastpath_xui.render_service_form(self.state, path, service)
            return web_fastpath_xui.render_service_xui(self.state, path, service)
        if self.spec.lldp_path and path == self.spec.lldp_path:
            # lldpRemoteInventory.html is the SAME page (and the same XE cell
            # grid, with 1/0/N ifNames) on the M4300s as on gsm7252ps -- proven
            # live 2026-07-31 by parse_xe_lldp reading both switches' real pages
            # equal to their SNMP lldpRemTable.
            return web_gsm7252ps.render_lldp(self.state)
        if self.spec.poe_status_path and path == self.spec.poe_status_path:
            # The 24X has poe_status_path=None and never reaches here (it
            # genuinely has no PoE).
            return web_m4300.render_poe(self.state)
        return None

    def _render_s3300_page(self, path: str) -> str | None:
        """Render an S3300-52X (gsm7228ps) read page from state, or ``None`` if
        this model is not the S3300 dialect (so the caller falls through).

        Ports/stats/PVIDs/VLANs/PoE/LLDP reuse the gsm7252ps XE renderers (same
        cell grid); only the MAC table (shifted columns, escaped 1/gN ports)
        and sysInfo (base MAC only) are S3300-specific -- see web_gsm7228ps and
        HtmlDialect.S3300. As with _render_xe_page, every advertised path is
        rendered here rather than falling through to web.render_page's
        permissive catch-all, which would fabricate a 200 for a page the mock
        cannot actually build."""
        from ...protocols.http.endpoints import HtmlDialect

        if self.spec.html_dialect is not HtmlDialect.S3300:
            return None
        if path == self.spec.dashboard_path:
            return web_gsm7228ps.render_ports(self.state)
        if path == self.spec.stats_path:
            return web_gsm7228ps.render_port_statistics(self.state)
        if path == self.spec.pvid_path:
            return web_gsm7228ps.render_pvids(self.state)
        if path == self.spec.vlan_config_path:
            return web_gsm7228ps.render_vlans(self.state)
        if path == self.spec.mac_table_path:
            return web_gsm7228ps.render_mac_table(self.state)
        if path == self.spec.poe_status_path:
            return web_gsm7228ps.render_poe(self.state)
        if path == self.spec.poe_budget_path and self.state.poe_budget_page:
            return web_gsm7228ps.render_poe_budget(self.state.poe_budget_page)
        if path == self.spec.lldp_path:
            return web_gsm7228ps.render_lldp(self.state)
        if path == self.spec.sysinfo_path:
            return web_gsm7228ps.render_sysinfo(self.state)
        if path == self.spec.syslog_path:
            # Same page on every managed model -- see web_fastpath_xui.
            return web_fastpath_xui.render_syslog(self.state, path)
        return None

    def _render_xe_page(self, path: str) -> str | None:
        """Render a GSM7252PS XE FASTPATH read page from state, or ``None`` if
        this model is not XE (so the caller falls through).

        Every path this model's spec advertises is rendered here: falling
        through to ``web.render_page``'s permissive catch-all would answer a
        fabricated 200 for a page the mock cannot actually build -- the exact
        failure that once made a gs105pe mock report every port down."""
        from ...protocols.http.endpoints import HtmlDialect

        if self.spec.html_dialect is not HtmlDialect.XE_FASTPATH:
            return None
        if path == self.spec.dashboard_path:
            return web_gsm7252ps.render_ports(self.state)
        if path == self.spec.stats_path:
            return web_gsm7252ps.render_port_statistics(self.state)
        if path == self.spec.pvid_path:
            return web_gsm7252ps.render_pvids(self.state)
        if path == self.spec.vlan_config_path:
            return web_gsm7252ps.render_vlans(self.state)
        if path == self.spec.mac_table_path:
            return web_gsm7252ps.render_mac_table(self.state)
        if path == self.spec.poe_status_path:
            return web_gsm7252ps.render_poe(self.state)
        if path == self.spec.poe_budget_path and self.state.poe_budget_page:
            return web_gsm7252ps.render_poe_budget(self.state.poe_budget_page)
        if path == self.spec.lldp_path:
            return web_gsm7252ps.render_lldp(self.state)
        if path == self.spec.sysinfo_path:
            return web_gsm7252ps.render_sysinfo(self.state)
        if path == self.spec.syslog_path:
            # Same page on every managed model -- see web_fastpath_xui.
            return web_fastpath_xui.render_syslog(self.state, path)
        if path == self.spec.users_path:
            return web_fastpath_xui.render_users(self.state, path)
        # gsm7252ps renders ALL FOUR service pages as XUI (unlike the M4300).
        service = self._service_for(path)
        if service is not None:
            return web_fastpath_xui.render_service_xui(self.state, path, service)
        return None

    def _render_token_page(self, path: str, form: dict[str, str]) -> str:
        """Render one of a token-session model's known GET/POST paths from
        state, so the gs110emx HTTP face serves the FULL NSDP read surface
        (ports/stats/VLANs/PVIDs/mgmt-IP) that real hardware does -- see
        ``web_gs110emx.render_*``. ``form`` carries the VLAN_ID for a
        vlanMembership POST. Any path not populated in the spec 404s honestly
        (``_known_paths`` already gates on the spec's populated fields)."""
        if path == self.spec.sysinfo_path:
            if form.get("ACTION") == "Apply":
                web_gs110emx.apply_sysinfo(self.state, form)
            return web_gs110emx.render_sysinfo(self.state, self._token)
        if path == self.spec.stats_path:
            return web_gs110emx.render_interface_stats(self.state, self._token)
        if path == self.spec.dashboard_path:
            # Same URL for read and write on this model. An apply POST (ACTION=
            # apply) is answered with the firmware's bare ``SUCCESS`` body, NOT a
            # re-rendered page -- reproducing that is what lets the library's
            # ``_check_gs110emx_apply`` be exercised without hardware.
            if form.get("ACTION") == "apply":
                return web_gs110emx.apply_port_settings(self.state, form)
            return web_gs110emx.render_port_settings(self.state, self._token)
        if path == self.spec.pvid_path:
            # The page's own submitPortPVID() sets ACTION=Apply; anything else
            # is a plain render.
            if form.get("ACTION") == "Apply":
                return web_gs110emx.apply_pvid(self.state, self._token, form)
            return web_gs110emx.render_pvid(self.state, self._token)
        if path == self.spec.vlan_config_path:
            return web_gs110emx.handle_cf8021q(self.state, self._token, form)
        if path == self.spec.vlan_membership_path:
            # Select, apply and refusal all share this URL; which one a request
            # is depends on its fields -- see ``handle_vlan_membership``.
            return web_gs110emx.handle_vlan_membership(self.state, self._token, form)
        return "<html><body>Not Found</body></html>"

    def _handle_cert_upload(self, content_type: str, raw: bytes) -> tuple[int, str]:
        """Accept a multipart SSL-cert upload, validate the field names the
        real S3300 form carries, and record the received certificate on state.

        Returns ``(status, page)``. A missing boundary, missing file field, or
        any missing required form field yields 400 -- so a transport regression
        that dropped a field would be caught here rather than passing silently,
        exactly like the login-field validation in ``_login_response``.
        """
        match = re.search(r"boundary=([^;]+)", content_type)
        if match is None:
            return 400, "<html><body>missing multipart boundary</body></html>"
        boundary = match.group(1).strip().strip('"')
        fields, files = _parse_multipart(raw, boundary)
        file_field = self.spec.cert_upload_file_field
        if file_field is None or file_field not in files:
            return 400, "<html><body>missing cert file field</body></html>"
        missing = [k for k in self.spec.cert_upload_form_fields if k not in fields]
        if missing:
            return 400, f"<html><body>missing fields: {missing}</body></html>"
        _filename, content = files[file_field]
        with self._lock:
            self.state.uploaded_cert = content.decode("latin-1")
        # Real S3300 firmware renders this exact success marker (live-captured on
        # 10.1.5.11); the library's _check_multipart_cert_response keys off it, so
        # the mock must emit it too or a faithful upload would look rejected.
        return 200, (
            "<html><body>SSL PEM Server Certificate file download through HTTP "
            "is completed successfully.</body></html>"
        )

    def _new_cookie(self) -> str:
        """Start a cookie session; the first keeps the historical fixed id."""
        with self._lock:
            self._logins += 1
            cookie = self._cookie + (f"-{self._logins}" if self._logins > 1 else "")
            self._sessions.append(cookie)
        return cookie

    def _cookie_logout(self, sent: str) -> None:
        """End the session a logout names. ASSUMED: ``/logout.cgi`` (GS305EP,
        GS105PE) has never been tried on a switch."""
        with self._lock:
            self._sessions = [c for c in self._sessions if c not in sent.split("; ")]

    def _token_login(self, password_ok: bool) -> str:
        """The reply to a token-session login POST.

        MEASURED 2026-10-14 on gs110emx1 (10.1.5.25, firmware 1.0.2.8): with
        every session slot taken, a login with the RIGHT password is answered
        with the login page again, its ``login_err_msg`` reading "Maximum number
        of sessions reached... Try After Some Time", and no Gambit token. The
        slot comes back when a session is logged out (or idles out, which took
        roughly ten minutes; the mock does not model the passage of time).

        A wrong password renders an empty Gambit token, as before -- what the
        real page says for one was not measured.
        """
        if not password_ok:
            return web_gs110emx.render_redirect("")
        with self._lock:
            if len(self._sessions) >= self.state.http_max_sessions:
                return web_gs110emx.render_login(self.rand, web_gs110emx.SESSIONS_FULL)
            self._logins += 1
            # The first session keeps the historical fixed token; later ones
            # are distinct, as every real login's token is.
            token = (
                _VIRTUAL_TOKEN
                if self._logins == 1
                else f"{_VIRTUAL_TOKEN}-{self._logins}"
            )
            self._sessions.append(token)
        return web_gs110emx.render_redirect(token)

    def _token_logout(self, token: str) -> str:
        """End ``token``'s session. The real switch answers a logout with its
        298-byte login-redirect page whether or not the token was live."""
        with self._lock:
            if token in self._sessions:
                self._sessions.remove(token)
        return web_gs110emx.render_session_lost()

    def _token_live(self, token: str) -> bool:
        """Whether ``token`` is a session this face holds; if so, pages rendered
        for the request carry it (each real page embeds the requester's token)."""
        with self._lock:
            if token not in self._sessions:
                return False
            self._token = token
            return True

    def _login_response(self, form: dict[str, str]) -> str:
        field = self.spec.password_field
        supplied = form.get(field, "")
        if self.spec.scheme in (LoginScheme.CHEETAH_FORM, LoginScheme.CHEETAH_V1):
            # Both post the password in plaintext. A spec that names a username
            # field (M4300 /v1, and the gsm7252ps XE login form) also sends a
            # username, which the real UI validates alongside the password --
            # so the mock validates it too, or a transport regression that
            # dropped it would pass CI while failing on hardware.
            ok = supplied == self.password
            if self.spec.username_field is not None:
                ok = ok and form.get(self.spec.username_field, "") == (
                    self.spec.username
                )
        else:
            ok = supplied == merge_hash_md5(self.password, self.rand)
        return "OK" if ok else "Login failed"

    def stop(self) -> None:
        """Stop the serve thread and close the listening socket deterministically."""
        if self._server is not None:
            self._server.shutdown()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._server is not None:
            self._server.server_close()
            self._server = None
