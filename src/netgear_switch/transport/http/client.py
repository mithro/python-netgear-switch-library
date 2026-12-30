"""httpx-backed web-UI clients implementing the session Protocols.

One codebase: all URL/crypto/parse logic lives in the pure ``protocols.http``
package; only the actual GET/POST differ between the sync ``httpx.Client`` and
async ``httpx.AsyncClient``. Legacy Plus switches are HTTP-only, so ``base_url``
defaults to ``http://``; the ``secure`` flag flips it to ``https://`` (and the
Referer scheme with it) for a model whose real UI is HTTPS -- the M4300-16X
Cheetah UI on :49152. TLS verification defaults off for the switches'
self-signed certs.

httpx is an optional dependency (``[http]`` extra); it is imported at module
top-level because this module lives under ``transport/http`` and is only ever
imported lazily by ``_dispatch`` (function-local imports), exactly like the
SNMP transports — ``import netgear_switch`` never reaches here.
"""

from __future__ import annotations

import asyncio
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import TYPE_CHECKING
from urllib.parse import quote

import httpx

from ...errors import HttpAuthError, HttpError, HttpUnexpectedPageError, reason
from ...protocols.http.crypt import merge_hash_md5
from ...protocols.http.endpoints import LoginScheme
from ...protocols.http.parse import (
    parse_gambit_token,
    parse_login_err_msg,
    parse_login_rand,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from types import TracebackType
    from typing import Self

    from ...protocols.http.endpoints import HttpModelSpec
    from ...protocols.http.session import MultipartFile

_log = logging.getLogger(__name__)

_TIMEOUT = 15.0
_MAX_REDIRECTS = 20


def _no_cookies() -> CookieJar:
    """A jar that stays empty: cookies are kept per session (``_Login``)."""
    return CookieJar(DefaultCookiePolicy(allowed_domains=[]))


# How long the VLAN Configuration page (``vlan_rows_path``) may stay silent.
# On gsm7252ps 10.1.5.23 (102 VLANs) one delete took 17.3 s for its three
# requests, so at least one took 5.8 s or more. They were not timed one by one, so
# one may have come close to 15 s, and a switch with more VLANs has a longer page.
# Giving up early is costly here: after a write, nobody knows if it was applied.
_VLAN_ROWS_TIMEOUT = httpx.Timeout(_TIMEOUT, read=60.0)


def _timeout_for(spec: HttpModelSpec, path: str) -> httpx.Timeout:
    """The timeout for one GET or form POST (pure; shared sync+async)."""
    rows = spec.vlan_rows_path
    if rows is not None and path in (rows, f"{rows}/a1"):
        return _VLAN_ROWS_TIMEOUT
    return httpx.Timeout(_TIMEOUT)


# M4300 Cheetah login form CSRF field: ``<input ... name="CSRFToken"
# value="...">`` (attribute case/quoting varies by firmware). Match the token
# regardless of whether ``value`` precedes or follows ``name``.
_CHEETAH_CSRF_RE = re.compile(
    r'name=["\']?CSRFToken["\']?[^>]*?value=["\']([^"\']*)["\']'
    r'|value=["\']([^"\']*)["\'][^>]*?name=["\']?CSRFToken["\']?',
    re.IGNORECASE,
)


def _cheetah_csrf_token(login_page_html: str) -> str | None:
    """The M4300 Cheetah login form's ``CSRFToken`` value, or ``None`` if the
    form has no such field (older 24X firmware). Pure; shared sync+async."""
    m = _CHEETAH_CSRF_RE.search(login_page_html)
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


def _login_body(
    spec: HttpModelSpec, password: str, login_page_html: str
) -> dict[str, str]:
    """Build the login POST body for ``spec`` (pure; shared sync+async).

    MERGE_HASH_CGI/GAMBIT hash the password with the page ``rand`` nonce;
    CHEETAH_FORM posts the plaintext password. Raises ``HttpUnexpectedPageError``
    if a required ``rand`` nonce is missing from the login page.
    """
    if spec.scheme is LoginScheme.CHEETAH_V1:
        # M4300 /v1: plaintext username + password, no nonce.
        body = {
            spec.username_field or "uname": spec.username,
            spec.password_field: password,
        }
        # The AV-era 16X firmware (HTTPS Cheetah on :49152) issues a per-page
        # CSRFToken hidden field and BINDS the session cookie to it: without the
        # token the login POST still returns a SIDSSL cookie, but every later
        # read 302-bounces to the login page (session unbound). Confirmed live by
        # isolation: token+port-Referer -> 200 data; drop the token -> 302. Older
        # 24X firmware has no such field, so include it only when present.
        token = _cheetah_csrf_token(login_page_html)
        if token is not None:
            body["CSRFToken"] = token
        return body
    if spec.scheme is LoginScheme.CHEETAH_FORM:
        # gsm7228ps posts the password alone; the gsm7252ps XE login form also
        # carries a username field (uname=admin, live-confirmed on 10.1.5.22)
        # which that firmware validates -- so send it whenever the spec names
        # one, and keep the password-only body when it does not.
        body = {spec.password_field: password}
        if spec.username_field is not None:
            body[spec.username_field] = spec.username
        return body
    rand = parse_login_rand(login_page_html) if spec.needs_rand else None
    if spec.needs_rand and not rand:
        raise HttpUnexpectedPageError(
            f"no login 'rand' nonce on {spec.login_path} — not a {spec.model_key}?"
        )
    hashed = merge_hash_md5(password, rand or "")
    return {spec.password_field: hashed}


# GS728TPP GoAhead XML_API: the login GET / 302-redirects to a per-session
# path (``/cs5f72b8e1/``); this pulls that opaque path token out of the
# ``Location`` header so every later read can be prefixed with it.
_XML_API_SESSION_PATH_RE = re.compile(r"/([A-Za-z0-9]+)/")


def _xml_api_session_path(resp: httpx.Response) -> str:
    """The per-session path from the login redirect's ``Location`` header, or
    raise ``HttpAuthError`` (pure; shared sync+async)."""
    location = resp.headers.get("Location", "")
    m = _XML_API_SESSION_PATH_RE.search(location)
    if not m:
        raise HttpAuthError(
            f"GS728TPP login: GET / gave no session-path redirect "
            f"(Location={location!r})"
        )
    return m.group(1)


#: What the GS728TPP answers a ``wcd`` request once its session has expired.
#: CAPTURED from 10.2.5.10 (firmware 6.0.1.30) by making a request with a stale
#: sessionID cookie -- HTTP **200**, with no ``<DeviceConfiguration>``:
#:
#:     <ResponseData><ActionStatus>
#:       <requestURL>/cs5f72b8e1/wcd</requestURL>
#:       <statusCode>4</statusCode><deviceStatusCode>0</deviceStatusCode>
#:       <statusString>Request Is not authenticated</statusString>
#:     </ActionStatus></ResponseData>
#:
#: The status code is the signal. The absence of ``<ResponseData>`` is NOT:
#: this reply has one, which is why an earlier guess at the signal did not
#: catch it, and the expiry surfaced several layers up as "no
#: <DeviceConfiguration> data block found" -- reading like a parser bug rather
#: than an expired cookie.
_XML_API_UNAUTHENTICATED = 4
_XML_API_STATUS_RE = re.compile(r"<statusCode>(\d+)</statusCode>")


def _xml_api_session_lost(spec: HttpModelSpec, text: str) -> bool:
    """True when a ``wcd`` response says the session is no longer authenticated."""
    if spec.scheme is not LoginScheme.XML_API:
        return False
    match = _XML_API_STATUS_RE.search(text)
    return match is not None and int(match.group(1)) == _XML_API_UNAUTHENTICATED


def _xml_api_login_url(spec: HttpModelSpec, session_path: str, password: str) -> str:
    """The ``System.xml?action=login`` GET URL under the session path (pure)."""
    return (
        f"/{session_path}/System.xml?action=login"
        f"&user={quote(spec.username)}&password={quote(password)}"
    )


def _apply_xml_api_login(
    spec: HttpModelSpec, resp: httpx.Response, cookies: httpx.Cookies
) -> None:
    """Validate the ``System.xml`` login response and set the session cookies.

    Success is ``<statusCode>0</statusCode>`` in the body AND a ``sessionID``
    RESPONSE HEADER (never a Set-Cookie on this firmware); the client then sets
    ``userStatus=ok``/``usernme=<user>``/``sessionID=<hdr>`` as cookies. Raises
    ``HttpAuthError`` on either missing (wrong password / lock-out). Pure w.r.t.
    the cookie jar; shared sync+async."""
    if "<statusCode>0</statusCode>" not in resp.text:
        raise HttpAuthError(
            f"web-UI login failed for {spec.model_key} — no <statusCode>0</"
            "statusCode> (check password, or switch may be locked out)"
        )
    session_id = resp.headers.get("sessionID", "")
    if not session_id:
        raise HttpAuthError(
            f"web-UI login failed for {spec.model_key} — no sessionID response header"
        )
    cookies.set("userStatus", "ok")
    cookies.set("usernme", spec.username)
    cookies.set(spec.cookie_name, session_id)


def _check_authed(spec: HttpModelSpec, cookies: httpx.Cookies) -> None:
    if spec.cookie_name not in cookies:
        raise HttpAuthError(
            f"web-UI login failed for {spec.model_key} — no {spec.cookie_name} cookie "
            "(check password, or switch may be locked out)"
        )


def _extract_session_token(spec: HttpModelSpec, html: str) -> str:
    """Pull the post-login session token out of the login POST response body
    for a token-session model (only GAMBIT/gs110emx exists today). Raises
    ``HttpAuthError`` if the page carries no non-empty token -- a wrong
    password, or the switch is locked out (pure; shared sync+async)."""
    token = parse_gambit_token(html)
    if not token:
        said = parse_login_err_msg(html)
        if said:
            # The switch explained itself; quote it instead of guessing. The
            # one message captured so far is not about the password at all:
            # "Maximum number of sessions reached... Try After Some Time".
            raise HttpAuthError(
                f"web-UI login refused for {spec.model_key} — the switch said: {said!r}"
            )
        raise HttpAuthError(
            f"web-UI login failed for {spec.model_key} — no "
            f"{spec.session_token_field} token returned (check password, or "
            "switch may be locked out)"
        )
    return token


def _log_failed_logout(spec: HttpModelSpec, host: str, exc: Exception) -> None:
    """Report, from ``close()``, that the switch did not accept the logout.

    Not an exception: ``close()`` runs in cleanup paths (``finally``, a ``with``
    exit) where raising would replace the error that led there. Not silent
    either -- a session left open holds one of the switch's few slots until it
    idles out, which is how its web UI ends up refusing every login. Logged, not
    ``warnings.warn``: Python shows a warning once per place and text, so a
    long-lived server would report the first failure and hide the rest."""
    _log.warning(
        "%s (%s): the web session was left open on the switch -- logout failed: %s",
        host,
        spec.model_key,
        exc,
    )


def _token_params(spec: HttpModelSpec, token: str) -> dict[str, str] | None:
    """The ``?<field>=<token>`` query params a token-session GET must carry,
    or ``None`` for a cookie-session model (pure; shared sync+async)."""
    if spec.session_token_field is None:
        return None
    return {spec.session_token_field: token}


def _token_form_field(spec: HttpModelSpec, token: str) -> dict[str, str]:
    """The ``{<field>: token}`` form field a token-session POST must carry
    alongside its own data, or ``{}`` for a cookie-session model (pure;
    shared sync+async)."""
    if spec.session_token_field is None:
        return {}
    return {spec.session_token_field: token}


# Real Plus hardware (GS105PE confirmed live 2026-07-21, GS110EMX similar)
# aggressively closes idle keep-alive connections, so the FIRST request reusing
# a pooled connection can fail with "Server disconnected without sending a
# response" even though the switch is healthy. Retrying re-establishes the
# connection and succeeds. This is a transport-level nicety, NOT error hiding:
# only httpx.RemoteProtocolError (a dropped connection, never an HTTP error
# status) is retried, and ONLY on GET -- POST may be a write (see post_form).
# The final failure still propagates as HttpError.
_DROPPED_CONNECTION_RETRIES = 2

# Legacy Plus switches close idle keep-alive connections so aggressively that a
# pooled connection is usually already dead by the next request (a real GS105PE
# drops EVERY first POST after a GET, and httpx would just retry on the same
# dead pooled connection). Disabling keep-alive costs one TCP handshake per
# request against a LAN switch and makes reads reliable.
_LIMITS = httpx.Limits(max_keepalive_connections=0)


def _retry_on_dropped_connection(
    send: Callable[[], httpx.Response], context: str
) -> httpx.Response:
    """Call ``send()``, retrying a dropped keep-alive connection (sync)."""
    last: httpx.RemoteProtocolError | None = None
    for _ in range(_DROPPED_CONNECTION_RETRIES + 1):
        try:
            return send()
        except httpx.RemoteProtocolError as exc:
            last = exc
    raise HttpError(f"{context}: connection dropped by switch: {last}") from last


async def _aretry_on_dropped_connection(
    send: Callable[[], Awaitable[httpx.Response]], context: str
) -> httpx.Response:
    """Async twin of ``_retry_on_dropped_connection``."""
    last: httpx.RemoteProtocolError | None = None
    for _ in range(_DROPPED_CONNECTION_RETRIES + 1):
        try:
            return await send()
        except httpx.RemoteProtocolError as exc:
            last = exc
    raise HttpError(f"{context}: connection dropped by switch: {last}") from last


def _referer_headers(spec: HttpModelSpec, host: str, *, secure: bool) -> dict[str, str]:
    """Headers every request must carry for this model.

    The M4300 Cheetah /v1 UI answers **403 Forbidden** to any request that
    lacks a ``Referer`` naming the switch itself -- a CSRF guard. Confirmed
    live: identical requests differ only by this header (403 without, 200
    with). The Referer scheme must match the connection scheme (``https`` when
    ``secure`` -- the real M4300-16X Cheetah UI is HTTPS on :49152) AND must
    carry the same port: the 16X answers **403** to a Referer that drops the
    :49152 (origin-exact CSRF check), so the host is used verbatim -- port and
    all. Standard-port models have no port in ``host`` and so are unaffected.
    Models that do not need it get no extra headers.

    ``Origin`` is sent alongside it because the AV-era 16X firmware ALSO demands
    it -- but only on POSTs. Isolated live 2026-07-30 on 10.1.5.20:49152: with
    ``Referer`` alone every POST answered ``403 Forbidden`` ("403 Forbidden\\r\\n",
    15 bytes) -- including POSTs to pages whose GET returned 200 -- while adding
    ``Origin: https://10.1.5.20:49152`` made the same POST return 200 with the
    real page. Dropping ``Referer`` and keeping ``Origin`` went back to 403, so
    the firmware wants BOTH. Sent on GETs too (harmless: browsers omit Origin on
    same-origin GETs, and every model's GETs were re-verified live with it
    present). Without this, the 16X could GET every read page but no POST could
    ever reach it -- which is why its VLAN-membership page looked read-only."""
    if not spec.needs_referer:
        return {}
    scheme = "https" if secure else "http"
    return {"Referer": f"{scheme}://{host}/", "Origin": f"{scheme}://{host}"}


# The GS110EMX's lost-session page is 298 bytes. Nothing a real page renders is
# this small, so the size bound is what stops a full page that merely CONTAINS
# these strings (a port description is device text an operator typed) from
# being taken for one.
_GAMBIT_BOUNCE_MAX = 1024
_GAMBIT_BOUNCE_BODY = '<body onLoad="RedirectToLoginPage()">'


def _is_gambit_bounce(text: str) -> bool:
    """Whether ``text`` IS the GS110EMX's login-redirect page -- by shape.

    The switch answers ANY request whose Gambit token it does not hold -- an
    idled-out session, a logged-out one, a made-up one -- with HTTP 200 and a
    298-byte page that is nothing but

        function RedirectToLoginPage() { top.location.href = "/wmi/login"; }
        <body onLoad="RedirectToLoginPage()">

    (captured 2026-10-14 from 10.1.5.25, firmware 1.0.2.8:
    ``gs110emx_fw1028_session_lost.html``). Matched on its body tag AND its
    size, never on a substring alone: this decides whether a WRITE is reported
    as not applied, and a page that only mentions the words must not flip that.
    """
    return len(text) <= _GAMBIT_BOUNCE_MAX and _GAMBIT_BOUNCE_BODY in text


def _is_login_redirect(text: str) -> bool:
    """Whether a mid-session READ was bounced back to the login page.

    Either the GS110EMX's page (see ``_is_gambit_bounce``) or the words
    "redirect to login", which is the long-standing check for the cookie-session
    models. That phrase check used to be the only one, and the GS110EMX's page
    says "RedirectToLoginPage" instead -- so a dead session there reached the
    parsers and surfaced as a page-shape error.
    """
    return _is_gambit_bounce(text) or "redirect to login" in text.lower()


_PASSWORD_BOX_RE = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password\b[^>]*>", re.I)
_RAND_BOX_RE = re.compile(r"<input\b[^>]*\b(?:id|name)\s*=\s*[\"']?rand\b", re.I)


def _is_login_path(spec: HttpModelSpec, path: str) -> bool:
    """Whether a redirect to ``path`` leads to the login page."""
    return path == spec.login_path or "login" in path.lower()


def _is_login_page(spec: HttpModelSpec, resp: httpx.Response) -> bool:
    """Whether ``resp`` is this model's login page, or its redirect to it.

    The switch answers so when it does not hold the request's session, with
    HTTP 200 all the same. Stricter than ``_is_login_redirect``, so that no
    healthy reply matches: this also decides what is said about a WRITE.

    CAPTURED: the GSM7252PS login page (a password box named ``pwd``), the
    GS110EMX's (a password box in a form that posts to the login address) and
    its 298-byte page. SEEN live, not captured: the M4300-16X redirecting reads
    to its login page. ASSUMED: that the GSM7228PS and M4300-24X do as their
    siblings, that a POST is answered as a read is, and what the GS305EP and
    GS105PE send. For those two, both the login page's ``rand`` box and a short
    "redirect to login" page are recognised.
    """
    if resp.history and _is_login_path(spec, resp.url.path):
        return True
    text = resp.text
    if _is_gambit_bounce(text):
        return True
    if spec.scheme is LoginScheme.MERGE_HASH_CGI:
        return _RAND_BOX_RE.search(text) is not None or (
            len(text) <= _GAMBIT_BOUNCE_MAX and "redirect to login" in text.lower()
        )
    boxes = _PASSWORD_BOX_RE.findall(text)
    if spec.scheme is LoginScheme.GAMBIT:
        return bool(boxes) and f'action="{spec.login_post_path}"' in text
    named = re.compile(rf"\bname\s*=\s*[\"']?{re.escape(spec.password_field)}\b", re.I)
    return any(named.search(box) for box in boxes)


def _outcome_unknown(
    path: str, because: str, error: type[HttpError] = HttpError
) -> HttpError:
    """The error for a POST that left, but whose result was never seen."""
    return error(
        f"POST {path} was sent, outcome unknown: {because}", unknown_because=because
    )


def _raise_if_post_bounced(
    spec: HttpModelSpec, resp: httpx.Response, path: str
) -> None:
    """Raise if a POST was answered with "you are not logged in".

    A POST also carries WRITES, some with nothing to read back afterwards (a PoE
    reset, a reboot), so this reply is the only sign that one may not have
    happened. It is NOT re-sent -- the caller repeats it knowingly, exactly as
    for a dropped connection (see ``post_form``) -- and the error does not say it
    failed: the session may have ended after the switch acted.
    """
    onward = resp.next_request  # set only on a redirect that was not followed
    if (
        (onward is not None and _is_login_path(spec, onward.url.path))
        or _is_login_page(spec, resp)
        or _xml_api_session_lost(spec, resp.text)
    ):
        raise _outcome_unknown(
            path,
            "the switch answered that it is not logged in, so the session is gone. "
            "It was NOT re-sent; the next call logs in again",
            HttpAuthError,
        )


def _validate_response(
    resp: httpx.Response, *, context: str, path: str | None = None
) -> None:
    """Raise on an HTTP-error status, or (if ``path`` given) a lost session.

    Pure; shared by every sync/async GET/POST call site so status-code and
    stale-session handling cannot drift between the two codebases.

    ``context`` names the request for the status-code error (e.g. ``"GET
    /login.cgi"``). ``path`` is only passed by mid-session reads that should
    also detect the web-UI silently redirecting back to the login page.
    """
    if resp.status_code >= 400:
        raise HttpError(f"{context} returned HTTP {resp.status_code}")
    if path is not None and _is_login_redirect(resp.text):
        raise HttpAuthError(f"session lost fetching {path}")


class _ClosedError(HttpError):
    """The client was closed before this request was sent."""

    def __init__(self, host: str) -> None:
        super().__init__(
            f"{host}: this web-UI client has been closed; nothing was sent"
        )


def _raise_if_closed(host: str, exc: RuntimeError) -> None:
    """Raise ``_ClosedError`` if ``exc`` is httpx refusing to send at all.

    ``close()`` in another thread or task can come after a request was built and
    before it is sent. httpx has no exception class of its own for that."""
    if str(exc).startswith("Cannot send a request"):
        raise _ClosedError(host) from exc


def _post_unsent(path: str, exc: httpx.HTTPError) -> HttpError:
    """The error for a POST whose own connection failed."""
    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
        return HttpError(f"POST {path} was not sent, transport error: {reason(exc)}")
    return _post_unknown(path, exc)


def _post_unknown(path: str, exc: Exception) -> HttpError:
    """The error for a POST that left, then failed with ``exc``."""
    if isinstance(exc, _ClosedError):
        why = "the client was closed before the page it redirected to was read"
    else:
        why = f"transport error: {reason(exc)}"
    return _outcome_unknown(path, why)


def _still_lost(path: str) -> HttpAuthError:
    """The error for a session refused straight after logging in again."""
    return HttpAuthError(
        f"GET {path}: the switch answered that it is not logged in even "
        "after re-authenticating -- the session cannot be kept"
    )


@dataclass(eq=False)
class _Login:
    """One session on the switch.

    ``lost`` belongs to the session and not to the client, so a late reply to an
    old session's request cannot end the one that replaced it.
    """

    token: str = ""
    path: str = ""
    lost: bool = False
    # Per session, so a late ``Set-Cookie`` to an old one cannot reach the next.
    cookies: httpx.Cookies = field(default_factory=httpx.Cookies)
    # Replies arrive in several threads, and a jar must not change while copied.
    cookie_lock: threading.Lock = field(default_factory=threading.Lock)

    def keep_cookies(self, resp: httpx.Response) -> None:
        with self.cookie_lock:
            self.cookies.extract_cookies(resp)

    def cookies_now(self) -> httpx.Cookies:
        with self.cookie_lock:
            return httpx.Cookies(self.cookies)


class WebSession:
    """The session state, and the checks that end it, that both clients share."""

    def __init__(self, host: str, password: str, spec: HttpModelSpec) -> None:
        self._host = host
        self._password = password
        self._spec = spec
        self._login: _Login | None = None
        self._closed = False

    def _live_login(self) -> _Login | None:
        """The session to use, or None if there is none (yet, or any more)."""
        if self._closed:
            raise _ClosedError(self._host)
        if self._login is None or self._login.lost:
            return None
        return self._login

    def _read_url(self, login: _Login, path: str) -> str:
        """Prefix the captured session path for the GoAhead XML_API (whose read
        paths are wcd queries relative to ``/<sess>/``); pass others through."""
        if self._spec.scheme is LoginScheme.XML_API:
            return f"/{login.path}/{path}"
        return path

    def _next_hop(
        self, login: _Login, resp: httpx.Response, history: list[httpx.Response]
    ) -> httpx.Request | None:
        """After each reply: keep its cookies, and return the redirect to follow.

        Done here and not by httpx, which would keep cookies per client."""
        login.keep_cookies(resp)
        resp.history = list(history)
        request = resp.next_request
        if request is None:
            return None
        if len(history) >= _MAX_REDIRECTS:
            raise httpx.TooManyRedirects("too many redirects", request=request)
        history.append(resp)
        login.cookies_now().set_cookie_header(request)
        return request

    def _check_redirected_post(
        self, login: _Login, resp: httpx.Response, path: str
    ) -> None:
        """Judge a POST's redirect before following it.

        One to the login page means a lost session. One that asks for the POST
        again (307, 308) is refused: a write is never sent twice."""
        onward = resp.next_request
        if onward is None:
            return
        self._check_post(login, resp, path)
        if onward.method != "GET":
            raise _outcome_unknown(
                path,
                f"the switch redirected it to {onward.url.path}, and it was NOT "
                "re-sent",
            )

    def _check_read(self, login: _Login, resp: httpx.Response, path: str) -> None:
        """Validate a read's answer; a lost session is marked so, then raised."""
        try:
            _validate_response(resp, context=f"GET {path}", path=path)
            if _is_login_page(self._spec, resp):
                raise HttpAuthError(f"session lost fetching {path}")
        except HttpAuthError:
            login.lost = True
            raise

    def _check_post(self, login: _Login, resp: httpx.Response, path: str) -> None:
        """Validate a POST's answer; a lost session is marked so, then raised."""
        if resp.history and resp.status_code >= 400:
            # The page after the redirect failed, which says nothing of the POST.
            raise _outcome_unknown(
                path,
                f"it redirected to {resp.url.path}, which returned HTTP "
                f"{resp.status_code}",
            )
        _validate_response(resp, context=f"POST {path}")
        try:
            _raise_if_post_bounced(self._spec, resp, path)
        except HttpAuthError:
            login.lost = True
            raise

    def _expired(self, login: _Login, resp: httpx.Response) -> bool:
        """Whether a GS728TPP read says its session is gone; if so, mark it."""
        # Only the reply counts: a logout() or close() meanwhile also ends the
        # session, and does not make a page that arrived a bad one.
        if not _xml_api_session_lost(self._spec, resp.text):
            return False
        login.lost = True
        return True


class HttpClient(WebSession):
    """Synchronous httpx web-UI session (implements ``HttpSession``).

    The first request logs in. One that finds the session lost raises, and the next
    logs in again (a GS728TPP read does so by itself). On gsm7228ps (measured on
    10.1.5.11, firmware 6.6.4.26) EVERY web login makes the switch save its running
    configuration, so even a read makes all unsaved changes permanent. SNMP reads and
    telnet logins do not. SNMP writes and other models have not been checked.

    Safe to share between threads: they use one session on the switch. The lock
    is held while logging in or out, never while an ordinary request waits.
    """

    def __init__(
        self,
        host: str,
        password: str,
        spec: HttpModelSpec,
        *,
        secure: bool = False,
        verify_tls: bool = False,
        transport: httpx.MockTransport | None = None,
    ) -> None:
        super().__init__(host, password, spec)
        self._lock = threading.Lock()
        #: ``end``: when the call of this thread has to be over, if it has a limit.
        self._limit = threading.local()
        scheme = "https" if secure else "http"
        self._client = httpx.Client(
            base_url=f"{scheme}://{host}",
            timeout=_TIMEOUT,
            verify=verify_tls,
            transport=transport,
            follow_redirects=False,  # see ``_next_hop``
            cookies=_no_cookies(),
            limits=_LIMITS,
            headers=_referer_headers(spec, host, secure=secure),
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def login(self) -> None:
        """Log in, unless already logged in: a second session would be leaked."""
        with self._lock:
            self._logged_in()

    def _logged_in(self) -> _Login:
        """The live session, logging in if there is none. Call with the lock."""
        login = self._live_login()
        if login is None:
            if self._spec.scheme is LoginScheme.XML_API:
                login = self._xml_api_login()
            else:
                login = self._form_login()
            self._login = login
        return login

    def _time_left(self) -> float | None:
        end: float | None = getattr(self._limit, "end", None)
        return None if end is None else max(end - time.monotonic(), 0)

    def _send_one(self, request: httpx.Request) -> httpx.Response:
        left = self._time_left()
        if left is not None:
            if not left:
                raise httpx.ConnectTimeout("no time left to send it", request=request)
            request.extensions["timeout"] = httpx.Timeout(left).as_dict()
        try:
            return self._client.send(request)
        except RuntimeError as exc:
            _raise_if_closed(self._host, exc)
            raise

    def _follow(self, login: _Login, resp: httpx.Response) -> httpx.Response:
        """Follow ``resp`` to the page its redirects lead to, if any."""
        history: list[httpx.Response] = []
        while (request := self._next_hop(login, resp, history)) is not None:
            resp = self._send_one(request)
        return resp

    def _send_and_follow(self, login: _Login, request: httpx.Request) -> httpx.Response:
        return self._follow(login, self._send_one(request))

    def _fetch(
        self,
        login: _Login,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
    ) -> httpx.Response:
        """One request of a login or logout, which run with the lock held."""
        request = self._client.build_request(
            method, path, params=params, data=data, cookies=login.cookies_now()
        )
        return self._send_and_follow(login, request)

    def _form_login(self) -> _Login:
        login = _Login()  # with no cookies: a dead one could pass for this login's
        post_path = self._spec.login_post_path or self._spec.login_path
        try:
            page = self._fetch(login, "GET", self._spec.login_path)
            _validate_response(page, context=f"GET {self._spec.login_path}")
            body = _login_body(self._spec, self._password, page.text)
            resp = self._fetch(login, "POST", post_path, data=body)
            _validate_response(resp, context=f"POST {post_path}")
        except httpx.HTTPError as exc:
            raise HttpError(f"web-UI login transport error: {reason(exc)}") from exc
        if self._spec.session_token_field is not None:
            login.token = _extract_session_token(self._spec, resp.text)
        else:
            _check_authed(self._spec, login.cookies)
        return login

    def _xml_api_login(self) -> _Login:
        """GS728TPP GoAhead three-step login (see ``LoginScheme.XML_API``)."""
        try:
            # Not followed: where it leads to is the answer.
            redirect = self._send_one(
                self._client.build_request("GET", self._spec.login_path)
            )
            login = _Login(path=_xml_api_session_path(redirect))
            url = _xml_api_login_url(self._spec, login.path, self._password)
            resp = self._fetch(login, "GET", url)
            _validate_response(resp, context="GET System.xml?action=login")
        except httpx.HTTPError as exc:
            raise HttpError(f"web-UI login transport error: {reason(exc)}") from exc
        _apply_xml_api_login(self._spec, resp, login.cookies)
        return login

    def _start(
        self, build: Callable[[_Login], httpx.Request]
    ) -> tuple[_Login, httpx.Request]:
        """A session, and the request built with that session's cookie and token.

        Both under the lock, so another thread's new login cannot come between."""
        left = self._time_left()
        if not self._lock.acquire(timeout=-1 if left is None else left):
            raise HttpError(f"{self._host}: nothing was sent: a login is in progress")
        try:
            login = self._logged_in()
            return login, build(login)
        finally:
            self._lock.release()

    def _read(self, path: str) -> tuple[_Login, httpx.Response]:
        login, request = self._start(
            lambda login: self._client.build_request(
                "GET",
                self._read_url(login, path),
                params=_token_params(self._spec, login.token),
                cookies=login.cookies_now(),
                timeout=_timeout_for(self._spec, path),
            )
        )
        try:
            resp = _retry_on_dropped_connection(
                lambda: self._send_and_follow(login, request), f"GET {path}"
            )
        except httpx.HTTPError as exc:
            raise HttpError(f"GET {path} transport error: {reason(exc)}") from exc
        self._check_read(login, resp, path)
        return login, resp

    def get_page(self, path: str) -> str:
        login, resp = self._read(path)
        if self._expired(login, resp):
            # The session timed out. Log in again and re-issue -- ONCE, and only
            # for a READ: re-running a GET is safe, and the alternative is
            # handing the caller a parse error for what is really an expired
            # session. Writes deliberately do NOT do this (see post_xml).
            login, resp = self._read(path)
            if self._expired(login, resp):
                raise _still_lost(path)
        return resp.text

    def _post(self, path: str, build: Callable[[_Login], httpx.Request]) -> str:
        """Send one POST. NEVER retried: it may carry a WRITE (set_poe, set_pvid,
        VLAN create/delete, a certificate upload, reboot -- see http_write.py).

        A dropped connection does NOT prove the switch ignored the request; a
        reboot POST is answered by dropping the link, so retrying would re-issue
        the write against a switch that already applied it."""
        login, request = self._start(build)
        try:
            resp = self._send_one(request)
        except httpx.HTTPError as exc:
            raise _post_unsent(path, exc) from exc
        self._check_redirected_post(login, resp, path)
        try:
            resp = self._follow(login, resp)
        except (httpx.HTTPError, _ClosedError) as exc:
            raise _post_unknown(path, exc) from exc
        self._check_post(login, resp, path)
        return resp.text

    def post_form(self, path: str, data: dict[str, str]) -> str:
        return self._post(
            path,
            lambda login: self._client.build_request(
                "POST",
                path,
                data={**data, **_token_form_field(self._spec, login.token)},
                cookies=login.cookies_now(),
                timeout=_timeout_for(self._spec, path),
            ),
        )

    def post_multipart(
        self, path: str, data: dict[str, str], file: MultipartFile
    ) -> str:
        return self._post(
            path,
            lambda login: self._client.build_request(
                "POST",
                path,
                data={**data, **_token_form_field(self._spec, login.token)},
                cookies=login.cookies_now(),
                files={file.field: (file.filename, file.content, file.content_type)},
            ),
        )

    def post_xml(self, path: str, body: str, *, within: float | None = None) -> str:
        """``within`` limits each wait for the switch, a login included, to what is
        left of that many seconds. Then nothing more is sent."""
        # Every GS728TPP write POSTs a raw XML body to the session-path-prefixed
        # ``wcd`` endpoint (``_read_url`` adds the ``/<sess>/`` prefix, exactly
        # like the reads).
        if within is not None:
            self._limit.end = time.monotonic() + within
        try:
            return self._post(
                path,
                lambda login: self._client.build_request(
                    "POST",
                    self._read_url(login, path),
                    content=body.encode("utf-8"),
                    headers={"Content-Type": "application/xml; charset=utf-8"},
                    cookies=login.cookies_now(),
                ),
            )
        finally:
            self._limit.end = None

    def logout(self) -> None:
        """End this session ON THE SWITCH, freeing the slot it holds.

        A no-op when not logged in, or when the model has no known logout page
        (``logout_path`` is None -- nothing is guessed at). The session is
        forgotten locally whatever the switch answers, so a failed logout is
        never retried against a token that may already be dead.

        Raises ``HttpError`` on a transport error or an HTTP error status. ANY
        HTTP 200 counts as accepted, whatever the page says: the GS110EMX
        answers a logout with the same page whether or not the token was live,
        so its answer cannot prove that a session ended.

        LIVE-VERIFIED only on the GS110EMX (10.1.5.25, firmware 1.0.2.8): a GET
        of its logout page with the session's Gambit token ends that session.
        ``/logout.cgi`` (GS305EP, GS105PE) has not been tried on a switch.
        """
        with self._lock:
            self._log_out()

    def _log_out(self) -> None:
        path = self._spec.logout_path
        login = None if self._closed else self._live_login()
        if login is None or path is None:
            return
        login.lost = True
        try:
            resp = self._fetch(
                login, "GET", path, params=_token_params(self._spec, login.token)
            )
        except httpx.HTTPError as exc:
            raise HttpError(f"GET {path} transport error: {reason(exc)}") from exc
        _validate_response(resp, context=f"GET {path}")

    def close(self) -> None:
        """Log out and close. A login in progress is waited for, then ended."""
        with self._lock:
            try:
                self._log_out()
            except HttpError as exc:
                _log_failed_logout(self._spec, self._host, exc)
            finally:
                self._closed = True
                self._client.close()


class AsyncHttpClient(WebSession):
    """Asynchronous httpx web-UI session (implements ``AsyncHttpSession``).

    See ``HttpClient`` for what a login does on gsm7228ps.

    Safe to share between tasks: they use one session on the switch. The lock is
    held while logging in or out, never while an ordinary request waits.
    """

    def __init__(
        self,
        host: str,
        password: str,
        spec: HttpModelSpec,
        *,
        secure: bool = False,
        verify_tls: bool = False,
        transport: httpx.MockTransport | None = None,
    ) -> None:
        super().__init__(host, password, spec)
        self._locks: tuple[asyncio.AbstractEventLoop, asyncio.Lock] | None = None
        scheme = "https" if secure else "http"
        self._client = httpx.AsyncClient(
            base_url=f"{scheme}://{host}",
            timeout=_TIMEOUT,
            verify=verify_tls,
            transport=transport,
            follow_redirects=False,  # see ``_next_hop``
            cookies=_no_cookies(),
            limits=_LIMITS,
            headers=_referer_headers(spec, host, secure=secure),
        )

    def _lock(self) -> asyncio.Lock:
        """This event loop's lock. A lock works in one loop only, and a client may
        be built outside any, or used by several ``asyncio.run`` calls in turn."""
        loop = asyncio.get_running_loop()
        if self._locks is None or self._locks[0] is not loop:
            self._locks = (loop, asyncio.Lock())
        return self._locks[1]

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def login(self) -> None:
        """Log in, unless already logged in: a second session would be leaked."""
        async with self._lock():
            await self._logged_in()

    async def _logged_in(self) -> _Login:
        """The live session, logging in if there is none. Call with the lock."""
        login = self._live_login()
        if login is None:
            if self._spec.scheme is LoginScheme.XML_API:
                login = await self._xml_api_login()
            else:
                login = await self._form_login()
            self._login = login
        return login

    async def _send_one(self, request: httpx.Request) -> httpx.Response:
        try:
            return await self._client.send(request)
        except RuntimeError as exc:
            _raise_if_closed(self._host, exc)
            raise

    async def _follow(self, login: _Login, resp: httpx.Response) -> httpx.Response:
        """Follow ``resp`` to the page its redirects lead to, if any."""
        history: list[httpx.Response] = []
        while (request := self._next_hop(login, resp, history)) is not None:
            resp = await self._send_one(request)
        return resp

    async def _send_and_follow(
        self, login: _Login, request: httpx.Request
    ) -> httpx.Response:
        return await self._follow(login, await self._send_one(request))

    async def _fetch(
        self,
        login: _Login,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
    ) -> httpx.Response:
        """One request of a login or logout, which run with the lock held."""
        request = self._client.build_request(
            method, path, params=params, data=data, cookies=login.cookies_now()
        )
        return await self._send_and_follow(login, request)

    async def _form_login(self) -> _Login:
        login = _Login()  # with no cookies: a dead one could pass for this login's
        post_path = self._spec.login_post_path or self._spec.login_path
        try:
            page = await self._fetch(login, "GET", self._spec.login_path)
            _validate_response(page, context=f"GET {self._spec.login_path}")
            body = _login_body(self._spec, self._password, page.text)
            resp = await self._fetch(login, "POST", post_path, data=body)
            _validate_response(resp, context=f"POST {post_path}")
        except httpx.HTTPError as exc:
            raise HttpError(f"web-UI login transport error: {reason(exc)}") from exc
        if self._spec.session_token_field is not None:
            login.token = _extract_session_token(self._spec, resp.text)
        else:
            _check_authed(self._spec, login.cookies)
        return login

    async def _xml_api_login(self) -> _Login:
        """GS728TPP GoAhead three-step login (see ``LoginScheme.XML_API``)."""
        try:
            # Not followed: where it leads to is the answer.
            redirect = await self._send_one(
                self._client.build_request("GET", self._spec.login_path)
            )
            login = _Login(path=_xml_api_session_path(redirect))
            url = _xml_api_login_url(self._spec, login.path, self._password)
            resp = await self._fetch(login, "GET", url)
            _validate_response(resp, context="GET System.xml?action=login")
        except httpx.HTTPError as exc:
            raise HttpError(f"web-UI login transport error: {reason(exc)}") from exc
        _apply_xml_api_login(self._spec, resp, login.cookies)
        return login

    async def _start(
        self, build: Callable[[_Login], httpx.Request]
    ) -> tuple[_Login, httpx.Request]:
        """A session, and the request built with that session's cookie and token.

        Both under the lock, so another task's new login cannot come between."""
        async with self._lock():
            login = await self._logged_in()
            return login, build(login)

    async def _read(self, path: str) -> tuple[_Login, httpx.Response]:
        login, request = await self._start(
            lambda login: self._client.build_request(
                "GET",
                self._read_url(login, path),
                params=_token_params(self._spec, login.token),
                cookies=login.cookies_now(),
                timeout=_timeout_for(self._spec, path),
            )
        )
        try:
            resp = await _aretry_on_dropped_connection(
                lambda: self._send_and_follow(login, request), f"GET {path}"
            )
        except httpx.HTTPError as exc:
            raise HttpError(f"GET {path} transport error: {reason(exc)}") from exc
        self._check_read(login, resp, path)
        return login, resp

    async def get_page(self, path: str) -> str:
        login, resp = await self._read(path)
        if self._expired(login, resp):
            # The session timed out. Log in again and re-issue -- ONCE, and only
            # for a READ: re-running a GET is safe, and the alternative is
            # handing the caller a parse error for what is really an expired
            # session. Writes deliberately do NOT do this (see post_xml).
            login, resp = await self._read(path)
            if self._expired(login, resp):
                raise _still_lost(path)
        return resp.text

    async def _post(self, path: str, build: Callable[[_Login], httpx.Request]) -> str:
        """Send one POST. NEVER retried: it may carry a WRITE (set_poe, set_pvid,
        VLAN create/delete, a certificate upload, reboot -- see http_write.py).

        A dropped connection does NOT prove the switch ignored the request; a
        reboot POST is answered by dropping the link, so retrying would re-issue
        the write against a switch that already applied it."""
        login, request = await self._start(build)
        try:
            resp = await self._send_one(request)
        except httpx.HTTPError as exc:
            raise _post_unsent(path, exc) from exc
        self._check_redirected_post(login, resp, path)
        try:
            resp = await self._follow(login, resp)
        except (httpx.HTTPError, _ClosedError) as exc:
            raise _post_unknown(path, exc) from exc
        self._check_post(login, resp, path)
        return resp.text

    async def post_form(self, path: str, data: dict[str, str]) -> str:
        return await self._post(
            path,
            lambda login: self._client.build_request(
                "POST",
                path,
                data={**data, **_token_form_field(self._spec, login.token)},
                cookies=login.cookies_now(),
                timeout=_timeout_for(self._spec, path),
            ),
        )

    async def post_multipart(
        self, path: str, data: dict[str, str], file: MultipartFile
    ) -> str:
        return await self._post(
            path,
            lambda login: self._client.build_request(
                "POST",
                path,
                data={**data, **_token_form_field(self._spec, login.token)},
                cookies=login.cookies_now(),
                files={file.field: (file.filename, file.content, file.content_type)},
            ),
        )

    async def post_xml(self, path: str, body: str) -> str:
        # Every GS728TPP write POSTs a raw XML body to the session-path-prefixed
        # ``wcd`` endpoint (``_read_url`` adds the ``/<sess>/`` prefix, exactly
        # like the reads).
        return await self._post(
            path,
            lambda login: self._client.build_request(
                "POST",
                self._read_url(login, path),
                content=body.encode("utf-8"),
                headers={"Content-Type": "application/xml; charset=utf-8"},
                cookies=login.cookies_now(),
            ),
        )

    async def logout(self) -> None:
        """End this session ON THE SWITCH, freeing the slot it holds.

        A no-op when not logged in, or when the model has no known logout page
        (``logout_path`` is None -- nothing is guessed at). The session is
        forgotten locally whatever the switch answers, so a failed logout is
        never retried against a token that may already be dead.

        Raises ``HttpError`` on a transport error or an HTTP error status. ANY
        HTTP 200 counts as accepted, whatever the page says: the GS110EMX
        answers a logout with the same page whether or not the token was live,
        so its answer cannot prove that a session ended.

        LIVE-VERIFIED only on the GS110EMX (10.1.5.25, firmware 1.0.2.8): a GET
        of its logout page with the session's Gambit token ends that session.
        ``/logout.cgi`` (GS305EP, GS105PE) has not been tried on a switch.
        """
        async with self._lock():
            await self._log_out()

    async def _log_out(self) -> None:
        path = self._spec.logout_path
        login = None if self._closed else self._live_login()
        if login is None or path is None:
            return
        login.lost = True
        try:
            resp = await self._fetch(
                login, "GET", path, params=_token_params(self._spec, login.token)
            )
        except httpx.HTTPError as exc:
            raise HttpError(f"GET {path} transport error: {reason(exc)}") from exc
        _validate_response(resp, context=f"GET {path}")

    async def aclose(self) -> None:
        """Log out and close. A login in progress is waited for, then ended."""
        async with self._lock():
            try:
                await self._log_out()
            except HttpError as exc:
                _log_failed_logout(self._spec, self._host, exc)
            finally:
                self._closed = True
                await self._client.aclose()
