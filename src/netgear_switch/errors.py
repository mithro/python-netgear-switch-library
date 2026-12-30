"""Exception hierarchy for netgear_switch."""

from __future__ import annotations


def reason(exc: BaseException) -> str:
    """What ``exc`` says, or its ``repr`` if it says nothing.

    Many errors have no text: most timeouts of async httpx, a bare ``EOFError``. An
    exception is always true, so ``exc or repr(exc)`` does not find those."""
    return str(exc) or repr(exc)


class NetgearSwitchError(Exception):
    """Base class for every error raised by this library.

    ``outcome_unknown`` is true if the error is about a write that was sent, but
    whose answer was lost or did not say what became of it.
    """

    outcome_unknown: bool = False


class ConfigError(NetgearSwitchError):
    """The inventory/config file is malformed or invalid."""


class CredentialError(NetgearSwitchError):
    """A required secret could not be resolved from any source."""


class MissingDependencyError(NetgearSwitchError):
    """An optional extra this feature needs is not installed."""


class UnknownModelError(NetgearSwitchError):
    """A switch references a model key that is not in the registry."""


class UnsupportedCapabilityError(NetgearSwitchError):
    """The requested operation is not available on this model/backend."""


class ProtectedPortError(NetgearSwitchError):
    """A disruptive write targeted a protected port without force=True."""


class WriteVerificationError(NetgearSwitchError):
    """A write was sent, and was not seen to work.

    It read back as something else, or could not be read back, or its answer was
    lost, or only some of its steps went out: the message says which. Any other
    error of a write means that nothing was changed, except for ``reboot``, which
    raises the transport's own.

    Carries the observed state before and after the write attempt so callers
    can report exactly what diverged.
    """

    def __init__(self, message: str, *, before: object, after: object) -> None:
        super().__init__(message)
        self.before = before
        self.after = after


class CliCommandError(NetgearSwitchError):
    """A FASTPATH CLI command was REJECTED by the device, or a write
    precondition failed before any command was sent.

    The CLI analogue of ``protocols.snmp.client.SnmpError`` for the write path:
    FASTPATH answers an accepted configuration command with EMPTY output, so any
    text back (``% Invalid input``, ``ERROR: ...``) means the command did not
    apply. Distinct from ``WriteVerificationError``, which means the commands
    WERE accepted but the switch did not read back the intended state, and from
    ``transport.cli.session.CliTransportError``, which means the connection /
    prompt framing itself failed.
    """


class HttpError(NetgearSwitchError):
    """An HTTP web-UI transport operation failed (connect, HTTP status, page shape).

    ``unknown_because`` is set only when a POST was sent and its result never seen:
    why, without the "was sent, outcome unknown" that the message starts with. The
    transport cannot tell a write from a POST that only selects a page to show, so
    a caller that can uses this to say that nothing was changed.
    """

    def __init__(self, *args: object, unknown_because: str = "") -> None:
        super().__init__(*args)
        self.unknown_because = unknown_because
        self.outcome_unknown = bool(unknown_because)


class HttpAuthError(HttpError):
    """Web-UI login was rejected, or an authenticated session was lost."""


class HttpUnexpectedPageError(HttpError):
    """A web-UI page or token could not be parsed into the expected shape."""
