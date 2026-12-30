"""The ``get_event_log`` MCP tool: newest first, optionally one port, capped."""

from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp", reason="the [mcp] extra is required for the MCP server")

from netgear_switch.errors import ConfigError, UnsupportedCapabilityError
from netgear_switch.mcp import server as mod
from netgear_switch.models import Event, EventLog
from netgear_switch.registry import get_model

# Shaped like the two captures of 12 Dec 2026: the GSM7252PS names a port
# "1/0/12" and has an age; the S3300 names it "1/g14" and has none.
_FASTPATH = EventLog(
    total=12137,
    events=(
        Event("Link Down: 1/0/16", "MAY 23 03:59:34 1970", 1),
        Event("Link Up: 1/0/12", "MAY 23 03:57:49 1970", 106),
        Event("Link Down: 1/0/12", "MAY 23 03:57:44 1970", 111),
        Event("Link Up: 1/0/123", "MAY 23 03:57:00 1970", 155),
    ),
)
_S3300 = EventLog(
    total=3773,
    events=(
        Event("Link Down: 1/g14", "Dec 12 02:25:46 2026", None),
        Event("PoE: 1/g14     power down", "Dec 12 02:25:25 2026", None),
        Event("Link Up: 1/g42", "Dec 12 02:11:01 2026", None),
    ),
)


class _Switch:
    def __init__(self, log: EventLog, port_name: str, port: int) -> None:
        self._log = log
        self.model = get_model("gsm7252ps")
        self._port = (port, port_name)
        self.backends: list[object] = []
        self.closed = 0

    def close(self) -> None:
        self.closed += 1

    def resolve_backend(self, backend=None):
        return backend or mod.Backend.SNMP

    def _event_log_port_name(self, port, backend=None):
        self.backends.append(("port_name", backend))
        if port != self._port[0]:
            raise ConfigError(f"port {port} is not a port of this switch")
        return self._port[1]

    def get_event_log(self, *, backend=None):
        self.backends.append(("get_event_log", backend))
        return self._log


def _call(srv, args) -> dict:
    result = asyncio.run(srv.call_tool("get_event_log", args))
    content = result[0] if isinstance(result, tuple) else result
    content = getattr(content, "content", content)
    texts = [c.text for c in content if getattr(c, "type", None) == "text"]
    assert len(texts) == 1
    return json.loads(texts[0])


def _server(monkeypatch, switch):
    monkeypatch.setattr(
        mod, "resolve_switch", lambda _ns, *, env=None, prompt=None: switch
    )
    return mod.build_server(env={})


def test_the_tool_is_listed_with_its_arguments() -> None:
    srv = mod.build_server(env={})
    tools = {t.name: t for t in asyncio.run(srv.list_tools())}
    tool = tools["get_event_log"]
    # SDK 1 names the attribute inputSchema, SDK 2 input_schema.
    schema = getattr(tool, "inputSchema", None) or tool.input_schema
    props = schema["properties"]
    assert {"port", "limit", "backend", "host", "model"} <= set(props)
    assert props["limit"]["default"] == 50


def test_newest_first_with_the_default_limit(monkeypatch) -> None:
    srv = _server(monkeypatch, _Switch(_FASTPATH, "1/0/12", 12))
    got = _call(srv, {"host": "192.0.2.1", "model": "gsm7252ps"})
    assert got["total"] == 12137
    assert [e["message"] for e in got["events"]] == [
        "Link Down: 1/0/16",
        "Link Up: 1/0/12",
        "Link Down: 1/0/12",
        "Link Up: 1/0/123",
    ]
    assert got["events"][0] == {
        "message": "Link Down: 1/0/16",
        "time_text": "MAY 23 03:59:34 1970",
        "age_seconds": 1,
    }


def test_limit_keeps_the_newest(monkeypatch) -> None:
    srv = _server(monkeypatch, _Switch(_FASTPATH, "1/0/12", 12))
    got = _call(srv, {"host": "h", "model": "gsm7252ps", "limit": 2})
    assert [e["message"] for e in got["events"]] == [
        "Link Down: 1/0/16",
        "Link Up: 1/0/12",
    ]


def test_port_is_matched_by_the_switchs_own_name_as_a_whole_word(monkeypatch) -> None:
    srv = _server(monkeypatch, _Switch(_FASTPATH, "1/0/12", 12))
    got = _call(srv, {"host": "h", "model": "gsm7252ps", "port": 12})
    # 1/0/123 is another port; 1/0/16 is another port.
    assert [e["message"] for e in got["events"]] == [
        "Link Up: 1/0/12",
        "Link Down: 1/0/12",
    ]
    assert got["total"] == 12137


def test_the_s3300_names_its_ports_1_g_n(monkeypatch) -> None:
    srv = _server(monkeypatch, _Switch(_S3300, "1/g14", 14))
    got = _call(srv, {"host": "h", "model": "gsm7228ps", "port": 14, "limit": 1})
    assert [e["message"] for e in got["events"]] == ["Link Down: 1/g14"]
    assert got["events"][0]["age_seconds"] is None


def test_a_port_the_switch_lacks_is_an_error_not_an_empty_list(monkeypatch) -> None:
    switch = _Switch(_S3300, "1/g14", 14)
    srv = _server(monkeypatch, switch)
    got = _call(srv, {"host": "h", "model": "gsm7228ps", "port": 99})
    assert got["op"] == "get_event_log"
    assert "port 99" in got["error"]
    assert [name for name, _ in switch.backends] == ["port_name"]


@pytest.mark.parametrize("limit", [0, -3])
def test_a_limit_below_one_is_an_error(monkeypatch, limit: int) -> None:
    srv = _server(monkeypatch, _Switch(_S3300, "1/g14", 14))
    got = _call(srv, {"host": "h", "model": "gsm7228ps", "limit": limit})
    assert "at least 1" in got["error"]


def test_the_backend_choice_reaches_both_reads(monkeypatch) -> None:
    switch = _Switch(_S3300, "1/g14", 14)
    srv = _server(monkeypatch, switch)
    _call(srv, {"host": "h", "model": "gsm7228ps", "port": 14, "backend": "snmp"})
    assert [b for _, b in switch.backends] == [mod.Backend.SNMP] * 2


def test_a_model_that_cannot_serve_it_is_reported_as_unsupported(monkeypatch) -> None:
    class _Refusing:
        model = get_model("m4300-24x")

        def resolve_backend(self, backend=None):
            return mod.Backend.SNMP

        def get_event_log(self, *, backend=None):
            raise UnsupportedCapabilityError(
                f"model {get_model('m4300-24x').key!r}: UNVERIFIED-pending-capture"
            )

        def close(self) -> None:
            """The server closes every switch it built."""

    srv = _server(monkeypatch, _Refusing())
    got = _call(srv, {"host": "h", "model": "m4300-24x"})
    assert got["unsupported"] is True
    assert got["op"] == "get_event_log"


def test_the_port_is_chosen_before_the_limit_is_applied(monkeypatch) -> None:
    """The newest event is for port 16: port 12 with limit 1 must give port 12's
    newest, not an empty list."""
    srv = _server(monkeypatch, _Switch(_FASTPATH, "1/0/12", 12))
    got = _call(srv, {"host": "h", "model": "gsm7252ps", "port": 12, "limit": 1})
    assert [e["message"] for e in got["events"]] == ["Link Up: 1/0/12"]
    assert got["total"] == 12137  # every event since the start, not the pick


def test_the_description_says_what_total_counts_and_what_is_left_out() -> None:
    srv = mod.build_server(env={})
    tool = {t.name: t for t in asyncio.run(srv.list_tools())}["get_event_log"]
    text = tool.description
    assert "every event the switch has logged since it started" in text
    assert "NOT the selection" in text
    assert "GSM7252PS and S3300" in text
    assert "during the read" in text
    assert "left out" in text


@pytest.mark.parametrize("backend", ["http", "ssh"])
def test_a_backend_that_cannot_serve_it_is_refused_before_the_port_is_looked_up(
    monkeypatch, backend: str
) -> None:
    """Looking the port up over HTTP or SSH would ask for a password. The
    refusal names the event log and comes first, with a port given."""
    from netgear_switch.sync_api import SyncSwitch

    switch = SyncSwitch(get_model("gsm7252ps"), host="192.0.2.1")
    srv = _server(monkeypatch, switch)
    got = _call(
        srv, {"host": "h", "model": "gsm7252ps", "port": 14, "backend": backend}
    )
    assert got["unsupported"] is True
    assert "cannot serve get_event_log" in got["detail"]
    assert "password" not in got["detail"]


@pytest.mark.parametrize("extra", [{}, {"port": 99}, {"limit": 0}])
def test_the_switch_is_closed_whether_or_not_the_read_worked(
    monkeypatch, extra
) -> None:
    switch = _Switch(_S3300, "1/g14", 14)
    srv = _server(monkeypatch, switch)
    got = _call(srv, {"host": "h", "model": "gsm7228ps", **extra})
    assert ("error" in got) is bool(extra)
    assert switch.closed == 1
