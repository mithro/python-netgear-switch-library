"""An NSDP client takes only the answer to its own request, and takes turns.

Two clients on the fixed port could each be given the other's reply, and neither
looked at who sent it or at its sequence number: one switch's data was returned
as another's. ``client_port`` here is some free port standing in for 63321, so
that parallel test workers do not queue for the real one.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch.protocols.nsdp import write
from netgear_switch.protocols.nsdp.client import NsdpError
from netgear_switch.protocols.nsdp.match import ReplyMatcher
from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag
from netgear_switch.transport.aio.nsdp_udp import AsyncUdpNsdpClient
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Iterator

_DEVICE = b"\xaa" * 6
_BOTH = pytest.mark.parametrize("kind", [UdpNsdpClient, AsyncUdpNsdpClient])


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("", 0))
        return int(sock.getsockname()[1])


def _reply(
    request: NSDPPacket,
    model: str,
    *,
    sequence: int | None = None,
    op: Op | None = None,
) -> bytes:
    answer = Op.READ_RESPONSE if request.op == Op.READ_REQUEST else Op.WRITE_RESPONSE
    packet = NSDPPacket(
        op=answer if op is None else op,
        client_mac=request.client_mac,
        server_mac=_DEVICE,
        sequence=request.sequence if sequence is None else sequence,
    )
    packet.add_tlv(Tag.MODEL, model.encode())
    return packet.encode()


class _FakeSwitch:
    """Sends whatever ``answers`` returns for each request, in that order."""

    def __init__(self, answers: Any) -> None:
        self._answers = answers
        self.requests: list[NSDPPacket] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve)

    def __enter__(self) -> _FakeSwitch:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join()
        self._sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, client = self._sock.recvfrom(4096)
            except TimeoutError:
                continue
            request = NSDPPacket.decode(data)
            self.requests.append(request)
            for payload, source in self._answers(request):
                if source == "127.0.0.1":
                    self._sock.sendto(payload, client)
                    continue
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                    other.bind((source, 0))
                    other.sendto(payload, client)


def _model(packet: NSDPPacket) -> str:
    return next(t.value for t in packet.tlvs if t.tag == Tag.MODEL).decode()


def _read(client: UdpNsdpClient | AsyncUdpNsdpClient) -> str:
    if isinstance(client, AsyncUdpNsdpClient):
        return _model(asyncio.run(client.read([Tag.MODEL])))
    return _model(client.read([Tag.MODEL]))


def _write(client: UdpNsdpClient | AsyncUdpNsdpClient) -> None:
    done = client.write([write.pvid_tlv(1, 90)], password="pw")
    if isinstance(client, AsyncUdpNsdpClient):
        asyncio.run(done)  # type: ignore[arg-type]


@pytest.fixture
def two_switches() -> Iterator[list[tuple[str, int]]]:
    with (
        VirtualSwitch(model="gs110emx") as one,
        VirtualSwitch(model="gs105pe") as two,
    ):
        yield [("GS110EMX", one.port), ("GS105PE", two.port)]


def test_async_pairs_get_their_own_switch(two_switches: list[tuple[str, int]]) -> None:
    fixed = _free_port()

    async def read(port: int) -> str:
        client = AsyncUdpNsdpClient("127.0.0.1", client_port=fixed, server_port=port)
        return _model(await client.read([Tag.MODEL]))

    async def run() -> None:
        for _ in range(10):
            got = await asyncio.gather(*(read(port) for _, port in two_switches))
            assert got == [model for model, _ in two_switches]

    asyncio.run(run())


def test_threads_get_their_own_switch(two_switches: list[tuple[str, int]]) -> None:
    fixed = _free_port()

    def read(switch: tuple[str, int]) -> tuple[str, str]:
        client = UdpNsdpClient("127.0.0.1", client_port=fixed, server_port=switch[1])
        return switch[0], _read(client)

    with ThreadPoolExecutor(8) as pool:
        for asked, got in pool.map(read, two_switches * 50):
            assert got == asked


def test_threads_and_event_loops_share_the_turns(
    two_switches: list[tuple[str, int]],
) -> None:
    fixed = _free_port()

    def read(job: tuple[int, tuple[str, int]]) -> tuple[str, str]:
        number, (model, port) = job
        kind = AsyncUdpNsdpClient if number % 3 == 0 else UdpNsdpClient
        return model, _read(kind("127.0.0.1", client_port=fixed, server_port=port))

    with ThreadPoolExecutor(8) as pool:
        for asked, got in pool.map(read, enumerate(two_switches * 30)):
            assert got == asked


_READER = """
import sys
from netgear_switch.protocols.nsdp.protocol import Tag
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
fixed, port, model = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
client = UdpNsdpClient("127.0.0.1", client_port=fixed, server_port=port)
for _ in range(100):
    got = client.read([Tag.MODEL])
    assert model.encode() in [t.value for t in got.tlvs], got
"""


def test_processes_get_their_own_switch(two_switches: list[tuple[str, int]]) -> None:
    fixed = str(_free_port())
    running = [
        subprocess.Popen(
            [sys.executable, "-c", _READER, fixed, str(port), model],
            stderr=subprocess.PIPE,
            text=True,
        )
        for model, port in two_switches
    ]
    for process in running:
        _out, err = process.communicate(timeout=60)
        assert process.returncode == 0, err


_WRONG = {
    "a stale late reply": lambda r: _reply(r, "WRONG", sequence=r.sequence - 1),
    "an unnumbered reply": lambda r: _reply(r, "WRONG", sequence=0),
    "another operation": lambda r: _reply(
        r,
        "WRONG",
        op=Op.WRITE_RESPONSE if r.op == Op.READ_REQUEST else Op.READ_RESPONSE,
    ),
    "a malformed one": lambda _r: b"not NSDP",
}


@_BOTH
@pytest.mark.parametrize("wrong", [*_WRONG, "another sender"])
def test_a_wrong_reply_before_the_right_one_is_ignored(kind: Any, wrong: str) -> None:
    def answers(request: NSDPPacket) -> list[tuple[bytes, str]]:
        if wrong == "another sender":
            first = (_reply(request, "WRONG"), "127.0.0.2")
        else:
            first = (_WRONG[wrong](request), "127.0.0.1")
        return [first, (_reply(request, "RIGHT"), "127.0.0.1")]

    with _FakeSwitch(answers) as switch:
        client = kind("127.0.0.1", client_port=0, server_port=switch.port)
        assert _read(client) == "RIGHT"


@_BOTH
@pytest.mark.parametrize(
    ("wrong", "named"),
    [
        ("a stale late reply", "sequence number"),
        ("another operation", "a READ_RESPONSE, expected WRITE_RESPONSE"),
        ("a malformed one", "a malformed one from 127.0.0.1"),
        ("another sender", "one from 127.0.0.2, another address"),
    ],
)
def test_a_write_acknowledged_only_by_wrong_replies_says_so(
    kind: Any, wrong: str, named: str
) -> None:
    def answers(request: NSDPPacket) -> list[tuple[bytes, str]]:
        if wrong == "another sender":
            return [(_reply(request, "WRONG"), "127.0.0.2")]
        return [(_WRONG[wrong](request), "127.0.0.1")]

    with _FakeSwitch(answers) as switch:
        client = kind(
            "127.0.0.1",
            client_port=0,
            server_port=switch.port,
            auth_scheme="v1",
            timeout=0.3,
        )
        with pytest.raises(NsdpError, match="timed out") as caught:
            _write(client)
    text = str(caught.value)
    assert "whether it took effect is unknown" in text
    assert "1 datagram(s) arrived that do not answer it" in text
    assert named in text


def test_a_request_that_names_a_device_needs_that_device_to_answer() -> None:
    """This library's clients name none, which any device answers."""
    named = NSDPPacket(
        op=Op.READ_REQUEST, client_mac=b"\x02" * 6, server_mac=b"\xbb" * 6, sequence=7
    )
    match = ReplyMatcher(named, "switch", "127.0.0.1")
    assert match(_reply(named, "X"), "127.0.0.1") is None  # from _DEVICE
    assert "one from device aa:aa:aa:aa:aa:aa, not bb" in str(match.timed_out())
    named.server_mac = _DEVICE
    assert match(_reply(named, "X"), "127.0.0.1") is not None


@_BOTH
def test_wrong_replies_do_not_extend_the_deadline(kind: Any) -> None:
    def answers(request: NSDPPacket) -> list[tuple[bytes, str]]:
        time.sleep(0.2)
        return [(b"not NSDP", "127.0.0.1")]

    with _FakeSwitch(answers) as switch:
        client = kind("127.0.0.1", client_port=0, server_port=switch.port, timeout=0.4)
        start = time.monotonic()
        with pytest.raises(NsdpError, match="timed out") as caught:
            _read(client)
        assert "nothing came back" not in str(caught.value)
        assert 0.35 < time.monotonic() - start < 2


@_BOTH
def test_a_new_client_does_not_repeat_the_last_ones_sequence_number(kind: Any) -> None:
    """Or a late reply to the old client would answer the new one."""
    with _FakeSwitch(lambda r: [(_reply(r, "X"), "127.0.0.1")]) as switch:
        for _ in range(3):
            _read(kind("127.0.0.1", client_port=0, server_port=switch.port))
        numbers = [r.sequence for r in switch.requests]
    assert len(set(numbers)) == 3
    assert all(0 < n <= 0xFFFF for n in numbers)


@_BOTH
@pytest.mark.parametrize("shares", [False, True])
def test_a_port_another_program_keeps_raises_and_sends_nothing(
    kind: Any, shares: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("netgear_switch.transport.nsdp_turns.PORT_WAIT", 0.1)
    with (
        _FakeSwitch(lambda r: [(_reply(r, "X"), "127.0.0.1")]) as switch,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other,
    ):
        if shares:
            other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("", 0))
        fixed = other.getsockname()[1]
        client = kind("127.0.0.1", client_port=fixed, server_port=switch.port)
        with pytest.raises(NsdpError, match=r"in use by another program.*nothing was"):
            _read(client)
        assert switch.requests == []
        other.close()
        assert _read(client) == "X"


@_BOTH
def test_a_port_another_program_lets_go_is_waited_for(kind: Any) -> None:
    with _FakeSwitch(lambda r: [(_reply(r, "X"), "127.0.0.1")]) as switch:
        other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        other.bind(("", 0))
        fixed = other.getsockname()[1]
        timer = threading.Timer(0.2, other.close)
        timer.start()
        client = kind("127.0.0.1", client_port=fixed, server_port=switch.port)
        assert _read(client) == "X"
        timer.join()


def test_cancelled_exchanges_give_their_turn_away() -> None:
    """Cancelled while waiting, while holding the port, and just as it is handed
    over: each time the next client must still get its turn."""
    fixed = _free_port()

    async def run(silent: int, answering: int) -> None:
        def start(port: int) -> asyncio.Task[NSDPPacket]:
            client = AsyncUdpNsdpClient(
                "127.0.0.1", client_port=fixed, server_port=port, timeout=5
            )
            return asyncio.create_task(client.read([Tag.MODEL]))

        for pause in (0, 0.001, 0.05):
            holder, waiter, last = start(silent), start(silent), start(answering)
            await asyncio.sleep(0.05)
            waiter.cancel()
            await asyncio.sleep(pause)
            holder.cancel()
            assert _model(await asyncio.wait_for(last, 3)) == "X"
            # And with the turn already granted to a task that is then cancelled.
            holder, waiter, last = start(silent), start(silent), start(answering)
            await asyncio.sleep(0.05)
            holder.cancel()
            await asyncio.sleep(pause)
            waiter.cancel()
            assert _model(await asyncio.wait_for(last, 3)) == "X"
            for task in (holder, waiter):
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    with (
        _FakeSwitch(lambda _r: []) as silent,
        _FakeSwitch(lambda r: [(_reply(r, "X"), "127.0.0.1")]) as answering,
    ):
        asyncio.run(run(silent.port, answering.port))


def test_waiting_for_a_thread_does_not_block_the_event_loop() -> None:
    fixed = _free_port()

    def answers(request: NSDPPacket) -> list[tuple[bytes, str]]:
        time.sleep(0.4)
        return [(_reply(request, "X"), "127.0.0.1")]

    async def run(port: int) -> None:
        def client(kind: Any) -> Any:
            return kind("127.0.0.1", client_port=fixed, server_port=port)

        thread = asyncio.create_task(
            asyncio.to_thread(client(UdpNsdpClient).read, [Tag.MODEL])
        )
        await asyncio.sleep(0.1)
        waiting = asyncio.create_task(client(AsyncUdpNsdpClient).read([Tag.MODEL]))
        longest = 0.0
        while not waiting.done():
            before = time.monotonic()
            await asyncio.sleep(0.01)
            longest = max(longest, time.monotonic() - before)
        assert _model(await thread) == _model(await waiting) == "X"
        assert longest < 0.3

    with _FakeSwitch(answers) as switch:
        asyncio.run(run(switch.port))


def test_a_sync_client_that_would_block_the_loop_it_waits_for_raises() -> None:
    """Called from a coroutine while a task of the same loop has the port."""
    fixed = _free_port()

    async def run(port: int) -> None:
        def client(kind: Any) -> Any:
            return kind("127.0.0.1", client_port=fixed, server_port=port, timeout=1)

        task = asyncio.create_task(client(AsyncUdpNsdpClient).read([Tag.MODEL]))
        await asyncio.sleep(0.05)
        start = time.monotonic()
        with pytest.raises(NsdpError, match="use the asynchronous client"):
            client(UdpNsdpClient).read([Tag.MODEL])
        assert time.monotonic() - start < 0.5
        with pytest.raises(NsdpError, match="timed out"):
            await task

    with _FakeSwitch(lambda _r: []) as switch:
        asyncio.run(run(switch.port))


@_BOTH
def test_no_answer_at_all_suggests_the_switchs_own_network(kind: Any) -> None:
    with _FakeSwitch(lambda _r: []) as switch:
        client = kind("127.0.0.1", client_port=0, server_port=switch.port, timeout=0.1)
        with pytest.raises(NsdpError, match=r"nothing came back.*switch's own network"):
            _read(client)


_MEASURED = json.loads(
    (
        Path(__file__).parents[1] / "fixtures/nsdp/gs110emx_reply_headers.json"
    ).read_text()
)


@pytest.mark.parametrize("sequence", _MEASURED["sequences"])
@pytest.mark.parametrize("host", _MEASURED["hosts"])
def test_what_real_gs110emx_answered(host: str, sequence: int) -> None:
    """10.1.5.25, .26 and .27, 2026-12-30, firmware not read in that run. The
    virtual switch must answer the same, and the client must take that answer."""
    sent, got = _MEASURED["request"], _MEASURED["reply"]
    request = NSDPPacket(
        op=Op(sent["op"]),
        client_mac=bytes.fromhex(sent["client_mac"]),
        server_mac=bytes.fromhex(sent["device_mac"]),
        sequence=sequence,
    )
    request.add_tlv(Tag(sent["tag"]))
    with (
        VirtualSwitch(model=_MEASURED["model"]) as switch,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
    ):
        sock.settimeout(5)
        sock.sendto(request.encode(), ("127.0.0.1", switch.port))
        data, _sender = sock.recvfrom(4096)
        own_mac = switch.state.nsdp_mac
    assert data[24:28].decode() == got["signature"]
    reply = NSDPPacket.decode(data)
    assert (reply.op, reply.result) == (got["op"], got["result"])
    assert reply.client_mac.hex() == got["client_mac"]
    assert reply.sequence == sequence
    assert reply.server_mac == own_mac != request.server_mac
    assert ReplyMatcher(request, host, host)(data, host) is not None


@pytest.mark.parametrize("model", ["gs110emx", "gs105pe", "gs305ep"])
def test_the_virtual_switch_echoes_what_a_real_one_does(model: str) -> None:
    """The original GS105PE firmware 1.6.0.17, run in a simulator, answers from the
    port it was asked on, with the request's client MAC and sequence number. ngadmin
    needs the sequence number's full 32 bits echoed."""
    request = NSDPPacket(
        op=Op.READ_REQUEST, client_mac=b"\x02" * 6, sequence=0x12345678
    )
    request.add_tlv(Tag.MODEL)
    with (
        VirtualSwitch(model=model) as switch,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
    ):
        sock.settimeout(5)
        sock.sendto(request.encode(), ("127.0.0.1", switch.port))
        data, sender = sock.recvfrom(4096)
        reply = NSDPPacket.decode(data)
        assert sender == ("127.0.0.1", switch.port)
        assert (reply.op, reply.client_mac, reply.sequence) == (
            Op.READ_RESPONSE,
            request.client_mac,
            request.sequence,
        )
        assert reply.server_mac == switch.state.nsdp_mac
