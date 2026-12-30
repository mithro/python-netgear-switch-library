"""Turns at the NSDP client port, and at a v2 write to one switch.

Both are the same thing held in turn, so what happens to a fork, a closed event
loop or a cancelled task is tested on both. Each test uses a port of its own, or
none (``client_port=0``), so that parallel test workers do not wait for each other.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import select
import signal
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

import pytest

from netgear_switch.protocols.nsdp import write
from netgear_switch.protocols.nsdp.client import NsdpError, check_result
from netgear_switch.protocols.nsdp.match import next_sequence
from netgear_switch.protocols.nsdp.protocol import NSDPPacket, Op, Tag
from netgear_switch.transport.aio.nsdp_udp import AsyncUdpNsdpClient
from netgear_switch.transport.sync.nsdp_udp import UdpNsdpClient
from netgear_switch.virtual.server import VirtualSwitch

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

_BOTH = pytest.mark.parametrize("kind", [UdpNsdpClient, AsyncUdpNsdpClient])
_JOBS = pytest.mark.parametrize("job", ["read", "v2 write"])


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("", 0))
        return int(sock.getsockname()[1])


class _Switch:
    """Accepts everything, but answers nothing while ``silent`` is set."""

    def __init__(self) -> None:
        self.silent = threading.Event()
        self.asked = threading.Event()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._serve)
        self.fixed = _free_port()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, client = self._sock.recvfrom(4096)
            except TimeoutError:
                continue
            self.asked.set()
            if self.silent.is_set():
                continue
            request = NSDPPacket.decode(data)
            reading = request.op == Op.READ_REQUEST
            reply = NSDPPacket(
                op=Op.READ_RESPONSE if reading else Op.WRITE_RESPONSE,
                client_mac=request.client_mac,
                server_mac=b"\xaa" * 6,
                sequence=request.sequence,
            )
            if reading:
                reply.add_tlv(Tag.AUTH_V2_SALT, b"salt")
            self._sock.sendto(reply.encode(), client)

    def client(self, kind: Any, job: str, timeout: float = 5) -> Any:
        """The write has no fixed port, so only its own turn is tested."""
        return kind(
            "127.0.0.1",
            client_port=self.fixed if job == "read" else 0,
            server_port=self.port,
            auth_scheme="v2",
            timeout=timeout,
        )

    def start(self, kind: Any, job: str, timeout: float = 5) -> Any:
        client = self.client(kind, job, timeout)
        if job == "read":
            return client.read([Tag.AUTH_V2_SALT])
        return client.write([write.pvid_tlv(1, 90)], password="pw")

    def run(self, kind: Any, job: str, timeout: float = 5) -> None:
        if kind is AsyncUdpNsdpClient:

            async def run() -> None:
                await self.start(kind, job, timeout)

            asyncio.run(run())
        else:
            self.start(kind, job, timeout)

    @contextlib.contextmanager
    def held(self, kind: Any, job: str) -> Iterator[None]:
        """A thread has the turn, for a second at most."""

        def hold() -> None:
            with contextlib.suppress(NsdpError):
                self.run(kind, job, timeout=1)

        self.silent.set()
        self.asked.clear()
        thread = threading.Thread(target=hold)
        thread.start()
        assert self.asked.wait(5)
        self.silent.clear()
        try:
            yield
        finally:
            thread.join()


@pytest.fixture
def switch() -> Iterator[_Switch]:
    it = _Switch()
    it._thread.start()
    yield it
    it._stop.set()
    it._thread.join()
    it._sock.close()


def _soon(action: Callable[[], object], limit: float = 4) -> None:
    """Run ``action`` in a thread, so that one that hangs fails the test."""
    failed: list[BaseException] = []

    def run() -> None:
        try:
            action()
        except BaseException as exc:
            failed.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(limit)
    assert not thread.is_alive(), f"not done after {limit} s"
    assert failed == []


def _abandon(task: asyncio.Task[Any]) -> None:
    """What the garbage collector does, at some point, to a closed loop's task."""
    assert not task.done()
    with contextlib.suppress(RuntimeError):  # "Event loop is closed"
        task.get_coro().close()  # type: ignore[union-attr]


@contextlib.contextmanager
def _child(action: Callable[[], bytes]) -> Iterator[Callable[[], bytes]]:
    """A forked child that runs ``action`` and lives on. Yields its result."""
    out, into = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.write(into, action())
            time.sleep(60)
        finally:
            os._exit(1)
    os.close(into)

    def result() -> bytes:
        assert select.select([out], [], [], 10)[0], "the child is stuck"
        return os.read(out, 100)

    try:
        yield result
    finally:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(out)


_FORKS = pytest.mark.filterwarnings("ignore:.*fork.*:DeprecationWarning")


@_FORKS
@_JOBS
@_BOTH
def test_a_fork_while_a_thread_has_the_turn(
    kind: Any, job: str, switch: _Switch
) -> None:
    """The child must not keep the port bound, nor wait for the parent's thread."""
    go, tell = os.pipe()

    def in_child() -> bytes:
        os.read(go, 1)
        switch.run(kind, job)
        return b"done"

    with contextlib.ExitStack() as stack:
        with switch.held(kind, job):
            result = stack.enter_context(_child(in_child))
        _soon(lambda: switch.run(kind, job))  # while the child lives
        os.write(tell, b"x")
        assert result() == b"done"
    os.close(go)
    os.close(tell)


@_FORKS
def test_forked_children_use_different_sequence_numbers() -> None:
    with contextlib.ExitStack() as stack:
        children = [
            stack.enter_context(_child(lambda: str(next_sequence()).encode()))
            for _ in range(4)
        ]
        numbers = [result() for result in children]
    assert len({*numbers, str(next_sequence()).encode()}) == 5


@_JOBS
@_BOTH
def test_a_loop_closed_with_a_task_still_waiting(
    kind: Any, job: str, switch: _Switch
) -> None:
    loop = asyncio.new_event_loop()
    with switch.held(UdpNsdpClient, job):
        task = loop.create_task(switch.start(AsyncUdpNsdpClient, job))
        loop.run_until_complete(asyncio.sleep(0.05))
        loop.close()
    _soon(lambda: switch.run(kind, job))
    _abandon(task)
    switch.run(kind, job)


@_JOBS
@_BOTH
def test_a_loop_closed_with_a_task_that_has_the_turn(
    kind: Any, job: str, switch: _Switch
) -> None:
    switch.silent.set()
    loop = asyncio.new_event_loop()
    task = loop.create_task(switch.start(AsyncUdpNsdpClient, job))
    loop.run_until_complete(asyncio.sleep(0.1))
    assert switch.asked.is_set()
    loop.close()
    switch.silent.clear()
    _soon(lambda: switch.run(kind, job))
    _abandon(task)
    switch.run(kind, job)


@_JOBS
@_BOTH
def test_a_stopped_loop_does_not_hold_up_those_behind_it(
    kind: Any, job: str, switch: _Switch
) -> None:
    """Its task waits in line, but could not use a turn."""
    loop = asyncio.new_event_loop()
    with switch.held(UdpNsdpClient, job):
        task = loop.create_task(switch.start(AsyncUdpNsdpClient, job))
        loop.run_until_complete(asyncio.sleep(0.05))
    _soon(lambda: switch.run(kind, job))
    loop.run_until_complete(task)
    loop.close()


@_JOBS
def test_a_turn_held_by_a_stopped_loop_raises(
    job: str, switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("netgear_switch.transport.nsdp_turns._STOPPED", 0.2)
    switch.silent.set()
    loop = asyncio.new_event_loop()
    task = loop.create_task(switch.start(AsyncUdpNsdpClient, job))
    loop.run_until_complete(asyncio.sleep(0.1))
    with pytest.raises(NsdpError, match="its event loop stands still"):
        switch.run(UdpNsdpClient, job)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        loop.run_until_complete(task)
    loop.close()
    switch.silent.clear()
    switch.run(UdpNsdpClient, job)


@_JOBS
def test_a_cancelled_waiter_does_not_make_a_sync_call_raise(
    job: str, switch: _Switch
) -> None:
    async def run() -> None:
        waiter = asyncio.create_task(switch.start(AsyncUdpNsdpClient, job))
        await asyncio.sleep(0.05)
        waiter.cancel()
        switch.start(UdpNsdpClient, job)  # before the loop runs the cancellation
        with contextlib.suppress(asyncio.CancelledError):
            await waiter

    with switch.held(UdpNsdpClient, job):
        asyncio.run(run())


@_JOBS
def test_a_sync_call_in_a_coroutine_does_not_wait_for_ever(
    job: str, switch: _Switch, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("netgear_switch.transport.nsdp_turns._BLOCKING", 0.1)

    async def run() -> None:
        with pytest.raises(NsdpError, match=r"still in use.*asynchronous client"):
            switch.start(UdpNsdpClient, job)

    with switch.held(UdpNsdpClient, job):
        asyncio.run(run())


@_JOBS
def test_cancelled_tasks_leave_the_turn_free(job: str, switch: _Switch) -> None:
    async def run() -> None:
        for pause in (0, 0.001, 0.02):
            switch.silent.set()
            tasks = [
                asyncio.create_task(switch.start(AsyncUdpNsdpClient, job))
                for _ in range(3)
            ]
            await asyncio.sleep(0.05)
            for task in tasks:
                task.cancel()
                await asyncio.sleep(pause)
            switch.silent.clear()
            await asyncio.wait_for(switch.start(AsyncUdpNsdpClient, job), 3)
            await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(run())


def test_one_that_keeps_asking_does_not_shut_others_out(switch: _Switch) -> None:
    """Between its turns the port is free for a moment only."""
    switch.silent.set()
    stop = threading.Event()

    def keep_asking() -> None:
        while not stop.is_set():
            with contextlib.suppress(NsdpError):
                switch.run(UdpNsdpClient, "read", timeout=0.2)

    greedy = threading.Thread(target=keep_asking)
    greedy.start()
    try:
        assert switch.asked.wait(5)
        for kind in (UdpNsdpClient, AsyncUdpNsdpClient):
            start = time.monotonic()
            with pytest.raises(NsdpError, match="timed out"):
                switch.run(kind, "read", timeout=0.2)
            assert time.monotonic() - start < 1
    finally:
        stop.set()
        greedy.join()


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize("kinds", ["sync", "async", "both"])
def test_v2_writes_to_one_switch_do_not_spoil_each_others_salt(
    kinds: str, fixed: bool
) -> None:
    """Each read of the salt replaces it (GS110EMX), so a write whose salt was read
    before another's was refused as a bad password."""
    port = _free_port() if fixed else 0
    writes = [write.pvid_tlv(number % 8 + 1, 1) for number in range(24)]

    with VirtualSwitch(model="gs110emx") as emulator:

        def client(kind: Any) -> Any:
            return kind("127.0.0.1", client_port=port, server_port=emulator.port)

        def with_threads() -> None:
            with ThreadPoolExecutor(8) as pool:
                list(
                    pool.map(
                        lambda tlv: client(UdpNsdpClient).write(
                            [tlv], password=emulator.state.nsdp_password
                        ),
                        writes,
                    )
                )

        async def with_tasks() -> None:
            await asyncio.gather(
                *(
                    client(AsyncUdpNsdpClient).write(
                        [tlv], password=emulator.state.nsdp_password
                    )
                    for tlv in writes
                )
            )

        with ThreadPoolExecutor(2) as pool:
            running = []
            if kinds != "async":
                running.append(pool.submit(with_threads))
            if kinds != "sync":
                running.append(pool.submit(lambda: asyncio.run(with_tasks())))
            for each in running:
                each.result(60)


@_BOTH
def test_a_write_refused_because_of_another_program_says_so_and_is_not_repeated(
    kind: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other program reads a new salt between this write's two exchanges."""
    with VirtualSwitch(model="gs110emx") as emulator:
        client = kind(
            "127.0.0.1", client_port=0, server_port=emulator.port, auth_scheme="v2"
        )
        other = UdpNsdpClient("127.0.0.1", client_port=0, server_port=emulator.port)
        sent: list[Op] = []
        exchange = client._exchange

        def spoil(request: NSDPPacket) -> Any:
            if request.op == Op.WRITE_REQUEST:
                other.read([Tag.AUTH_V2_SALT])
            sent.append(request.op)
            return exchange(request)

        monkeypatch.setattr(client, "_exchange", spoil)

        def run() -> None:
            done = client.write(
                [write.pvid_tlv(1, 1)], password=emulator.state.nsdp_password
            )
            if kind is AsyncUdpNsdpClient:
                asyncio.run(done)

        with pytest.raises(
            NsdpError, match=r"bad password.*another program.*was not repeated"
        ):
            run()
    assert sent == [Op.READ_REQUEST, Op.WRITE_REQUEST]


def test_a_v1_refusal_does_not_blame_another_program() -> None:
    """Only v2 has a salt to go stale."""
    with pytest.raises(NsdpError, match="bad password") as caught:
        check_result(
            NSDPPacket(op=Op.WRITE_RESPONSE, client_mac=b"\x02" * 6, result=0x0700)
        )
    assert "another program" not in str(caught.value)
