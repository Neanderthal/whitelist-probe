from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import random
import signal
import time
from dataclasses import dataclass, field

SKIP_NETWORKS_V4 = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]

SKIP_NETWORKS_V6 = [
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("::/128"),
]


def is_probeable(ip: str | ipaddress._BaseAddress) -> bool:
    try:
        addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
    except ValueError:
        return False
    nets = SKIP_NETWORKS_V4 if addr.version == 4 else SKIP_NETWORKS_V6
    return all(addr not in net for net in nets)


@dataclass(slots=True)
class SessionScheduler:
    """Work-window / rest-window cadence to mimic human usage patterns.

    After `session_minutes` of active probing, pauses for a uniform-random
    interval in `[gap_min_minutes, gap_max_minutes]`, then resumes.
    """

    session_minutes: float
    gap_min_minutes: float
    gap_max_minutes: float
    _session_start: float = 0.0
    _pausing: bool = False

    async def gate(self) -> None:
        now = time.monotonic()
        if self._session_start == 0.0:
            self._session_start = now
            return
        elapsed_min = (now - self._session_start) / 60.0
        if elapsed_min < self.session_minutes or self._pausing:
            return
        self._pausing = True
        try:
            gap = random.uniform(self.gap_min_minutes, self.gap_max_minutes)
            print(
                f"[stealth] session {self.session_minutes:.0f}min done — "
                f"pausing {gap:.1f} min to look idle",
                flush=True,
            )
            await asyncio.sleep(gap * 60.0)
            self._session_start = time.monotonic()
            print("[stealth] session resumed", flush=True)
        finally:
            self._pausing = False


@dataclass(slots=True)
class RateLimiter:
    qps: float
    concurrent: int
    jitter_ms: int = 50
    session: SessionScheduler | None = None
    _sem: asyncio.Semaphore = field(init=False)
    _next_slot: float = field(default=0.0, init=False)
    _lock: asyncio.Lock = field(init=False)

    def __post_init__(self) -> None:
        self._sem = asyncio.Semaphore(self.concurrent)
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        if self.session is not None:
            await self.session.gate()
        await self._sem.acquire()
        async with self._lock:
            now = time.monotonic()
            gap = 1.0 / self.qps
            due = max(self._next_slot, now)
            self._next_slot = due + gap
            wait = due - now
        if self.jitter_ms:
            wait += random.uniform(0, self.jitter_ms / 1000.0)
        if wait > 0:
            await asyncio.sleep(wait)

    def release(self) -> None:
        self._sem.release()


class RateGate:
    def __init__(self, limiter: RateLimiter) -> None:
        self._limiter = limiter

    async def __aenter__(self) -> None:
        await self._limiter.acquire()

    async def __aexit__(self, *_: object) -> None:
        self._limiter.release()


@dataclass(slots=True)
class ByteBudget:
    warn_mb: int
    halt_mb: int
    _spent: int = 0
    _warned: bool = False

    def add(self, n: int) -> None:
        self._spent += n
        mb = self._spent / (1024 * 1024)
        if not self._warned and mb >= self.warn_mb:
            self._warned = True
            print(f"[safety] warning: {mb:.1f} MB of data spent (warn={self.warn_mb})", flush=True)

    @property
    def spent_mb(self) -> float:
        return self._spent / (1024 * 1024)

    @property
    def halted(self) -> bool:
        return self.spent_mb >= self.halt_mb


class ShutdownFlag:
    def __init__(self) -> None:
        self._event = asyncio.Event()
        self._installed = False

    def install(self) -> None:
        if self._installed:
            return
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, self._event.set)
        self._installed = True

    def set(self) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set()

    async def wait(self) -> None:
        await self._event.wait()
