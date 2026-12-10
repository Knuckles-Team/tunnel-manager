"""One SSH connection per host, reused for the session.

``open_tunnel`` used to build a new :class:`Tunnel` for every tool call, so each
call paid a full SSH handshake and left its connection open. The pool keeps one
live tunnel per connection identity. It is bounded (the least recently used
tunnel is closed when the bound is reached), health-checked (a tunnel whose
transport is no longer active is closed and replaced), expires idle tunnels
against an injected clock, and closes every connection on shutdown.
"""

from __future__ import annotations

import atexit
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_MAX_SIZE = 16
DEFAULT_MAX_IDLE_SECONDS = 300.0


class TunnelPool:
    """A bounded, health-checked pool of live tunnels keyed by connection identity."""

    def __init__(
        self,
        max_size: int = DEFAULT_MAX_SIZE,
        max_idle_seconds: float = DEFAULT_MAX_IDLE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_size < 1:
            raise ValueError("max_size must be at least 1")
        self._max_size = max_size
        self._max_idle = max_idle_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[Hashable, tuple[Any, float]] = OrderedDict()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def acquire(self, key: Hashable, factory: Callable[[], Any]) -> Any:
        """The live tunnel for ``key``, built by ``factory`` when none is healthy."""
        now = self._clock()
        with self._lock:
            stale = self._drop_idle(now)
            entry = self._entries.get(key)
            if entry is not None and self._healthy(entry[0]):
                self._entries[key] = (entry[0], now)
                self._entries.move_to_end(key)
                tunnel = entry[0]
            else:
                if entry is not None:
                    stale.append(self._entries.pop(key)[0])
                tunnel = factory()
                self._entries[key] = (tunnel, now)
                while len(self._entries) > self._max_size:
                    _, (oldest, _) = self._entries.popitem(last=False)
                    stale.append(oldest)
        for old in stale:
            self._close(old)
        return tunnel

    def close_all(self) -> None:
        """Close every pooled connection."""
        with self._lock:
            tunnels = [tunnel for tunnel, _ in self._entries.values()]
            self._entries.clear()
        for tunnel in tunnels:
            self._close(tunnel)

    def _drop_idle(self, now: float) -> list[Any]:
        expired = [
            key
            for key, (_, used) in self._entries.items()
            if now - used > self._max_idle
        ]
        return [self._entries.pop(key)[0] for key in expired]

    @staticmethod
    def _healthy(tunnel: Any) -> bool:
        try:
            return tunnel._transport_is_active() is True
        except Exception:
            return False

    @staticmethod
    def _close(tunnel: Any) -> None:
        try:
            tunnel.close()
        except Exception as exc:  # a failed close never fails the caller
            logger.debug(
                "Pooled tunnel close failed: error_type=%s", type(exc).__name__
            )


POOL = TunnelPool()
atexit.register(POOL.close_all)
