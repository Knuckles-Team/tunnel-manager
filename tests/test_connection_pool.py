"""The tunnel pool reuses one connection per host, bounded and health-checked."""

import pytest

from tunnel_manager.connection_pool import TunnelPool


class FakeTunnel:
    def __init__(self):
        self.active = True
        self.closed = 0

    def _transport_is_active(self):
        return self.active

    def close(self):
        self.closed += 1


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


@pytest.mark.spec("CONN-TUNNEL-MANAGER-SDK-R005.1")
def test_one_connection_is_reused_per_host():
    pool = TunnelPool(clock=Clock())
    built = []

    def factory():
        built.append(FakeTunnel())
        return built[-1]

    assert pool.acquire("a", factory) is pool.acquire("a", factory)
    assert len(built) == 1


@pytest.mark.spec("CONN-TUNNEL-MANAGER-SDK-R005.1")
def test_a_dead_transport_is_closed_and_replaced():
    pool = TunnelPool(clock=Clock())
    first = pool.acquire("a", FakeTunnel)
    first.active = False
    second = pool.acquire("a", FakeTunnel)
    assert second is not first
    assert first.closed == 1


@pytest.mark.spec("CONN-TUNNEL-MANAGER-SDK-R005.1")
def test_the_pool_is_bounded_and_closes_the_least_recently_used():
    pool = TunnelPool(max_size=2, clock=Clock())
    a = pool.acquire("a", FakeTunnel)
    b = pool.acquire("b", FakeTunnel)
    pool.acquire("a", FakeTunnel)  # a is now the most recently used
    pool.acquire("c", FakeTunnel)
    assert len(pool) == 2
    assert b.closed == 1
    assert a.closed == 0


@pytest.mark.spec("CONN-TUNNEL-MANAGER-SDK-R005.1")
def test_idle_connections_expire_on_the_injected_clock():
    clock = Clock()
    pool = TunnelPool(max_idle_seconds=10, clock=clock)
    first = pool.acquire("a", FakeTunnel)
    clock.now = 11
    second = pool.acquire("a", FakeTunnel)
    assert second is not first
    assert first.closed == 1


@pytest.mark.spec("CONN-TUNNEL-MANAGER-SDK-R005.1")
def test_close_all_closes_every_connection():
    pool = TunnelPool(clock=Clock())
    tunnels = [pool.acquire(key, FakeTunnel) for key in "abc"]
    pool.close_all()
    assert [t.closed for t in tunnels] == [1, 1, 1]
    assert len(pool) == 0
