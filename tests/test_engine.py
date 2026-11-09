import pytest

from vantage.core.engine import RateLimiter


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def test_bucket_starts_full_and_drains():
    clock = FakeClock()
    rl = RateLimiter(rate_per_sec=5, clock=clock, sleep=lambda _: None)
    # capacity defaults to 5; five immediate acquisitions succeed
    assert all(rl.try_acquire() for _ in range(5))
    # sixth fails until refill
    assert rl.try_acquire() is False


def test_refill_over_time():
    clock = FakeClock()
    rl = RateLimiter(rate_per_sec=5, clock=clock, sleep=lambda _: None)
    for _ in range(5):
        rl.try_acquire()
    assert rl.try_acquire() is False
    clock.advance(1.0)  # +5 tokens
    assert all(rl.try_acquire() for _ in range(5))
    assert rl.try_acquire() is False


def test_acquire_blocks_then_succeeds():
    clock = FakeClock()
    slept: list[float] = []

    def fake_sleep(dt):
        slept.append(dt)
        clock.advance(dt)  # simulate time passing

    rl = RateLimiter(rate_per_sec=2, clock=clock, sleep=fake_sleep)
    for _ in range(2):
        rl.acquire()
    rl.acquire()  # must sleep to get a token
    assert slept  # it waited
    assert slept[0] == pytest.approx(0.5, abs=0.01)  # 1 token / 2 rps


def test_invalid_rate():
    with pytest.raises(ValueError):
        RateLimiter(rate_per_sec=0)
