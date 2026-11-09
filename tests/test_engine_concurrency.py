"""Rate limiter thread-safety: concurrent acquisition must not over-grant."""

import threading

from vantage.core.engine import RateLimiter


def test_try_acquire_is_threadsafe_no_overgrant():
    # Frozen clock -> no refill. The bucket holds exactly `capacity` tokens, so
    # across all threads no more than `capacity` acquisitions may ever succeed.
    capacity = 200
    rl = RateLimiter(50, capacity=capacity, clock=lambda: 0.0, sleep=lambda _: None)
    successes = []
    lock = threading.Lock()

    def worker():
        local = 0
        for _ in range(100):
            if rl.try_acquire():
                local += 1
        with lock:
            successes.append(local)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    total = sum(successes)
    assert total == capacity  # exactly the bucket size — no race double-spend


def test_acquire_blocks_until_refill_real_clock():
    # Using a controllable clock that only advances when the limiter sleeps.
    now = {"t": 0.0}

    def clock():
        return now["t"]

    def sleep(dt):
        now["t"] += dt

    rl = RateLimiter(10, capacity=1, clock=clock, sleep=sleep)
    rl.acquire()  # consume the only token
    rl.acquire()  # must advance the clock via sleep to refill
    assert now["t"] > 0.0
