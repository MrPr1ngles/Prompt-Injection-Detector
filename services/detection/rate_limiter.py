import asyncio
import time


class RateLimiter:
    """In-memory sliding-window rate limiter.

    Works correctly for a single service instance (Docker Compose).
    Replace with Redis-backed implementation when scaling horizontally.
    """

    def __init__(self) -> None:
        self._windows: dict[str, list[float]] = {}
        self._lock = asyncio.Lock()

    async def is_allowed(self, client_id: str, limit: int, window: int = 60) -> bool:
        now = time.monotonic()
        async with self._lock:
            timestamps = self._windows.get(client_id, [])
            # keep only timestamps within the current window
            timestamps = [t for t in timestamps if now - t < window]
            if len(timestamps) >= limit:
                return False
            timestamps.append(now)
            self._windows[client_id] = timestamps
            return True


# module-level singleton — shared across all requests in this process
limiter = RateLimiter()
