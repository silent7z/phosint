from __future__ import annotations

import asyncio
from typing import Any

import httpx

DEFAULT_UA = "phosint-fr/0.1"
DEFAULT_TIMEOUT = 10.0


class HttpClient:
    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        user_agent: str = DEFAULT_UA,
        max_retries: int = 2,
        rate_limit_per_sec: float = 4.0,
    ) -> None:
        self._client = httpx.AsyncClient(
            timeout=timeout,
            headers={"User-Agent": user_agent},
            follow_redirects=True,
        )
        self._max_retries = max_retries
        self._min_interval = 1.0 / rate_limit_per_sec if rate_limit_per_sec > 0 else 0.0
        self._last_call = 0.0
        self._lock = asyncio.Lock()

    async def _throttle(self) -> None:
        async with self._lock:
            now = asyncio.get_event_loop().time()
            wait = self._min_interval - (now - self._last_call)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_call = asyncio.get_event_loop().time()

    async def get(self, url: str, **kwargs: Any) -> httpx.Response | None:
        await self._throttle()
        for attempt in range(self._max_retries + 1):
            try:
                resp = await self._client.get(url, **kwargs)
                if resp.status_code >= 500 and attempt < self._max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                return resp
            except (httpx.TimeoutException, httpx.NetworkError):
                if attempt >= self._max_retries:
                    return None
                await asyncio.sleep(0.5 * (attempt + 1))
        return None

    async def close(self) -> None:
        await self._client.aclose()
