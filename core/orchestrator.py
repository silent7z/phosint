from __future__ import annotations

import asyncio
from datetime import datetime

from phosint.core.models import NumberMeta, ScanReport
from phosint.modules.base import Module
from phosint.utils.http import HttpClient


class Orchestrator:
    def __init__(self, modules: list[Module], use_network: bool = True) -> None:
        self._modules = modules
        self._use_network = use_network

    async def scan(self, target: NumberMeta) -> ScanReport:
        started = datetime.utcnow()

        needs_http = any(m.requires_network for m in self._modules) and self._use_network
        http: HttpClient | None = HttpClient() if needs_http else None

        try:
            active = [m for m in self._modules if self._use_network or not m.requires_network]
            results = await asyncio.gather(*(m.execute(target, http) for m in active))
        finally:
            if http is not None:
                await http.close()

        return ScanReport(
            target=target,
            started_at=started,
            finished_at=datetime.utcnow(),
            modules=list(results),
        )
