from __future__ import annotations

import time
from abc import ABC, abstractmethod

from phosint.core.models import Finding, ModuleResult, NumberMeta
from phosint.utils.http import HttpClient


class Module(ABC):
    name: str = "base"
    description: str = ""
    requires_network: bool = False

    @abstractmethod
    async def run(self, target: NumberMeta, http: HttpClient | None) -> list[Finding]:
        ...

    async def execute(self, target: NumberMeta, http: HttpClient | None) -> ModuleResult:
        start = time.perf_counter()
        try:
            findings = await self.run(target, http)
            elapsed = int((time.perf_counter() - start) * 1000)
            return ModuleResult(name=self.name, ok=True, duration_ms=elapsed, findings=findings)
        except Exception as exc:
            elapsed = int((time.perf_counter() - start) * 1000)
            return ModuleResult(
                name=self.name,
                ok=False,
                duration_ms=elapsed,
                findings=[],
                error=f"{type(exc).__name__}: {exc}",
            )
