from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class LineType(str, Enum):
    MOBILE = "mobile"
    FIXED = "fixed_line"
    VOIP = "voip"
    TOLL_FREE = "toll_free"
    PREMIUM = "premium_rate"
    SHARED_COST = "shared_cost"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class NumberMeta(BaseModel):
    raw: str
    e164: str
    national: str
    country_code: int
    country_iso: str
    is_valid: bool
    is_possible: bool
    line_type: LineType = LineType.UNKNOWN
    region: str | None = None


class Finding(BaseModel):
    module: str
    title: str
    detail: str
    severity: Severity = Severity.INFO
    source: str | None = None
    confidence: float = Field(ge=0.0, le=1.0, default=0.5)
    extra: dict[str, Any] = Field(default_factory=dict)


class ModuleResult(BaseModel):
    name: str
    ok: bool
    duration_ms: int
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None


class ScanReport(BaseModel):
    target: NumberMeta
    started_at: datetime
    finished_at: datetime
    modules: list[ModuleResult] = Field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return sum(len(m.findings) for m in self.modules)

    @property
    def duration_ms(self) -> int:
        return int((self.finished_at - self.started_at).total_seconds() * 1000)
