from __future__ import annotations

from pathlib import Path

from phosint.core.models import ScanReport


def render(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)


def write(report: ScanReport, path: Path) -> None:
    path.write_text(render(report), encoding="utf-8")
