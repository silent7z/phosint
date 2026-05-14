from __future__ import annotations

from pathlib import Path

from phosint.core.models import ScanReport, Severity

_SEV_ICON = {
    Severity.INFO: "ℹ️",
    Severity.LOW: "🟢",
    Severity.MEDIUM: "🟡",
    Severity.HIGH: "🔴",
}


def render(report: ScanReport) -> str:
    t = report.target
    lines: list[str] = []

    lines.append(f"# Rapport OSINT — `{t.e164}`")
    lines.append("")
    lines.append(f"_Généré le {report.finished_at.isoformat(timespec='seconds')} UTC_")
    lines.append("")
    lines.append("## Cible")
    lines.append("")
    lines.append("| Champ | Valeur |")
    lines.append("|---|---|")
    lines.append(f"| Entrée brute | `{t.raw}` |")
    lines.append(f"| Format E.164 | `{t.e164}` |")
    lines.append(f"| Format national | `{t.national}` |")
    lines.append(f"| Pays | {t.country_iso} (+{t.country_code}) |")
    lines.append(f"| Type de ligne | {t.line_type.value} |")
    lines.append(f"| Région | {t.region or 'n/a'} |")
    lines.append(f"| Valide | {'✅' if t.is_valid else '❌'} |")
    lines.append("")

    lines.append("## Synthèse")
    lines.append("")
    lines.append(f"- Modules exécutés : **{len(report.modules)}**")
    lines.append(f"- Findings totaux : **{report.total_findings}**")
    lines.append(f"- Durée totale : **{report.duration_ms} ms**")
    lines.append("")

    lines.append("## Détails par module")
    lines.append("")

    for m in report.modules:
        status = "✅" if m.ok else "❌"
        lines.append(f"### {status} `{m.name}` ({m.duration_ms} ms)")
        lines.append("")

        if not m.ok:
            lines.append(f"> Erreur : `{m.error}`")
            lines.append("")
            continue

        if not m.findings:
            lines.append("_Aucun résultat._")
            lines.append("")
            continue

        for f in m.findings:
            icon = _SEV_ICON.get(f.severity, "•")
            lines.append(f"- {icon} **{f.title}** — {f.detail}")
            if f.source:
                lines.append(f"  - source : `{f.source}` · confiance : {f.confidence:.0%}")
            if "url" in f.extra:
                lines.append(f"  - {f.extra['url']}")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "_Cet outil est destiné exclusivement à des missions d'audit autorisées par écrit. "
        "L'utilisateur est responsable du respect du RGPD et de la législation applicable._"
    )

    return "\n".join(lines)


def write(report: ScanReport, path: Path) -> None:
    path.write_text(render(report), encoding="utf-8")
