from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from phosint.core.models import ScanReport, Severity

_SEV_STYLE = {
    Severity.INFO: "dim",
    Severity.LOW: "green",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "bold red",
}


def render(report: ScanReport, console: Console | None = None) -> None:
    console = console or Console()
    t = report.target

    header = Table.grid(padding=(0, 2))
    header.add_column(style="bold")
    header.add_column()
    header.add_row("E.164", t.e164)
    header.add_row("National", t.national)
    header.add_row("Pays", f"{t.country_iso} (+{t.country_code})")
    header.add_row("Type", t.line_type.value)
    header.add_row("Région", t.region or "n/a")
    header.add_row("Valide", "✓" if t.is_valid else "✗")

    console.print(Panel(header, title="Cible", border_style="cyan"))

    for m in report.modules:
        title = f"{m.name} — {m.duration_ms} ms"
        if not m.ok:
            console.print(Panel(f"[red]Erreur:[/red] {m.error}", title=title, border_style="red"))
            continue

        if not m.findings:
            console.print(Panel("[dim]Aucun résultat.[/dim]", title=title, border_style="dim"))
            continue

        body = Text()
        for i, f in enumerate(m.findings):
            style = _SEV_STYLE.get(f.severity, "")
            body.append(f"• {f.title}", style=style)
            body.append(f" — {f.detail}\n")
            if f.source:
                body.append(f"  source: {f.source} · confiance: {f.confidence:.0%}\n", style="dim")
            if "url" in f.extra:
                body.append(f"  {f.extra['url']}\n", style="blue")
            if i < len(m.findings) - 1:
                body.append("\n")

        console.print(Panel(body, title=title, border_style="green"))

    console.print(
        f"\n[bold]{report.total_findings}[/bold] findings au total · "
        f"durée {report.duration_ms} ms"
    )
