from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.console import Console

from phosint import __version__
from phosint.core.orchestrator import Orchestrator
from phosint.core.validator import InvalidNumberError, parse
from phosint.modules.carrier import CarrierModule
from phosint.modules.dorks import DorkModule
from phosint.modules.reputation import ReputationModule
from phosint.reporting import console as console_report
from phosint.reporting import html as html_report
from phosint.reporting import json_export
from phosint.reporting import markdown as md_report

app = typer.Typer(
    name="phosint",
    help="OSINT CLI pour numéros de téléphone — orienté pentest FR",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()


def _build_modules(offline: bool) -> list:
    mods = [CarrierModule(), DorkModule()]
    if not offline:
        mods.append(ReputationModule())
    return mods


@app.command()
def scan(
    number: str = typer.Argument(..., help="Numéro à analyser (format E.164 ou national FR)"),
    region: str = typer.Option("FR", "--region", "-r", help="Région par défaut pour le parsing"),
    offline: bool = typer.Option(False, "--offline", help="Désactive tous les modules réseau"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Fichier de sortie"),
    fmt: str = typer.Option("console", "--format", "-f", help="console | json | md | html"),
) -> None:
    try:
        target = parse(number, default_region=region)
    except InvalidNumberError as exc:
        console.print(f"[red]Numéro invalide :[/red] {exc}")
        raise typer.Exit(code=2)

    if not target.is_valid:
        console.print("[yellow]Avertissement : le numéro n'est pas reconnu comme valide.[/yellow]")

    orchestrator = Orchestrator(_build_modules(offline=offline), use_network=not offline)
    report = asyncio.run(orchestrator.scan(target))

    if fmt == "console":
        console_report.render(report, console)
        if output:
            output.write_text(md_report.render(report), encoding="utf-8")
            console.print(f"[dim]Rapport markdown écrit : {output}[/dim]")
        return

    if fmt == "json":
        out = json_export.render(report)
    elif fmt == "md":
        out = md_report.render(report)
    elif fmt == "html":
        out = html_report.render(report)
    else:
        console.print(f"[red]Format inconnu :[/red] {fmt}")
        raise typer.Exit(code=2)

    if output:
        output.write_text(out, encoding="utf-8")
        console.print(f"[green]Écrit :[/green] {output}")
    else:
        typer.echo(out)


@app.command()
def version() -> None:
    typer.echo(f"phosint-fr {__version__}")


if __name__ == "__main__":
    app()
