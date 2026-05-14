from __future__ import annotations

from pathlib import Path

from jinja2 import Template

from phosint.core.models import ScanReport

_TEMPLATE = Template(
    """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport OSINT — {{ report.target.e164 }}</title>
<style>
body { font-family: -apple-system, system-ui, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; }
h1 { border-bottom: 2px solid #333; padding-bottom: .4rem; }
h2 { margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
td, th { border: 1px solid #ddd; padding: .5rem .75rem; text-align: left; }
th { background: #f5f5f5; }
.module { background: #fafafa; border: 1px solid #e2e2e2; border-radius: 6px; padding: 1rem; margin: 1rem 0; }
.finding { padding: .5rem 0; border-bottom: 1px dashed #eee; }
.finding:last-child { border-bottom: 0; }
.sev-info { color: #555; }
.sev-low { color: #2a8a2a; }
.sev-medium { color: #c47a00; }
.sev-high { color: #c62828; font-weight: 600; }
.meta { color: #777; font-size: .85rem; }
code { background: #f0f0f0; padding: 1px 5px; border-radius: 3px; font-size: .9em; }
.footer { margin-top: 3rem; font-size: .8rem; color: #888; border-top: 1px solid #eee; padding-top: 1rem; }
</style>
</head>
<body>
<h1>Rapport OSINT — <code>{{ report.target.e164 }}</code></h1>
<p class="meta">Généré le {{ report.finished_at.isoformat(timespec='seconds') }} UTC · {{ report.duration_ms }} ms</p>

<h2>Cible</h2>
<table>
<tr><th>Entrée brute</th><td><code>{{ report.target.raw }}</code></td></tr>
<tr><th>E.164</th><td><code>{{ report.target.e164 }}</code></td></tr>
<tr><th>National</th><td><code>{{ report.target.national }}</code></td></tr>
<tr><th>Pays</th><td>{{ report.target.country_iso }} (+{{ report.target.country_code }})</td></tr>
<tr><th>Type</th><td>{{ report.target.line_type.value }}</td></tr>
<tr><th>Région</th><td>{{ report.target.region or 'n/a' }}</td></tr>
<tr><th>Valide</th><td>{{ '✅' if report.target.is_valid else '❌' }}</td></tr>
</table>

<h2>Résultats</h2>
{% for m in report.modules %}
<div class="module">
<h3>{{ '✅' if m.ok else '❌' }} {{ m.name }} <span class="meta">({{ m.duration_ms }} ms)</span></h3>
{% if not m.ok %}
<p>Erreur : <code>{{ m.error }}</code></p>
{% elif not m.findings %}
<p class="meta">Aucun résultat.</p>
{% else %}
{% for f in m.findings %}
<div class="finding">
<div class="sev-{{ f.severity.value }}"><strong>{{ f.title }}</strong> — {{ f.detail }}</div>
<div class="meta">
{% if f.source %}source : <code>{{ f.source }}</code> · confiance : {{ '%.0f'|format(f.confidence * 100) }}%{% endif %}
{% if f.extra.url %} · <a href="{{ f.extra.url }}" target="_blank" rel="noopener">lien</a>{% endif %}
</div>
</div>
{% endfor %}
{% endif %}
</div>
{% endfor %}

<div class="footer">
Outil destiné exclusivement à des missions d'audit autorisées par écrit. L'utilisateur est responsable du respect du RGPD et de la législation applicable.
</div>
</body>
</html>
"""
)


def render(report: ScanReport) -> str:
    return _TEMPLATE.render(report=report)


def write(report: ScanReport, path: Path) -> None:
    path.write_text(render(report), encoding="utf-8")
