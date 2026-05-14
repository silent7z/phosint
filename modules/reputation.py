from __future__ import annotations

from phosint.core.models import Finding, NumberMeta, Severity
from phosint.modules.base import Module
from phosint.utils.http import HttpClient


class ReputationModule(Module):
    name = "reputation"
    description = "Vérifie le numéro contre les annuaires inversés publics"
    requires_network = True

    _SOURCES = [
        ("signal-arnaques", "https://www.signal-arnaques.com/search?type=phone&q={num}"),
    ]

    async def run(self, target: NumberMeta, http: HttpClient | None) -> list[Finding]:
        if http is None or target.country_iso != "FR":
            return []

        findings: list[Finding] = []
        num = target.national.replace(" ", "")

        for source_name, template in self._SOURCES:
            url = template.format(num=num)
            resp = await http.get(url)
            if resp is None:
                continue

            severity = Severity.INFO
            detail = "Aucun signalement détecté"

            body = resp.text.lower() if resp.status_code == 200 else ""
            markers = ["arnaque", "spam", "démarchage", "fraude", "signalé"]
            hits = [m for m in markers if m in body]

            if hits:
                severity = Severity.MEDIUM
                detail = f"Signalements potentiels détectés ({', '.join(hits)})"

            findings.append(
                Finding(
                    module=self.name,
                    title=f"Source: {source_name}",
                    detail=detail,
                    severity=severity,
                    source=source_name,
                    confidence=0.6 if hits else 0.5,
                    extra={"url": url, "status": resp.status_code},
                )
            )

        return findings
