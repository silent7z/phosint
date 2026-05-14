from __future__ import annotations

import json
from bisect import bisect_right
from pathlib import Path

from phosint.core.models import Finding, NumberMeta, Severity
from phosint.modules.base import Module
from phosint.utils.http import HttpClient

DATA_DIR = Path(__file__).resolve().parents[2] / "data"
INDEX_PATH = DATA_DIR / "arcep_index.json"

_REGIONS_FIXED = {
    "01": "Île-de-France",
    "02": "Nord-Ouest",
    "03": "Nord-Est",
    "04": "Sud-Est",
    "05": "Sud-Ouest",
    "09": "Non géographique (VoIP / box)",
}

_SPECIAL = {
    "08": "Numéro à valeur ajoutée (SVA)",
}


class CarrierModule(Module):
    name = "carrier"
    description = "Identifie l'opérateur attributaire via la base ARCEP officielle"
    requires_network = False

    def __init__(self) -> None:
        self._index = self._load_index()
        self._lows = [e["lo"] for e in self._index] if self._index else []

    @staticmethod
    def _load_index() -> list[dict]:
        if not INDEX_PATH.exists():
            return []
        try:
            return json.loads(INDEX_PATH.read_text(encoding="utf-8"))
        except Exception:
            return []

    def _lookup(self, national_digits: str) -> dict | None:
        if not self._index:
            return None
        key = national_digits.ljust(10, "0")[:10]
        pos = bisect_right(self._lows, key) - 1
        if pos < 0:
            return None
        entry = self._index[pos]
        if entry["lo"] <= key <= entry["hi"]:
            return entry
        return None

    async def run(self, target: NumberMeta, http: HttpClient | None) -> list[Finding]:
        if target.country_iso != "FR":
            return []

        national = "".join(c for c in target.national if c.isdigit())
        if not national.startswith("0") or len(national) < 4:
            return []

        findings: list[Finding] = []

        entry = self._lookup(national)
        if entry:
            findings.append(
                Finding(
                    module=self.name,
                    title="Opérateur attributaire",
                    detail=f"{entry['name']} (code ARCEP : {entry['code']})",
                    severity=Severity.INFO,
                    source="ARCEP MAJNUM",
                    confidence=0.95,
                    extra={
                        "tranche_debut": entry["lo"],
                        "tranche_fin": entry["hi"],
                        "code_arcep": entry["code"],
                    },
                )
            )
            findings.append(
                Finding(
                    module=self.name,
                    title="Portabilité",
                    detail="L'opérateur attributaire n'est pas nécessairement l'opérateur courant (portabilité possible)",
                    severity=Severity.LOW,
                    source="ARCEP",
                    confidence=1.0,
                )
            )
        elif self._index:
            findings.append(
                Finding(
                    module=self.name,
                    title="Aucune tranche correspondante",
                    detail="Numéro hors plan de numérotation attribué connu",
                    severity=Severity.LOW,
                    source="ARCEP MAJNUM",
                    confidence=0.7,
                )
            )
        else:
            findings.append(
                Finding(
                    module=self.name,
                    title="Index ARCEP manquant",
                    detail="Exécutez `python scripts/update_arcep.py` pour activer l'identification opérateur",
                    severity=Severity.MEDIUM,
                    source="local",
                    confidence=1.0,
                )
            )

        prefix2 = national[:2]
        if prefix2 in _REGIONS_FIXED and prefix2 not in ("06", "07"):
            findings.append(
                Finding(
                    module=self.name,
                    title="Zone géographique",
                    detail=_REGIONS_FIXED[prefix2],
                    severity=Severity.INFO,
                    source="ARCEP",
                    confidence=0.95,
                )
            )

        if prefix2 in _SPECIAL:
            findings.append(
                Finding(
                    module=self.name,
                    title="Numéro spécial",
                    detail=_SPECIAL[prefix2],
                    severity=Severity.LOW,
                    source="ARCEP",
                    confidence=1.0,
                )
            )

        return findings
