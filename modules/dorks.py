from __future__ import annotations

from urllib.parse import quote_plus

from phosint.core.models import Finding, NumberMeta, Severity
from phosint.modules.base import Module
from phosint.utils.http import HttpClient


def _variants(meta: NumberMeta) -> list[str]:
    e164 = meta.e164
    national_spaced = meta.national
    national_compact = national_spaced.replace(" ", "").replace(".", "")
    no_plus = e164.lstrip("+")
    dotted = ".".join(national_compact[i:i + 2] for i in range(0, len(national_compact), 2))
    dashed = "-".join(national_compact[i:i + 2] for i in range(0, len(national_compact), 2))

    out = {e164, no_plus, national_compact, national_spaced, dotted, dashed}
    return sorted(v for v in out if v)


def _quoted_or(variants: list[str]) -> str:
    return " OR ".join(f'"{v}"' for v in variants)


def _google(q: str) -> str:
    return f"https://www.google.com/search?q={quote_plus(q)}"


def _bing(q: str) -> str:
    return f"https://www.bing.com/search?q={quote_plus(q)}"


def _duckduckgo(q: str) -> str:
    return f"https://duckduckgo.com/?q={quote_plus(q)}"


class DorkModule(Module):
    name = "dorks"
    description = "Génère des requêtes OSINT ciblées multi-moteurs et multi-catégories"
    requires_network = False

    _SITES_SOCIAL = [
        "facebook.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "instagram.com",
        "tiktok.com",
        "snapchat.com",
        "vk.com",
    ]

    _SITES_FR = [
        "leboncoin.fr",
        "pagesjaunes.fr",
        "118712.fr",
        "annuaire-inverse.net",
        "signal-arnaques.com",
        "tellows.fr",
        "qui-appelle.fr",
        "vinted.fr",
    ]

    _SITES_PASTES = [
        "pastebin.com",
        "ghostbin.com",
        "rentry.co",
        "paste.ee",
        "controlc.com",
        "justpaste.it",
    ]

    _SITES_CODE = [
        "github.com",
        "gitlab.com",
        "bitbucket.org",
        "gist.github.com",
    ]

    _SITES_ARCHIVES = [
        "web.archive.org",
        "archive.ph",
        "cachedview.com",
    ]

    _FILETYPES = ["pdf", "xlsx", "xls", "csv", "doc", "docx", "txt", "sql"]

    _KEYWORDS_FR = [
        "tel",
        "tél",
        "téléphone",
        "telephone",
        "portable",
        "mobile",
        "contact",
        "whatsapp",
        "signal",
        "telegram",
        "viber",
    ]

    _LEAK_TERMS = [
        "leak",
        "breach",
        "dump",
        "database",
        "fuite",
        "combo",
        "stealer",
    ]

    async def run(self, target: NumberMeta, http: HttpClient | None) -> list[Finding]:
        findings: list[Finding] = []
        variants = _variants(target)
        base_or = _quoted_or(variants)
        e164_q = f'"{target.e164}"'

        for site in self._SITES_SOCIAL:
            q = f"site:{site} {base_or}"
            findings.append(self._mk(
                title=f"Réseaux sociaux — {site}",
                detail=f"Présence du numéro sur {site}",
                severity=Severity.INFO,
                url=_google(q),
                confidence=0.6,
                extra={"site": site, "category": "social"},
            ))

        for site in self._SITES_FR:
            q = f"site:{site} {base_or}"
            findings.append(self._mk(
                title=f"Site FR — {site}",
                detail=f"Annuaire / plateforme française {site}",
                severity=Severity.INFO,
                url=_google(q),
                confidence=0.65,
                extra={"site": site, "category": "fr_directory"},
            ))

        for site in self._SITES_PASTES:
            q = f"site:{site} {e164_q}"
            findings.append(self._mk(
                title=f"Pastes — {site}",
                detail=f"Recherche de pastes contenant le numéro sur {site}",
                severity=Severity.MEDIUM,
                url=_google(q),
                confidence=0.7,
                extra={"site": site, "category": "paste"},
            ))

        for site in self._SITES_CODE:
            q = f"site:{site} {e164_q}"
            findings.append(self._mk(
                title=f"Code source — {site}",
                detail=f"Numéro exposé dans des dépôts publics {site}",
                severity=Severity.HIGH,
                url=_google(q),
                confidence=0.75,
                extra={"site": site, "category": "code"},
            ))

        for site in self._SITES_ARCHIVES:
            q = f"site:{site} {e164_q}"
            findings.append(self._mk(
                title=f"Archive — {site}",
                detail=f"Mentions archivées sur {site}",
                severity=Severity.LOW,
                url=_google(q),
                confidence=0.5,
                extra={"site": site, "category": "archive"},
            ))

        for ft in self._FILETYPES:
            q = f"filetype:{ft} {e164_q}"
            findings.append(self._mk(
                title=f"Document fuité — .{ft}",
                detail=f"Fichiers .{ft} publics contenant le numéro",
                severity=Severity.HIGH,
                url=_google(q),
                confidence=0.7,
                extra={"filetype": ft, "category": "filetype"},
            ))

        for kw in self._KEYWORDS_FR:
            q = f'"{kw}" {e164_q}'
            findings.append(self._mk(
                title=f"Mot-clé — {kw}",
                detail=f"Combinaisons mot-clé « {kw} » + numéro",
                severity=Severity.INFO,
                url=_google(q),
                confidence=0.55,
                extra={"keyword": kw, "category": "keyword"},
            ))

        leak_or = " OR ".join(f'"{t}"' for t in self._LEAK_TERMS)
        q = f"{e164_q} ({leak_or})"
        findings.append(self._mk(
            title="Fuites publiques (multi-termes)",
            detail="Croisement du numéro avec termes de leaks/breaches/stealers",
            severity=Severity.HIGH,
            url=_google(q),
            confidence=0.65,
            extra={"category": "leak"},
        ))

        for engine_name, engine_fn in (("Bing", _bing), ("DuckDuckGo", _duckduckgo)):
            findings.append(self._mk(
                title=f"Recherche libre — {engine_name}",
                detail=f"Variantes du numéro sur {engine_name}",
                severity=Severity.INFO,
                url=engine_fn(base_or),
                confidence=0.5,
                extra={"engine": engine_name, "category": "free"},
            ))

        findings.append(self._mk(
            title="Recherche libre — Google",
            detail="Toutes variantes du numéro, sans filtre site",
            severity=Severity.INFO,
            url=_google(base_or),
            confidence=0.55,
            extra={"engine": "Google", "category": "free"},
        ))

        return findings

    def _mk(
        self,
        title: str,
        detail: str,
        severity: Severity,
        url: str,
        confidence: float,
        extra: dict,
    ) -> Finding:
        extra = {**extra, "url": url}
        return Finding(
            module=self.name,
            title=title,
            detail=detail,
            severity=severity,
            source="generated",
            confidence=confidence,
            extra=extra,
        )
