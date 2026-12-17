"""Versões do Home Assistant (Core, OS, Supervisor) e avisos de segurança do Core.

As versões vêm da API do Supervisor (só leitura). Os avisos vêm da OSV (api.osv.dev), a mesma base de
vulnerabilidades já usada para as dependências: a consulta leva só o nome do pacote (``homeassistant``) e a
versão instalada. Os avisos da OSV para o Core são os do GitHub (GHSA) do repositório home-assistant/core.

Os alertas de alerts.home-assistant.io não entram: o próprio HA já os mostra em Configurações → Reparos (integração
"Home Assistant Alerts"), e consultá-los aqui só repetiria o aviso.
"""

from __future__ import annotations

import logging
from typing import Any

from ..models import ComponentType, Finding, Severity, en_text
from .base import ScanContext

_LOGGER = logging.getLogger(__name__)

COMPONENT = "homeassistant"
OSV_QUERY = "https://api.osv.dev/v1/query"
_SEVERITY = {"LOW": Severity.LOW, "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM,
             "HIGH": Severity.HIGH, "CRITICAL": Severity.CRITICAL}
_PARTS = (("/core/info", "core", "Home Assistant Core"),
          ("/os/info", "os", "Home Assistant OS"),
          ("/supervisor/info", "supervisor", "Supervisor"))


class HaVersionsScanner:
    name = "versoes_ha"

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        if ctx.partial or ctx.supervisor is None:
            return []
        ctx.set_progress("versões do Home Assistant")
        out: list[Finding] = []
        versions: dict[str, Any] = {}
        for path, key, label in _PARTS:
            try:
                info = await ctx.supervisor.get(path) or {}
            except Exception as err:  # noqa: BLE001 - sem HA OS (/os/info) ou Supervisor fora do ar: segue
                _LOGGER.info("Versões: %s indisponível (%s)", path, type(err).__name__)
                continue
            version, latest = info.get("version"), info.get("version_latest")
            if not version:
                continue
            versions[key] = version
            if info.get("update_available") and latest and latest != version:
                out.append(_update(key, label, str(version), str(latest)))
        labels = {"core": "Core", "os": "OS", "supervisor": "Supervisor"}
        ctx.register_component(ComponentType.SYSTEM, COMPONENT, nome="Home Assistant",
                               versao=" · ".join(f"{labels[k]} {v}" for k, v in versions.items()) or None)
        core = versions.get("core")
        if core and ctx.http is not None:
            try:
                data = await ctx.http.post_json(OSV_QUERY, {"package": {"name": "homeassistant", "ecosystem": "PyPI"},
                                                            "version": str(core)})
            except Exception as err:  # noqa: BLE001 - sem rede: a verificação de avisos fica para a próxima
                _LOGGER.warning("Avisos de segurança do Core não consultados: %s", type(err).__name__)
                out.append(_not_checked(str(core)))
            else:
                out += advisories(str(core), (data or {}).get("vulns") or [])
        return out


def _finding(rule: str, sev: Severity, pt: tuple[str, str, str], en: tuple[str, str, str], key: str,
             snippet: str | None = None, category: str = "atualizacao", **extra: Any) -> Finding:
    return Finding(
        component=COMPONENT, component_type=ComponentType.SYSTEM, category=category,
        rule_id=f"auditor.ha.{rule}", severity=sev, title=pt[0], explanation=pt[1], recommendation=pt[2],
        en=en_text(*en), snippet=snippet, source="supervisor" if category == "atualizacao" else "osv",
        extra={"fingerprint_key": key, "chave_estavel": True, **extra},
    )


def _update(key: str, label: str, version: str, latest: str) -> Finding:
    return _finding(
        f"atualizacao-{key}", Severity.LOW,
        (f"Atualização pendente do {label}",
         f"Instalado: {version}; disponível: {latest}. As atualizações trazem correções de segurança.",
         "Leia as notas da versão e atualize em Configurações → Sistema → Atualizações."),
        (f"{label} update available",
         f"Installed: {version}; available: {latest}. Updates bring security fixes.",
         "Read the release notes and update under Settings → System → Updates."),
        key, f"{version} → {latest}")


def _not_checked(version: str) -> Finding:
    return _finding(
        "avisos-nao-consultados", Severity.INFO,
        ("Avisos de segurança do Core não consultados",
         f"Não foi possível consultar a OSV para o Home Assistant Core {version} nesta varredura.",
         "Nenhuma ação: a consulta é feita de novo na próxima varredura."),
        ("Core security advisories not checked",
         f"The OSV database could not be queried for Home Assistant Core {version} in this scan.",
         "No action: the query runs again in the next scan."),
        "avisos", category="configuracao")


def _fixed(vuln: dict[str, Any]) -> str | None:
    fixed = [e["fixed"] for a in vuln.get("affected") or [] for r in a.get("ranges") or []
             for e in r.get("events") or [] if isinstance(e, dict) and e.get("fixed")]
    return fixed[-1] if fixed else None


def advisories(version: str, vulns: list[dict[str, Any]]) -> list[Finding]:
    """Um achado por aviso; GHSA primeiro, e o mesmo aviso com outro id (PYSEC, CVE) não se repete."""
    seen: set[str] = set()
    out: list[Finding] = []
    for v in sorted(vulns, key=lambda v: (not str(v.get("id", "")).startswith("GHSA-"), str(v.get("id", "")))):
        vid = str(v.get("id") or "")
        ids = {vid, *map(str, v.get("aliases") or [])}
        if not vid or ids & seen:
            continue
        seen |= ids
        cve = next((a for a in sorted(ids) if a.startswith("CVE-")), None)
        sev = _SEVERITY.get(str((v.get("database_specific") or {}).get("severity") or "").upper(), Severity.MEDIUM)
        summary = str(v.get("summary") or v.get("details") or vid).strip().splitlines()[0][:160]
        fixed = _fixed(v)
        label = vid + (f" / {cve}" if cve else "")
        url = (f"https://github.com/home-assistant/core/security/advisories/{vid}" if vid.startswith("GHSA-")
               else f"https://osv.dev/vulnerability/{vid}")
        fix_pt = f"corrigido na {fixed}" if fixed else "sem versão corrigida informada"
        fix_en = f"fixed in {fixed}" if fixed else "no fixed version listed"
        out.append(_finding(
            "vulnerabilidade-core", sev,
            (f"Home Assistant Core {version} tem vulnerabilidade conhecida: {summary}",
             f"Aviso {label} ({fix_pt}). Detalhes: {url}",
             f"Atualize o Home Assistant Core para a {fixed} ou mais nova." if fixed
             else "Leia o aviso e siga a recomendação do Home Assistant."),
            (f"Home Assistant Core {version} has a known vulnerability: {summary}",
             f"Advisory {label} ({fix_en}). Details: {url}",
             f"Update Home Assistant Core to {fixed} or newer." if fixed
             else "Read the advisory and follow Home Assistant's recommendation."),
            vid, label, category="cve", aviso=vid, corrigido_em=fixed, url=url))
    return out
