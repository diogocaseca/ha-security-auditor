"""Arquivos sensíveis em /config/www, a pasta que o Home Assistant publica em /local/ sem pedir login.

Qualquer pessoa que alcance o HA baixa o que estiver ali, sem token. Este scanner olha só o nome e o tipo
de cada arquivo (nunca o conteúdo): uma cópia do secrets.yaml, uma chave privada, um banco de dados, um
backup ou um log não deveriam estar ali. O caminho entra no relatório; o conteúdo, não.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from ..inventory import Inventory
from ..models import Finding, Severity, en_text
from .base import ScanContext

# Limite por componente: uma pasta de fotos ou logs não pode virar centenas de achados.
MAX_PER_COMPONENT = 30
_SKIP_DIRS = frozenset({"node_modules", "__pycache__"})

_KEY_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})
_KEY_SUFFIXES = (".key", ".p12", ".pfx", ".ppk", ".jks", ".keystore")
_DB_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".db-journal")
_ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.xz", ".zip", ".7z", ".rar")
_COPY_SUFFIXES = (".bak", ".backup", ".old", ".orig", ".swp", "~")
_HA_CONFIG = frozenset({"configuration.yaml", "automations.yaml", "scripts.yaml", "scenes.yaml",
                        "known_devices.yaml", "ui-lovelace.yaml", "customize.yaml", "groups.yaml"})

# regra -> (nível, título, explicação, título em inglês, explicação em inglês)
_RULES: dict[str, tuple[Severity, str, str, str, str]] = {
    "segredos": (
        Severity.CRITICAL, "Arquivo de segredos publicado em /local",
        "Um arquivo de segredos (secrets.yaml ou .env) está na pasta www, que o Home Assistant publica sem login.",
        "Secrets file published under /local",
        "A secrets file (secrets.yaml or .env) is in the www folder, which Home Assistant publishes without login."),
    "chave-privada": (
        Severity.CRITICAL, "Possível chave privada publicada em /local",
        ("Um arquivo com nome ou tipo de chave privada (SSH, TLS, certificado com chave) está na pasta www, que o "
        "Home Assistant publica sem login."),
        "Possible private key published under /local",
        ("A file named or typed like a private key (SSH, TLS, certificate with key) is in the www folder, which "
        "Home Assistant publishes without login.")),
    "storage-ha": (
        Severity.CRITICAL, "Dados internos do Home Assistant publicados em /local",
        ("Arquivos de .storage (usuários, tokens de acesso, credenciais das integrações) estão dentro da pasta www, "
        "que o Home Assistant publica sem login."),
        "Home Assistant internal data published under /local",
        ("Files from .storage (users, access tokens, integration credentials) are inside the www folder, which Home "
        "Assistant publishes without login.")),
    "git": (
        Severity.HIGH, "Repositório git publicado em /local",
        ("Uma pasta .git está dentro de www. Pelo histórico dá para baixar versões antigas de cada arquivo, "
        "inclusive segredos que já foram apagados."),
        "Git repository published under /local",
        ("A .git folder is inside www. Its history lets anyone download old versions of every file, including "
        "secrets that were already deleted.")),
    "banco": (
        Severity.HIGH, "Banco de dados publicado em /local",
        ("Um banco de dados (SQLite) está na pasta www, que o Home Assistant publica sem login. O do Home "
        "Assistant guarda o histórico de estados e eventos da casa."),
        "Database published under /local",
        ("A database (SQLite) is in the www folder, which Home Assistant publishes without login. Home Assistant's "
        "own database holds the house's state and event history.")),
    "backup": (
        Severity.HIGH, "Arquivo compactado publicado em /local",
        ("Um arquivo compactado (tar, zip, 7z) está na pasta www, que o Home Assistant publica sem login. Se for "
        "um backup, traz a configuração inteira, com senhas e tokens."),
        "Archive published under /local",
        ("An archive (tar, zip, 7z) is in the www folder, which Home Assistant publishes without login. If it is a "
        "backup, it carries the whole configuration, with passwords and tokens.")),
    "config-ha": (
        Severity.HIGH, "Configuração do Home Assistant publicada em /local",
        ("Uma cópia de arquivo de configuração do Home Assistant está na pasta www, que é publicada sem login. "
        "Ela pode ter senhas, endereços e a estrutura da casa."),
        "Home Assistant configuration published under /local",
        ("A copy of a Home Assistant configuration file is in the www folder, which is published without login. It "
        "can hold passwords, addresses and the layout of the house.")),
    "log": (
        Severity.MEDIUM, "Log publicado em /local",
        ("Um arquivo de log está na pasta www, que o Home Assistant publica sem login. Logs costumam trazer "
        "endereços, nomes de aparelhos e, às vezes, tokens."),
        "Log published under /local",
        ("A log file is in the www folder, which Home Assistant publishes without login. Logs often carry "
        "addresses, device names and sometimes tokens.")),
    "copia": (
        Severity.MEDIUM, "Cópia de arquivo publicada em /local",
        ("Uma cópia de arquivo (.bak, .old, .orig) está na pasta www, que o Home Assistant publica sem login. "
        "Cópias esquecidas costumam ser de configuração."),
        "File copy published under /local",
        ("A file copy (.bak, .old, .orig) is in the www folder, which Home Assistant publishes without login. "
        "Forgotten copies are often configuration files.")),
    "yaml": (
        Severity.LOW, "Arquivo YAML publicado em /local",
        ("Um arquivo YAML está na pasta www, que o Home Assistant publica sem login. Cards quase nunca trazem "
        "YAML; pode ser um pedaço da configuração."),
        "YAML file published under /local",
        ("A YAML file is in the www folder, which Home Assistant publishes without login. Cards almost never ship "
        "YAML; it may be part of the configuration.")),
}
_RECOMMEND = (("Tire o arquivo da pasta www (ou mova para fora de /config/www). Se for uma credencial, troque-a: "
              "qualquer pessoa com acesso ao endereço do Home Assistant pode já ter baixado."),
              ("Move the file out of the www folder (outside /config/www). If it is a credential, rotate it: anyone "
              "who can reach the Home Assistant address may already have downloaded it."))


def classify(name: str) -> str | None:
    """Regra do arquivo pelo nome (nunca pelo conteúdo); None se não for sensível."""
    low = name.lower()
    if low in ("secrets.yaml", "secrets.yml", ".env") or low.endswith(".env") or (
            low.startswith("secrets") and low.endswith((".yaml", ".yml"))):
        return "segredos"
    # .pem de certificado (cert.pem, fullchain.pem) é público; o resto pode ser a chave (privkey.pem, key.pem).
    if low in _KEY_NAMES or low.endswith(_KEY_SUFFIXES) or (
            low.endswith(".pem") and "cert" not in low and "chain" not in low):
        return "chave-privada"
    if low.endswith(_DB_SUFFIXES):
        return "banco"
    if low.endswith(_ARCHIVE_SUFFIXES):
        return "backup"
    if low in _HA_CONFIG:
        return "config-ha"
    if low.endswith(".log") or ".log." in low:
        return "log"
    if low.endswith(_COPY_SUFFIXES):
        return "copia"
    if low.endswith((".yaml", ".yml")):
        return "yaml"
    return None


def _finding(comp_name: str, comp_type: str, rel: str, rule: str) -> Finding:
    sev, title, why, title_en, why_en = _RULES[rule]
    url = "/local/" + rel.removeprefix("www/")
    return Finding(
        component=comp_name, component_type=comp_type, category="exposicao_publica",
        rule_id=f"auditor.www.{rule}", severity=sev, title=title,
        explanation=f"{why} Endereço: {url}.", recommendation=_RECOMMEND[0],
        en=en_text(title_en, f"{why_en} Address: {url}.", _RECOMMEND[1]),
        file=rel, source="auditor",
    )


def scan_www(inv: Inventory, official: frozenset[str] | set[str] = frozenset()) -> list[Finding]:
    """``official``: arquivos iguais aos de uma release publicada (do autor, não da instalação); ficam de fora."""
    www = inv.config_dir / "www"
    if not www.is_dir() or www.is_symlink():
        return []
    findings: list[Finding] = []
    per_comp: dict[str, int] = {}

    def add(path: Path, rule: str) -> None:
        comp = inv.owner_of(path)
        if comp is None:  # varredura parcial ou componente ignorado: não é deste relatório
            return
        if inv.rel(path) in official:
            return
        n = per_comp.get(comp.name, 0)
        if n < MAX_PER_COMPONENT:
            findings.append(_finding(comp.name, comp.component_type, inv.rel(path), rule))
        per_comp[comp.name] = n + 1

    for dirpath, dirnames, filenames in os.walk(www, followlinks=False):
        base = Path(dirpath)
        keep = []
        for d in sorted(dirnames):
            p = base / d
            if p.is_symlink() or d in _SKIP_DIRS:
                continue
            if d == ".git":
                add(p, "git")  # o histórico inteiro fica exposto; não precisa descer
                continue
            if d == ".storage":
                add(p, "storage-ha")
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            p = base / name
            if p.is_symlink():
                continue
            rule = classify(name)
            if rule is not None:
                add(p, rule)
    return findings


class PublicFilesScanner:
    name = "arquivos_publicos"

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        inv: Inventory = ctx.inventory()
        return await asyncio.to_thread(scan_www, inv, frozenset(ctx.official_files))
