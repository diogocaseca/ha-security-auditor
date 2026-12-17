"""Usuários e tokens do Home Assistant (opção ``verificar_usuarios``, desligada por padrão).

Lê ``/config/.storage/auth`` e os arquivos dos módulos de verificação em duas etapas
(``auth_module.totp`` e ``auth_module.notify``). São os arquivos mais sensíveis da instalação, por isso:

 - só roda com a opção ligada; desligada, os arquivos nem são abertos;
 - a leitura copia uma lista fechada de campos (nome, dono, ativo, administrador; tipo, cliente e datas dos
   tokens) e descarta o resto na hora: o token, a chave de assinatura (``jwt_key``), o último IP, os nomes de
   login e os segredos do MFA nunca saem de ``_read_auth``/``_read_mfa``;
 - os ids internos servem só para juntar usuário e token e não vão para os achados;
 - nada é gravado além dos achados (nomes, datas e contagens).
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ..models import ComponentType, Finding, Severity, en_text
from .base import ScanContext

_LOGGER = logging.getLogger(__name__)

COMPONENT = "usuarios_ha"
MAX_BYTES = 5 * 1024 * 1024
ADMIN_GROUP = "system-admin"
LONG_LIVED = "long_lived_access_token"
TOKEN_STALE = timedelta(days=90)  # token de longa duração sem uso há mais que isso
TOKEN_GRACE = timedelta(days=30)  # token nunca usado, criado há mais que isso
USER_INACTIVE = timedelta(days=180)
MANY_ADMINS = 3


@dataclass(frozen=True)
class User:
    id: str
    name: str
    owner: bool
    active: bool
    admin: bool
    system: bool
    can_login: bool  # tem usuário e senha (credencial) para entrar pela tela de login


@dataclass(frozen=True)
class Token:
    user_id: str
    kind: str
    client: str
    created: datetime | None
    last_used: datetime | None


def _date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        d = datetime.fromisoformat(value)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _load(path: Path) -> dict[str, Any] | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    inner = data.get("data") if isinstance(data, dict) else None
    return inner if isinstance(inner, dict) else None


def _read_auth(storage: Path) -> tuple[list[User], list[Token]] | None:
    """Usuários e tokens, só com os campos da lista fechada. None = arquivo ausente ou em formato desconhecido."""
    data = _load(storage / "auth")
    if data is None or not isinstance(data.get("users"), list) or not isinstance(data.get("refresh_tokens"), list):
        return None
    with_login = {str(c.get("user_id")) for c in data.get("credentials") or [] if isinstance(c, dict)}
    users = [
        User(id=str(u.get("id")), name=str(u.get("name") or "(sem nome)"), owner=u.get("is_owner") is True,
             active=u.get("is_active") is True, admin=ADMIN_GROUP in (u.get("group_ids") or []),
             system=u.get("system_generated") is True, can_login=str(u.get("id")) in with_login)
        for u in data["users"] if isinstance(u, dict)
    ]
    tokens = [
        Token(user_id=str(t.get("user_id")), kind=str(t.get("token_type") or ""),
              client=str(t.get("client_name") or t.get("client_id") or ""),
              created=_date(t.get("created_at")), last_used=_date(t.get("last_used_at")))
        for t in data["refresh_tokens"] if isinstance(t, dict)
    ]
    return users, tokens


def _read_mfa(storage: Path) -> set[str]:
    """Ids dos usuários com algum módulo de MFA configurado. Os segredos não são copiados."""
    out: set[str] = set()
    for name in ("auth_module.totp", "auth_module.notify"):
        users = (_load(storage / name) or {}).get("users")
        if isinstance(users, dict):
            out |= {str(k) for k in users}
        elif isinstance(users, list):
            out |= {str(u.get("user_id")) for u in users if isinstance(u, dict)}
    return out


class HaUsersScanner:
    name = "usuarios_ha"

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        if ctx.partial or not ctx.options.users_scan:
            return []
        ctx.set_progress("usuários e tokens")
        storage = ctx.paths.config_dir / ".storage"
        auth = _read_auth(storage)
        if auth is None:
            _LOGGER.warning("Usuários e tokens: .storage/auth ausente ou em formato não reconhecido")
            return [_unknown()]
        users, tokens = auth
        found = evaluate(users, tokens, _read_mfa(storage), datetime.now(UTC))
        people = [u for u in users if not u.system]
        ctx.register_component(ComponentType.SYSTEM, COMPONENT, nome="Usuários e tokens",
                               nome_en="Users and tokens",
                               versao=f"{len(people)} usuários, {sum(t.kind == LONG_LIVED for t in tokens)} tokens",
                               versao_en=f"{len(people)} users, {sum(t.kind == LONG_LIVED for t in tokens)} tokens")
        return found


def _finding(rule: str, sev: Severity, pt: tuple[str, str, str], en: tuple[str, str, str], key: str,
             snippet: str | None = None) -> Finding:
    return Finding(
        component=COMPONENT, component_type=ComponentType.SYSTEM, category="usuarios",
        rule_id=f"auditor.ha.{rule}", severity=sev, title=pt[0], explanation=pt[1], recommendation=pt[2],
        en=en_text(*en), snippet=snippet, source="auditor", extra={"fingerprint_key": key, "chave_estavel": True},
    )


def _unknown() -> Finding:
    return _finding(
        "usuarios-nao-lidos", Severity.INFO,
        ("Usuários e tokens não verificados",
         ("O arquivo .storage/auth não foi encontrado ou está num formato que o auditor não reconhece (uma versão "
         "nova do Home Assistant pode ter mudado o formato). A verificação foi pulada."),
         "Nenhuma ação, a menos que continue assim depois de atualizar o auditor."),
        ("Users and tokens not checked",
         ("The .storage/auth file was not found or is in a format the auditor does not recognise (a new Home "
         "Assistant version may have changed it). The check was skipped."),
         "No action, unless it stays like this after updating the auditor."),
        "nao-lidos")


def _day(d: datetime | None) -> str:
    return d.date().isoformat() if d else "nunca"


def _day_en(d: datetime | None) -> str:
    return d.date().isoformat() if d else "never"


def evaluate(users: list[User], tokens: list[Token], mfa: set[str], now: datetime) -> list[Finding]:
    out: list[Finding] = []
    people = [u for u in users if not u.system]
    by_id = {u.id: u for u in users}

    admins = [u for u in people if u.active and u.admin]
    no_mfa = [u for u in admins if u.can_login and u.id not in mfa]
    if no_mfa:
        names = ", ".join(u.name + (" (dono)" if u.owner else "") for u in no_mfa)
        names_en = ", ".join(u.name + (" (owner)" if u.owner else "") for u in no_mfa)
        out.append(_finding(
            "admin-sem-mfa", Severity.MEDIUM,
            (f"{len(no_mfa)} administrador(es) sem verificação em duas etapas",
             (f"Sem MFA: {names}. Quem descobrir a senha de um administrador controla o HA inteiro, inclusive "
             "add-ons e backups."),
             "Em Perfil → Segurança, cada administrador pode ligar o app autenticador (TOTP)."),
            (f"{len(no_mfa)} administrator(s) without two-factor authentication",
             (f"Without MFA: {names_en}. Whoever finds out an administrator's password controls all of HA, "
             "including add-ons and backups."),
             "Under Profile → Security, each administrator can turn on the authenticator app (TOTP)."),
            "admin-sem-mfa", names))

    if len(admins) > MANY_ADMINS:
        names = ", ".join(u.name for u in admins)
        out.append(_finding(
            "muitos-admins", Severity.INFO,
            (f"{len(admins)} usuários com acesso de administrador",
             f"Administradores: {names}. Cada um pode instalar add-ons e mudar qualquer configuração.",
             "Deixe como administrador só quem precisa; os outros podem ser usuários comuns."),
            (f"{len(admins)} users with administrator access",
             f"Administrators: {names}. Each one can install add-ons and change any setting.",
             "Keep as administrators only those who need it; the others can be regular users."),
            "muitos-admins", names))

    long_lived = sorted((t for t in tokens if t.kind == LONG_LIVED and t.user_id in by_id),
                        key=lambda t: (by_id[t.user_id].name, t.client, t.created or now))
    for t in long_lived:
        owner = by_id[t.user_id]
        never = t.last_used is None and t.created is not None and now - t.created > TOKEN_GRACE
        stale = t.last_used is not None and now - t.last_used > TOKEN_STALE
        if not (never or stale):
            continue
        label = f"\"{t.client or '(sem nome)'}\" de {owner.name}"
        label_en = f"\"{t.client or '(no name)'}\" of {owner.name}"
        out.append(_finding(
            "token-sem-uso", Severity.LOW,
            (f"Token de longa duração {'nunca usado' if never else 'sem uso há meses'}: {label}",
             f"Criado em {_day(t.created)}, último uso: {_day(t.last_used)}. Tokens de longa duração valem por "
             "10 anos e dão o mesmo acesso do usuário"
             + (" (administrador)" if owner.admin else "") + ". Um token esquecido é um jeito comum de alguém "
             "manter acesso sem ser notado.",
             ("Se não reconhece ou não usa mais, apague em Perfil → Segurança → Tokens de acesso de longa duração "
             f"(entrando como {owner.name}).")),
            (f"Long-lived token {'never used' if never else 'unused for months'}: {label_en}",
             f"Created on {_day_en(t.created)}, last used: {_day_en(t.last_used)}. Long-lived tokens last 10 "
             "years and give the user's own access" + (" (administrator)" if owner.admin else "") + ". A "
             "forgotten token is a common way for someone to keep access unnoticed.",
             ("If you do not recognise it or no longer use it, delete it under Profile → Security → Long-lived "
             f"access tokens (logged in as {owner.name}).")),
            f"token:{owner.name}|{t.client}|{_day(t.created)}", label))

    if long_lived:
        lines = [f"{t.client or '(sem nome)'} — {by_id[t.user_id].name} — criado {_day(t.created)}, "
                 f"último uso {_day(t.last_used)}" for t in long_lived]
        lines_en = [f"{t.client or '(no name)'} — {by_id[t.user_id].name} — created {_day_en(t.created)}, "
                    f"last used {_day_en(t.last_used)}" for t in long_lived]
        out.append(_finding(
            "tokens-longa-duracao", Severity.INFO,
            (f"{len(long_lived)} token(s) de longa duração",
             "Encontrados (cliente — usuário — datas): " + "; ".join(lines) + ". Confira se reconhece cada um.",
             "Apague os que não reconhecer em Perfil → Segurança, entrando como o dono do token."),
            (f"{len(long_lived)} long-lived token(s)",
             "Found (client — user — dates): " + "; ".join(lines_en) + ". Check that you recognise each one.",
             "Delete the ones you do not recognise under Profile → Security, logged in as the token's owner."),
            "tokens", f"{len(long_lived)} tokens"))

    for u in people:
        if not (u.active and u.can_login):
            continue
        # Login pela tela (token "normal") ou uso de token de longa duração (usuário de automação, ex.: Node-RED).
        used = [t.last_used for t in tokens if t.user_id == u.id and t.kind in ("normal", LONG_LIVED) and t.last_used]
        last = max(used) if used else None
        if last is not None and now - last <= USER_INACTIVE:
            continue
        when = f"último acesso em {_day(last)}" if last else "sem acesso registrado"
        when_en = f"last access on {_day_en(last)}" if last else "no recorded access"
        out.append(_finding(
            "usuario-inativo", Severity.LOW,
            (f"Usuário ativo sem acesso há mais de 6 meses: {u.name}",
             f"{u.name} ({when}) continua podendo entrar"
             + (" e é administrador" if u.admin else "") + ". Contas esquecidas costumam ter senha antiga.",
             "Se a conta não é mais usada, desative-a em Configurações → Pessoas → Usuários."),
            (f"Active user with no access for over 6 months: {u.name}",
             f"{u.name} ({when_en}) can still log in" + (" and is an administrator" if u.admin else "")
             + ". Forgotten accounts tend to have old passwords.",
             "If the account is no longer used, deactivate it under Settings → People → Users."),
            f"inativo:{u.name}", u.name))
    return out
