"""Usuários e tokens (opção verificar_usuarios): achados certos e vazamento zero dos segredos."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta

from auditor.config import Options
from auditor.models import Severity
from auditor.report import render_html
from auditor.scanners import ha_users
from auditor.scanners.ha_users import HaUsersScanner

from .test_engine_web import _engine

NOW = datetime.now(UTC)
SECRETS = (
    "TokenNormalDoDonoMuitoSecreto0001", "JwtKeyDoDonoMuitoSecreta0002", "TokenLongoNodeRedSecreto0003",
    "JwtKeyNodeRedMuitoSecreta0004", "TokenEsquecidoMuitoSecreto0005", "JwtKeyEsquecidoSecreta0006",
    "SegredoTotpDaMariaBASE32XYZ", "203.0.113.77", "login_do_diogo", "HashDaSenhaMuitoSecreta",
)


def _iso(days_ago: float | None) -> str | None:
    return None if days_ago is None else (NOW - timedelta(days=days_ago)).isoformat()


def _token(tid, user, kind, client, created, used, token, jwt):
    return {"id": tid, "user_id": user, "client_id": None, "client_name": client, "client_icon": None,
            "token_type": kind, "created_at": _iso(created), "access_token_expiration": 1800.0, "token": token,
            "jwt_key": jwt, "last_used_at": _iso(used), "last_used_ip": "203.0.113.77", "credential_id": None,
            "version": "2026.12.2"}


def _write_storage(config):
    storage = config / ".storage"
    storage.mkdir(parents=True, exist_ok=True)
    auth = {"version": 1, "minor_version": 1, "key": "auth", "data": {
        "users": [
            {"id": "u-dono", "group_ids": ["system-admin"], "is_owner": True, "is_active": True, "name": "Diogo",
             "system_generated": False, "local_only": False},
            {"id": "u-maria", "group_ids": ["system-admin"], "is_owner": False, "is_active": True, "name": "Maria",
             "system_generated": False, "local_only": False},
            {"id": "u-antigo", "group_ids": ["system-users"], "is_owner": False, "is_active": True,
             "name": "Visita", "system_generated": False, "local_only": False},
            {"id": "u-super", "group_ids": ["system-admin"], "is_owner": False, "is_active": True,
             "name": "Supervisor", "system_generated": True, "local_only": False},
        ],
        "groups": [],
        "credentials": [
            {"id": "c1", "user_id": "u-dono", "auth_provider_type": "homeassistant", "auth_provider_id": None,
             "data": {"username": "login_do_diogo", "password": "HashDaSenhaMuitoSecreta"}},
            {"id": "c2", "user_id": "u-maria", "auth_provider_type": "homeassistant", "auth_provider_id": None,
             "data": {"username": "maria"}},
            {"id": "c3", "user_id": "u-antigo", "auth_provider_type": "homeassistant", "auth_provider_id": None,
             "data": {"username": "visita"}},
        ],
        "refresh_tokens": [
            _token("t1", "u-dono", "normal", None, 10, 0.1, SECRETS[0], SECRETS[1]),
            _token("t2", "u-dono", "long_lived_access_token", "Node-RED", 400, 0.5, SECRETS[2], SECRETS[3]),
            _token("t3", "u-dono", "long_lived_access_token", "teste antigo", 200, None, SECRETS[4], SECRETS[5]),
            _token("t4", "u-maria", "normal", None, 30, 2, "x" * 40, "y" * 40),
            _token("t5", "u-antigo", "normal", None, 400, 300, "z" * 40, "w" * 40),
            _token("t6", "u-super", "system", None, 400, 0.1, "s" * 40, "k" * 40),
        ],
    }}
    (storage / "auth").write_text(json.dumps(auth), encoding="utf-8")
    (storage / "auth_module.totp").write_text(json.dumps(
        {"version": 1, "key": "auth_module.totp", "data": {"users": {"u-maria": SECRETS[6]}}}), encoding="utf-8")


async def test_findings_and_zero_leak(paths, storage, masker, caplog):
    _write_storage(paths.config_dir)
    caplog.set_level(logging.DEBUG)
    result = await _engine(paths, storage, masker, Options(users_scan=True), [HaUsersScanner()]).run()
    r = {}
    for f in result.findings:
        r.setdefault(f.rule_id.removeprefix("auditor.ha."), []).append(f)
    (mfa,) = r["admin-sem-mfa"]
    assert mfa.severity == Severity.MEDIUM and mfa.snippet == "Diogo (dono)"  # Maria tem TOTP; Supervisor é do sistema
    (stale,) = r["token-sem-uso"]
    assert stale.severity == Severity.LOW and "teste antigo" in stale.title and "nunca usado" in stale.title
    (inventory,) = r["tokens-longa-duracao"]
    assert "Node-RED" in inventory.explanation and inventory.severity == Severity.INFO
    (inactive,) = r["usuario-inativo"]
    assert inactive.snippet == "Visita"
    assert "muitos-admins" not in r
    comp = {c.name: c for c in result.components}["usuarios_ha"]
    assert comp.metadata["versao"] == "3 usuários, 2 tokens"

    saved = (paths.reports_dir / f"{result.scan_id}.json").read_text(encoding="utf-8")
    html = render_html(result, status={}, history=[], csrf_token="t", lang="pt") + render_html(
        result, status={}, history=[], csrf_token="t", lang="en")
    everything = saved + html + caplog.text + json.dumps([f.__dict__ for f in result.findings], default=str)
    for secret in (*SECRETS, "u-dono", "u-maria", "t3"):
        assert secret not in everything, secret


async def test_off_by_default_and_file_not_opened(paths, storage, masker, monkeypatch):
    _write_storage(paths.config_dir)

    def boom(*_a, **_k):
        raise AssertionError("o .storage/auth não deveria ser aberto")

    monkeypatch.setattr(ha_users, "_load", boom)
    result = await _engine(paths, storage, masker, Options(), [HaUsersScanner()]).run()
    assert not any(f.component == "usuarios_ha" for f in result.findings)


async def test_unknown_format_is_skipped_with_a_note(paths, storage, masker):
    (paths.config_dir / ".storage").mkdir()
    (paths.config_dir / ".storage" / "auth").write_text('{"data": {"pessoas": []}}', encoding="utf-8")
    result = await _engine(paths, storage, masker, Options(users_scan=True), [HaUsersScanner()]).run()
    assert [f.rule_id for f in result.findings] == ["auditor.ha.usuarios-nao-lidos"]


def test_many_admins_and_recent_tokens():
    users = [ha_users.User(id=str(i), name=f"Admin {i}", owner=i == 0, active=True, admin=True, system=False,
                           can_login=True) for i in range(4)]
    tokens = [ha_users.Token(user_id=str(i), kind="normal", client="", created=NOW, last_used=NOW) for i in range(4)]
    found = ha_users.evaluate(users, tokens, mfa={str(i) for i in range(4)}, now=NOW)
    assert [f.rule_id for f in found] == ["auditor.ha.muitos-admins"]
