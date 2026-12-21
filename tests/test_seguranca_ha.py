"""Verificações do próprio Home Assistant: configuração, versões/avisos do Core e exposição dos add-ons."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.addons import AddonInfo
from auditor.models import Severity
from auditor.scanners.addon_exposure import evaluate
from auditor.scanners.ha_config import HaConfigScanner
from auditor.scanners.ha_versions import HaVersionsScanner, advisories

from .test_protecoes import _ctx


def _write(base: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return base


async def _config(tmp_path: Path, files: dict[str, str]):
    config = _write(tmp_path / "config", files)
    ctx = _ctx(tmp_path, config_dir=config)
    return await HaConfigScanner().scan(ctx), ctx


def _by_rule(findings):
    return {f.rule_id.removeprefix("auditor.ha."): f for f in findings}


async def test_http_and_login_settings(tmp_path):
    found, _ = await _config(tmp_path, {"configuration.yaml": """
homeassistant:
  auth_providers:
    - type: homeassistant
    - type: trusted_networks
      trusted_networks:
        - 192.168.1.0/24
        - 0.0.0.0/0
    - type: legacy_api_password
http:
  use_x_forwarded_for: true
  trusted_proxies:
    - 0.0.0.0/0
  cors_allowed_origins:
    - "*"
"""})
    r = _by_rule(found)
    assert r["proxy-confiavel-amplo"].severity == Severity.HIGH
    assert (r["proxy-confiavel-amplo"].file, r["proxy-confiavel-amplo"].line) == ("configuration.yaml", 13)
    assert r["redes-confiaveis-amplas"].severity == Severity.CRITICAL
    assert r["senha-api-legada"].severity == Severity.HIGH
    assert r["cors-qualquer-origem"].severity == Severity.MEDIUM
    # Sem login_attempts_threshold e com proxy reverso: o bloqueio de IP não funciona e o HA é acessado de fora.
    assert r["sem-bloqueio-ip"].severity == Severity.LOW


async def test_safe_settings_give_no_findings(tmp_path):
    found, _ = await _config(tmp_path, {"configuration.yaml": """
homeassistant:
  auth_providers:
    - type: homeassistant
    - type: trusted_networks
      trusted_networks: [192.168.1.0/24]
http:
  use_x_forwarded_for: true
  trusted_proxies: [172.30.33.0/24]
  ip_ban_enabled: true
  login_attempts_threshold: 5
mqtt_pass: !secret mqtt
shell_command:
  reiniciar: "systemctl restart algo"
"""})
    assert found == []


async def test_bypass_login_on_local_network(tmp_path):
    found, _ = await _config(tmp_path, {"configuration.yaml": """
homeassistant:
  auth_providers:
    - type: trusted_networks
      trusted_networks: [192.168.0.0/16]
      allow_bypass_login: true
http:
  login_attempts_threshold: 5
"""})
    assert [(f.rule_id, f.severity) for f in found] == [("auditor.ha.login-sem-tela", Severity.MEDIUM)]


async def test_plain_secrets_in_included_files_without_the_values(tmp_path):
    found, ctx = await _config(tmp_path, {
        "configuration.yaml": """
homeassistant:
  packages: !include_dir_named packages
automation: !include automations.yaml
google_assistant:
  service_account: !include SERVICE_ACCOUNT.json
notify:
  - platform: smtp
    password: !secret smtp
    username: eu
""",
        "automations.yaml": """
- alias: x
  action:
    - service: rest_command.y
      data:
        api_key: "{{ states('input_text.chave') }}"
        token: AbCdEf123456SegredoDoToken
""",
        "packages/camera.yaml": """
camera:
  - platform: generic
    password: SenhaDaCameraMuitoSecreta
    still_image_url: http://x
""",
        "secrets.yaml": "smtp: NaoDeveAparecerNunca\n",
        # Arquivo de credencial dedicado (Google Assistant): não é segredo fora do lugar.
        "SERVICE_ACCOUNT.json": '{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----x"}',
    })
    plain = sorted((f for f in found if f.rule_id == "auditor.ha.segredo-no-yaml"), key=lambda f: f.file)
    assert [(f.file, f.line, f.extra["chaves"]) for f in plain] == [
        ("automations.yaml", 7, ["token"]), ("packages/camera.yaml", 4, ["password"])]
    text = json.dumps([f.__dict__ for f in found], default=str)
    for secret in ("AbCdEf123456SegredoDoToken", "SenhaDaCameraMuitoSecreta", "NaoDeveAparecerNunca"):
        assert secret not in text
    assert ctx.masker.mask("x SenhaDaCameraMuitoSecreta y") == "x **** y"
    # Sem a seção http: o padrão do HA não bloqueia IP; sem sinal de acesso de fora, fica Informativo.
    (ban,) = [f for f in found if f.rule_id == "auditor.ha.sem-bloqueio-ip"]
    assert ban.severity == Severity.INFO and ban.file is None


async def test_include_outside_config_is_not_followed(tmp_path):
    _write(tmp_path, {"fora.yaml": "password: SenhaForaDoConfigQueNaoPodeSerLida\n"})
    found, _ = await _config(tmp_path, {"configuration.yaml": "x: !include ../fora.yaml\nhttp:\n  login_attempts_threshold: 5\n"})
    assert found == []


async def test_templated_commands(tmp_path):
    found, _ = await _config(tmp_path, {"configuration.yaml": """
http:
  login_attempts_threshold: 5
shell_command:
  tocar: "mpg123 {{ arquivo }}"
  fixo: "ls /config"
command_line:
  - sensor:
      name: Ping
      command: "ping -c1 {{ states('input_text.host') }}"
switch:
  - platform: command_line
    switches:
      luz:
        command_on: "curl http://{{ ip }}/on"
        command_off: "curl http://10.0.0.2/off"
"""})
    names = sorted(f.snippet for f in found if f.rule_id == "auditor.ha.comando-com-template")
    assert names == ["Ping (command)", "command_on", "tocar"]


async def test_config_is_skipped_in_partial_scans(tmp_path):
    config = _write(tmp_path / "config", {"configuration.yaml": "http:\n  cors_allowed_origins: ['*']\n"})
    ctx = _ctx(tmp_path, config_dir=config)
    ctx.only = frozenset({("integracao", "x")})
    assert await HaConfigScanner().scan(ctx) == []


class FakeSupervisor:
    def __init__(self, data):
        self.data = data

    async def get(self, path):
        if path not in self.data:
            raise RuntimeError("sem HA OS")
        return self.data[path]


class FakeHttp:
    def __init__(self, vulns):
        self.vulns, self.bodies = vulns, []

    async def post_json(self, url, body):
        self.bodies.append((url, body))
        return {"vulns": self.vulns}


_GHSA = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1", "PYSEC-2026-9"], "summary": "SSRF no mDNS",
         "database_specific": {"severity": "HIGH"},
         "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2026.12.3"}]}]}]}
_PYSEC = {"id": "PYSEC-2026-9", "aliases": ["GHSA-aaaa-bbbb-cccc"], "summary": "mesmo aviso"}


async def test_versions_updates_and_core_advisories(tmp_path):
    ctx = _ctx(tmp_path, supervisor=FakeSupervisor({
        "/core/info": {"version": "2026.12.2", "version_latest": "2026.12.3", "update_available": True},
        "/supervisor/info": {"version": "2026.12.0", "version_latest": "2026.12.0", "update_available": False},
    }))
    ctx.http = FakeHttp([_PYSEC, _GHSA])
    found = await HaVersionsScanner().scan(ctx)
    assert ctx.http.bodies == [("https://api.osv.dev/v1/query",
                                {"package": {"name": "homeassistant", "ecosystem": "PyPI"}, "version": "2026.12.2"})]
    r = {f.rule_id: f for f in found}
    assert r["auditor.ha.atualizacao-core"].severity == Severity.LOW
    vuln = r["auditor.ha.vulnerabilidade-core"]
    assert vuln.severity == Severity.HIGH and vuln.extra["corrigido_em"] == "2026.12.3"
    assert "GHSA-aaaa-bbbb-cccc / CVE-2026-1" in vuln.explanation
    assert ctx.components[("sistema", "homeassistant")]["versao"] == "Core 2026.12.2 · Supervisor 2026.12.0"
    assert len(found) == 2  # o PYSEC é o mesmo aviso; Supervisor em dia; sem /os/info


def test_advisory_without_severity_is_medium():
    (f,) = advisories("2026.1.0", [{"id": "PYSEC-2026-5", "summary": "x"}])
    assert f.severity == Severity.MEDIUM and f.extra["corrigido_em"] is None


def _addon(slug, network=None, options=None):
    return AddonInfo(slug=slug, name=slug, version="1", version_latest="1", repository="core",
                     info={"network": network or {}, "options": options or {}})


def test_addon_ports_and_weak_password():
    found = evaluate(_addon("core_mosquitto", {"1883/tcp": 1883, "1884/tcp": None, "8883/tcp": 8883},
                            {"logins": [{"username": "casa", "password": "123456"}]}))
    r = {f.rule_id.removeprefix("auditor.addon."): f for f in found}
    assert r["porta-sensivel"].severity == Severity.LOW and "1883/tcp" in r["porta-sensivel"].explanation
    assert r["portas-abertas"].snippet == "8883/tcp"
    assert r["senha-fraca"].severity == Severity.HIGH and r["senha-fraca"].snippet == "logins[0].password"
    assert "123456" not in json.dumps([f.__dict__ for f in found], default=str)


def test_weak_password_needs_an_open_port():
    assert evaluate(_addon("x_app", {"8080/tcp": None}, {"password": "admin"})) == []


def test_ssh_and_samba_options():
    ssh = evaluate(_addon("a0d7b954_ssh", {"22/tcp": 2222},
                          {"ssh": {"password": "Uma-Senha-Longa", "compatibility_mode": True,
                                   "allow_tcp_forwarding": True}}))
    assert {f.rule_id for f in ssh} >= {"auditor.addon.ssh-senha", "auditor.addon.ssh-compatibilidade",
                                       "auditor.addon.ssh-encaminhamento", "auditor.addon.porta-sensivel"}
    assert "22/tcp (no host: 2222)" in next(f for f in ssh if f.rule_id == "auditor.addon.porta-sensivel").explanation
    # SSH só pelo terminal web (porta 22 fechada): senha não pesa.
    assert evaluate(_addon("core_ssh", {"22/tcp": None}, {"password": "Uma-Senha-Longa"})) == []
    samba = evaluate(_addon("core_samba", {}, {"allow_hosts": ["10.0.0.0/8", "0.0.0.0/0"],
                                               "compatibility_mode": True}))
    assert sorted(f.rule_id for f in samba) == ["auditor.addon.samba-redes-amplas", "auditor.addon.samba-smb1"]


async def test_config_findings_go_through_the_engine_and_report(paths, storage, masker):
    from auditor.config import Options
    from auditor.report import render_html

    from .test_engine_web import _engine

    (paths.config_dir / "configuration.yaml").write_text(
        "http:\n  cors_allowed_origins: ['*']\nmqtt:\n  password: SenhaMqttEscritaNoYaml\n", encoding="utf-8")
    result = await _engine(paths, storage, masker, Options(), [HaConfigScanner()]).run()
    assert {f.rule_id for f in result.findings} == {"auditor.ha.cors-qualquer-origem", "auditor.ha.segredo-no-yaml",
                                                    "auditor.ha.sem-bloqueio-ip"}
    for lang in ("pt", "en"):
        html = render_html(result, status={}, history=[], csrf_token="t", lang=lang)
        assert "configuracao_ha" in html and "SenhaMqttEscritaNoYaml" not in html


def _http_store(stable, pending=None):
    return json.dumps({"version": 3, "minor_version": 2, "key": "http", "data": {
        "stable": {**stable, "created_at": "2026-12-01T00:00:00+00:00", "error": None, "error_message": None},
        "pending": pending, "yaml_migration_done": True}})


async def test_http_settings_from_the_ui_store(tmp_path):
    # HA 2026.12: o http: saiu do YAML e fica em .storage/http (ajustado pela interface). Em 21/12 o auditor dizia
    # "login_attempts_threshold não definido" com o bloqueio ligado e 5 tentativas na interface.
    base = {"configuration.yaml": "default_config:\n"}
    found, _ = await _config(tmp_path, {**base, ".storage/http": _http_store(
        {"server_port": 8123, "cors_allowed_origins": ["https://cast.home-assistant.io"], "ip_ban_enabled": True,
         "login_attempts_threshold": 5, "use_x_frame_options": True})})
    assert found == []


async def test_ui_store_wins_over_old_yaml_and_pending_is_used(tmp_path):
    found, _ = await _config(tmp_path, {
        "configuration.yaml": "http:\n  login_attempts_threshold: 5\n",  # ignorado pelo HA depois da migração
        ".storage/http": _http_store(
            {"ip_ban_enabled": True, "login_attempts_threshold": 5},
            pending={"ip_ban_enabled": True, "login_attempts_threshold": -1, "use_x_forwarded_for": True,
                     "trusted_proxies": ["0.0.0.0/0"], "created_at": "x", "error": None, "error_message": None}),
    })
    r = _by_rule(found)
    assert r["proxy-confiavel-amplo"].file == ".storage/http" and r["proxy-confiavel-amplo"].line is None
    assert "ilimitadas (login_attempts_threshold: -1)" in r["sem-bloqueio-ip"].explanation
    assert r["sem-bloqueio-ip"].severity == Severity.LOW  # proxy reverso: acesso de fora


async def test_failed_pending_falls_back_to_stable(tmp_path):
    found, _ = await _config(tmp_path, {"configuration.yaml": "default_config:\n", ".storage/http": _http_store(
        {"ip_ban_enabled": True, "login_attempts_threshold": 5},
        pending={"login_attempts_threshold": -1, "error": "bind", "error_message": "porta ocupada"})})
    assert found == []
