"""Configuração do próprio Home Assistant: configuration.yaml e o que ele inclui.

Lê só arquivos dentro de /config (montado somente leitura), seguindo ``!include`` e ``!include_dir_*``.
Nunca guarda nem mostra valores: um segredo escrito direto no YAML aparece como arquivo, linha e nome da chave.

Verifica:
 - ``http:``: ``trusted_proxies`` aberto, CORS liberado para qualquer origem, bloqueio de IP desligado;
 - login: provedor ``trusted_networks`` com redes amplas ou sem tela de login, e o antigo ``legacy_api_password``;
 - senha, token ou chave escritos direto no YAML (fora do ``secrets.yaml``);
 - ``shell_command`` e ``command_line`` com template no comando (injeção de comando).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..models import ComponentType, Finding, Severity, en_text
from .base import ScanContext

_LOGGER = logging.getLogger(__name__)

COMPONENT = "configuracao_ha"
MAX_FILES = 500
MAX_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 12

# Chaves que guardam segredo. Comparadas com o nome inteiro (ou o fim, depois de "_").
_SECRET_KEY = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|passphrase|api_?key|apikey|token|access_token|refresh_token|secret|"
    r"client_secret|private_key|auth_key|encryption_key|bearer)$", re.IGNORECASE)
_PLACEHOLDERS = frozenset({"", "none", "null", "changeme", "your_password", "your_api_key", "xxx", "***"})
_COMMAND_KEYS = ("command", "command_on", "command_off", "command_state", "command_open", "command_close",
                 "command_stop")


@dataclass(frozen=True)
class Val:
    """Valor escalar do YAML com a origem (arquivo relativo a /config e linha)."""

    value: Any
    file: str
    line: int | None  # None: veio de um arquivo JSON (.storage/http), sem linha
    tag: str | None = None  # "!secret", "!env_var"... (None para valores comuns)

    @property
    def text(self) -> str:
        return "" if self.value is None else str(self.value)


class _Composer(yaml.SafeLoader):
    """Só compõe a árvore de nós (não constrói objetos): tags do HA ficam nos nós, sem executar nada."""


def _scalar(node: yaml.ScalarNode, rel: str) -> Val:
    tag = node.tag if node.tag.startswith("!") else None
    value: Any = node.value
    # Só true/false viram bool; o resto fica como texto (sem construir objetos do YAML).
    if node.tag == "tag:yaml.org,2002:bool":
        value = str(node.value).lower() in ("true", "yes", "on", "y")
    elif node.tag == "tag:yaml.org,2002:null":
        value = None
    return Val(value, rel, node.start_mark.line + 1, tag)


class _Reader:
    """Lê o YAML do HA seguindo os includes, sem sair de /config."""

    def __init__(self, config_dir: Path) -> None:
        self.root = config_dir.resolve()
        self.files: list[str] = []

    def _inside(self, path: Path) -> Path | None:
        try:
            real = path.resolve()
        except OSError:
            return None
        return real if real.is_relative_to(self.root) else None

    def load(self, path: Path, depth: int = 0) -> Any:
        real = self._inside(path)
        if real is None or not real.is_file() or depth > MAX_DEPTH or len(self.files) >= MAX_FILES:
            return None
        rel = real.relative_to(self.root).as_posix()
        if rel == "secrets.yaml":
            return None  # os valores ficam só no mascaramento (masking.py)
        try:
            if real.stat().st_size > MAX_BYTES:
                return None
            text = real.read_text(encoding="utf-8", errors="replace")
            node = yaml.compose(text, Loader=_Composer)
        except (OSError, yaml.YAMLError) as err:
            _LOGGER.info("Configuração: %s não foi lido (%s)", rel, type(err).__name__)
            return None
        self.files.append(rel)
        return self._walk(node, real.parent, rel, depth) if node is not None else None

    def _yaml_files(self, folder: Path) -> list[Path]:
        real = self._inside(folder)
        if real is None or not real.is_dir():
            return []
        return sorted(p for p in real.rglob("*.yaml") if not any(part.startswith(".") for part in p.parts))

    def _walk(self, node: yaml.Node, base: Path, rel: str, depth: int) -> Any:
        if isinstance(node, yaml.ScalarNode):
            tag = node.tag
            if tag == "!include":
                return self.load(base / node.value, depth + 1)
            if tag.startswith("!include_dir_"):
                files = self._yaml_files(base / node.value)
                loaded = [(p, self.load(p, depth + 1)) for p in files]
                if tag == "!include_dir_named":
                    return {p.stem: v for p, v in loaded}
                if tag == "!include_dir_merge_named":
                    out: dict[str, Any] = {}
                    for _, v in loaded:
                        if isinstance(v, dict):
                            out.update(v)
                    return out
                if tag == "!include_dir_merge_list":
                    return [x for _, v in loaded if isinstance(v, list) for x in v]
                return [v for _, v in loaded]  # !include_dir_list
            return _scalar(node, rel)
        if isinstance(node, yaml.SequenceNode):
            return [self._walk(n, base, rel, depth) for n in node.value]
        if isinstance(node, yaml.MappingNode):
            out = {}
            for k, v in node.value:
                key = k.value if isinstance(k, yaml.ScalarNode) else None
                if key is not None:
                    out[str(key)] = self._walk(v, base, rel, depth)
            return out
        return None


def _get(tree: Any, *keys: str) -> Any:
    for k in keys:
        if not isinstance(tree, dict):
            return None
        tree = tree.get(k)
    return tree


def _items(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _truthy(v: Any) -> bool:
    return isinstance(v, Val) and (v.value is True or str(v.value).lower() in ("true", "yes", "on"))


def _network(v: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if not isinstance(v, Val):
        return None
    try:
        return ipaddress.ip_network(str(v.value).strip(), strict=False)
    except ValueError:
        return None


def _is_public(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return not (net.is_private or net.is_loopback or net.is_link_local
                or (net.version == 4 and net.subnet_of(ipaddress.ip_network("100.64.0.0/10"))))


def _sections(tree: dict[str, Any], key: str) -> list[Any]:
    """Seção de topo e as mesmas seções dentro dos pacotes (``homeassistant: packages:``)."""
    out = [tree.get(key)] if key in tree else []
    packages = _get(tree, "homeassistant", "packages")
    if isinstance(packages, dict):
        out += [p.get(key) for p in packages.values() if isinstance(p, dict) and key in p]
    return [s for s in out if s is not None]


class HaConfigScanner:
    name = "configuracao_ha"

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        if ctx.partial:
            return []  # nada aqui depende de um componente instalado; vem da última completa
        ctx.set_progress("configuração do Home Assistant")
        reader = _Reader(ctx.paths.config_dir)
        tree = reader.load(ctx.paths.config_dir / "configuration.yaml")
        if not isinstance(tree, dict):
            return []
        ctx.register_component(ComponentType.SYSTEM, COMPONENT, nome="Configuração do Home Assistant",
                               nome_en="Home Assistant configuration", arquivos=len(reader.files))
        found = check(tree, http_store(ctx.paths.config_dir))
        # Um segredo achado no YAML entra no mascaramento: se aparecer em outro lugar do relatório, sai mascarado.
        ctx.masker.add_known(*_plain_secret_values(tree))
        return found


def _finding(rule: str, sev: Severity, pt: tuple[str, str, str], en: tuple[str, str, str], where: Val | None,
             key: str, snippet: str | None = None, **extra: Any) -> Finding:
    return Finding(
        component=COMPONENT, component_type=ComponentType.SYSTEM, category="configuracao_ha",
        rule_id=f"auditor.ha.{rule}", severity=sev, title=pt[0], explanation=pt[1], recommendation=pt[2],
        en=en_text(*en), file=where.file if where else None, line=where.line if where else None,
        snippet=snippet, source="auditor", extra={"fingerprint_key": key, "chave_estavel": True, **extra},
    )


def _as_vals(value: Any, rel: str) -> Any:
    if isinstance(value, dict):
        return {str(k): _as_vals(v, rel) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_vals(v, rel) for v in value]
    return Val(value, rel, None)


def http_store(config_dir: Path) -> dict[str, Any] | None:
    """Configuração HTTP salva pela interface (HA 2026.12+), em ``.storage/http``; None se não houver.

    O arquivo guarda ``stable`` (a que funcionou) e ``pending`` (a que o usuário quer testar no próximo início).
    O HA usa ``pending`` quando existe e não falhou; senão, ``stable``. Depois que o HA migra o ``http:`` do YAML
    para cá (``yaml_migration_done``), o YAML é ignorado.
    """
    path = config_dir / ".storage" / "http"
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8")).get("data")
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(data, dict):
        return None
    pending, stable = data.get("pending"), data.get("stable")
    active = pending if isinstance(pending, dict) and not pending.get("error") else stable
    if not isinstance(active, dict):
        return None
    return _as_vals({k: v for k, v in active.items() if k not in ("created_at", "error", "error_message")},
                    ".storage/http")


def check(tree: dict[str, Any], stored_http: dict[str, Any] | None = None) -> list[Finding]:
    out: list[Finding] = []
    # HA 2026.12+: o http: vem da interface (.storage/http), e o do YAML é ignorado. Antes, do YAML; sem http:, o
    # HA usa os padrões, e o padrão de login_attempts_threshold (-1) não bloqueia ninguém.
    for http in [stored_http] if stored_http is not None else (_sections(tree, "http") or [{}]):
        if isinstance(http, dict):
            out += _check_http(http)
    providers = _get(tree, "homeassistant", "auth_providers")
    for p in _items(providers):
        if isinstance(p, dict):
            out += _check_provider(p)
    out += _check_plain_secrets(tree)
    out += _check_commands(tree)
    return out


def _check_http(http: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    forwarded = _truthy(http.get("use_x_forwarded_for"))
    exposed = forwarded or isinstance(http.get("ssl_certificate"), Val)
    wide = [(v, n) for v in _items(http.get("trusted_proxies")) if (n := _network(v)) is not None
            and (n.prefixlen == 0 or _is_public(n))]
    if forwarded and wide:
        v, n = wide[0]
        anyone = n.prefixlen == 0
        out.append(_finding(
            "proxy-confiavel-amplo", Severity.HIGH if anyone else Severity.MEDIUM,
            ("Proxy confiável aberto demais (trusted_proxies)",
             f"Com use_x_forwarded_for ligado, o HA aceita o IP de origem informado por quem estiver em {n}. "
             + ("Isso inclui qualquer endereço: um atacante pode fingir ser outro IP, por exemplo da rede local, "
                "e escapar do bloqueio de IP ou entrar por trusted_networks."
                if anyone else "É uma faixa pública: alguém nela pode fingir ser outro IP."),
             ("Liste em trusted_proxies só o endereço do seu proxy reverso (por exemplo, 172.30.33.0/24 para o "
             "add-on do NGINX).")),
            ("Trusted proxy too open (trusted_proxies)",
             f"With use_x_forwarded_for on, HA accepts the client IP reported by anyone in {n}. "
             + ("That includes any address: an attacker can pretend to be another IP, for example from the local "
                "network, and get around IP banning or log in through trusted_networks."
                if anyone else "It is a public range: someone in it can pretend to be another IP."),
             ("List in trusted_proxies only your reverse proxy's address (for example, 172.30.33.0/24 for the "
             "NGINX add-on).")),
            v, "trusted_proxies", f"trusted_proxies: {n}"))
    origins = [v for v in _items(http.get("cors_allowed_origins")) if isinstance(v, Val) and v.text.strip() == "*"]
    if origins:
        out.append(_finding(
            "cors-qualquer-origem", Severity.MEDIUM,
            ("API liberada para qualquer site (CORS \"*\")",
             ("cors_allowed_origins com \"*\" deixa páginas de qualquer site chamarem a API do HA pelo navegador de "
             "quem estiver logado com um token."),
             "Liste só as origens que precisam da API, com o endereço completo (https://…)."),
            ("API open to any website (CORS \"*\")",
             ("cors_allowed_origins with \"*\" lets pages from any website call the HA API through the browser of "
             "someone who holds a token."),
             "List only the origins that need the API, with the full address (https://…)."),
            origins[0], "cors", "cors_allowed_origins: \"*\""))
    ban = http.get("ip_ban_enabled")
    threshold = http.get("login_attempts_threshold")
    ban_off = isinstance(ban, Val) and not _truthy(ban)
    no_limit = threshold is None or (isinstance(threshold, Val) and str(threshold.value).strip() in ("-1", "0"))
    if ban_off or no_limit:
        unlimited = isinstance(threshold, Val)
        what = ("ip_ban_enabled: false" if ban_off else "tentativas de login ilimitadas (login_attempts_threshold: "
                f"{threshold.text})" if unlimited else "login_attempts_threshold não definido")
        what_en = ("ip_ban_enabled: false" if ban_off else "unlimited login attempts (login_attempts_threshold: "
                   f"{threshold.text})" if unlimited else "login_attempts_threshold not set")
        out.append(_finding(
            "sem-bloqueio-ip", Severity.LOW if exposed else Severity.INFO,
            ("Sem bloqueio de IP após tentativas de login erradas",
             f"{what}: o HA não bloqueia quem erra a senha várias vezes, o que facilita tentar senhas em sequência. "
             + ("A configuração indica acesso de fora (proxy reverso ou certificado próprio)."
                if exposed else "Pesa pouco se o HA não for acessado de fora pela internet."),
             ("Ligue o bloqueio de IP e defina as tentativas antes do bloqueio (por exemplo, 5). Desde o HA "
             "2026.12 isso fica na seção Bloqueio de IP das configurações de HTTP, na interface; antes, em http: "
             "no configuration.yaml (ip_ban_enabled e login_attempts_threshold).")),
            ("No IP ban after failed logins",
             f"{what_en}: HA does not ban whoever gets the password wrong many times, which makes guessing "
             "passwords easier. "
             + ("The configuration suggests access from outside (reverse proxy or own certificate)."
                if exposed else "It matters little if HA is not reached from the internet."),
             ("Turn on IP banning and set the attempts before a ban (for example, 5). Since HA 2026.12 this is in "
             "the IP ban section of the HTTP settings, in the UI; before that, under http: in configuration.yaml "
             "(ip_ban_enabled and login_attempts_threshold).")),
            ban if ban_off else (threshold if isinstance(threshold, Val) else None), "ip-ban", what))
    if "api_password" in http:
        out.append(_legacy(http.get("api_password") if isinstance(http.get("api_password"), Val) else None))
    return out


def _legacy(where: Val | None) -> Finding:
    return _finding(
        "senha-api-legada", Severity.HIGH,
        ("Login antigo por senha única da API (legacy_api_password)",
         ("Uma senha compartilhada, sem usuário, dá acesso de administrador. O Home Assistant considera esse modo "
         "obsoleto e inseguro."),
         "Remova o provedor legacy_api_password (ou api_password) e use contas de usuário."),
        ("Old login with a single API password (legacy_api_password)",
         ("A shared password, with no user, gives administrator access. Home Assistant considers this mode "
         "deprecated and insecure."),
         "Remove the legacy_api_password provider (or api_password) and use user accounts."),
        where, "legacy-api-password", "legacy_api_password")


def _check_provider(p: dict[str, Any]) -> list[Finding]:
    kind = p.get("type")
    if not isinstance(kind, Val):
        return []
    if kind.text == "legacy_api_password":
        return [_legacy(kind)]
    if kind.text != "trusted_networks":
        return []
    nets = [(v, n) for v in _items(p.get("trusted_networks")) if (n := _network(v)) is not None]
    anyone = [(v, n) for v, n in nets if n.prefixlen == 0]
    public = [(v, n) for v, n in nets if n.prefixlen and _is_public(n)]
    bypass = _truthy(p.get("allow_bypass_login"))
    if anyone or public:
        v, n = (anyone or public)[0]
        return [_finding(
            "redes-confiaveis-amplas", Severity.CRITICAL if anyone else Severity.HIGH,
            ("Login sem senha liberado para redes de fora (trusted_networks)",
             f"O provedor trusted_networks deixa entrar sem senha quem vem de {n}. "
             + ("Isso é qualquer endereço da internet." if anyone else "É uma faixa pública, fora da sua rede."),
             "Deixe em trusted_networks só a sua rede local (por exemplo, 192.168.1.0/24)."),
            ("Password-free login open to outside networks (trusted_networks)",
             f"The trusted_networks provider lets anyone from {n} in without a password. "
             + ("That is any internet address." if anyone else "It is a public range, outside your network."),
             "Keep only your local network in trusted_networks (for example, 192.168.1.0/24)."),
            v, "trusted-networks", f"trusted_networks: {n}")]
    if bypass and nets:
        where = p.get("allow_bypass_login")
        return [_finding(
            "login-sem-tela", Severity.MEDIUM,
            ("Entrada sem tela de login a partir da rede local",
             "Com allow_bypass_login, quem estiver na rede local (" + ", ".join(str(n) for _, n in nets[:4])
             + ") entra direto, sem escolher usuário nem digitar senha. Qualquer aparelho comprometido na rede, ou "
             "visita no Wi-Fi, entra no HA.",
             "Desligue allow_bypass_login ou limite trusted_networks a aparelhos fixos (endereço /32)."),
            ("Entry without a login screen from the local network",
             "With allow_bypass_login, anyone on the local network (" + ", ".join(str(n) for _, n in nets[:4])
             + ") gets in directly, without picking a user or typing a password. Any compromised device on the "
             "network, or a guest on the Wi-Fi, gets into HA.",
             "Turn off allow_bypass_login or limit trusted_networks to fixed devices (/32 addresses)."),
            where if isinstance(where, Val) else kind, "bypass-login", "allow_bypass_login: true")]
    return []


def _plain_secrets(tree: Any, key: str = "") -> list[tuple[str, Val]]:
    out: list[tuple[str, Val]] = []
    if isinstance(tree, dict):
        for k, v in tree.items():
            out += _plain_secrets(v, k)
    elif isinstance(tree, list):
        for v in tree:
            out += _plain_secrets(v, key)
    # Só arquivos YAML: um .json incluído (ex.: SERVICE_ACCOUNT.json do Google Assistant) é um arquivo de
    # credencial dedicado, que a documentação do HA manda guardar assim, como o secrets.yaml.
    elif (isinstance(tree, Val) and key and _SECRET_KEY.search(key) and tree.tag is None
          and tree.file.lower().endswith((".yaml", ".yml"))):
        text = tree.text.strip()
        if (isinstance(tree.value, str) and text.lower() not in _PLACEHOLDERS and "{{" not in text
                and "{%" not in text):
            out.append((key, tree))
    return out


def _plain_secret_values(tree: dict[str, Any]) -> list[str]:
    return [v.text for _, v in _plain_secrets(tree)]


def _check_plain_secrets(tree: dict[str, Any]) -> list[Finding]:
    by_file: dict[str, list[tuple[str, Val]]] = {}
    for key, v in _plain_secrets(tree):
        by_file.setdefault(v.file, []).append((key, v))
    out = []
    for file, items in sorted(by_file.items()):
        items.sort(key=lambda kv: kv[1].line)
        where = ", ".join(f"{k} (linha {v.line})" for k, v in items[:8])
        where_en = ", ".join(f"{k} (line {v.line})" for k, v in items[:8])
        more = f" e mais {len(items) - 8}" if len(items) > 8 else ""
        more_en = f" and {len(items) - 8} more" if len(items) > 8 else ""
        n = len(items)
        out.append(_finding(
            "segredo-no-yaml", Severity.MEDIUM,
            (f"{n} senha(s) ou token(s) escritos direto em {file}",
             (f"Valores de {where}{more} estão no próprio arquivo, fora do secrets.yaml. Eles vão junto quando o "
             "arquivo é copiado, compartilhado num fórum ou enviado para o GitHub. O relatório não mostra os "
             "valores."),
             ("Mova cada valor para o secrets.yaml e use !secret no lugar (por exemplo, password: !secret "
             "senha_mqtt). Se o arquivo já foi compartilhado, troque as senhas.")),
            (f"{n} password(s) or token(s) written directly in {file}",
             (f"Values of {where_en}{more_en} are in the file itself, outside secrets.yaml. They go along when the "
             "file is copied, shared on a forum or pushed to GitHub. The report does not show the values."),
             ("Move each value to secrets.yaml and use !secret instead (for example, password: !secret "
             "mqtt_password). If the file has been shared, change the passwords.")),
            items[0][1], f"segredos:{file}", ", ".join(k for k, _ in items), chaves=[k for k, _ in items]))
    return out


def _commands(section: Any, path: str) -> list[tuple[str, Val]]:
    """(nome, comando) em shell_command e command_line, inclusive o formato antigo (platform: command_line)."""
    out: list[tuple[str, Val]] = []
    if isinstance(section, dict):
        for k, v in section.items():
            if isinstance(v, Val) and (path == "shell_command" or k in _COMMAND_KEYS):
                out.append((k if path == "shell_command" else _name_of(section, k), v))
            elif isinstance(v, (dict, list)):
                out += _commands(v, f"{path}.{k}")
    elif isinstance(section, list):
        for item in section:
            out += _commands(item, path)
    return out


def _name_of(section: dict[str, Any], key: str) -> str:
    name = section.get("name") or section.get("unique_id")
    return f"{name.text} ({key})" if isinstance(name, Val) else key


def _old_style(tree: dict[str, Any]) -> list[Any]:
    """Entradas ``- platform: command_line`` em sensor:, switch: etc."""
    out = []
    for value in tree.values():
        for item in _items(value):
            if isinstance(item, dict) and isinstance(item.get("platform"), Val) \
                    and item["platform"].text == "command_line":
                out.append(item)
    return out


def _check_commands(tree: dict[str, Any]) -> list[Finding]:
    found: list[tuple[str, Val]] = []
    for s in _sections(tree, "shell_command"):
        found += _commands(s, "shell_command")
    for s in _sections(tree, "command_line") + _old_style(tree):
        found += _commands(s, "command_line")
    out = []
    for name, v in found:
        if "{{" not in v.text and "{%" not in v.text:
            continue
        out.append(_finding(
            "comando-com-template", Severity.MEDIUM,
            (f"Comando do sistema montado com template: {name}",
             ("O comando usa um template ({{ … }}). Se o valor vier de algo que outra pessoa ou aparelho controla "
             "(estado de entidade, MQTT, webhook, campo de texto), um valor com ; ou $( ) vira um comando extra "
             "rodando no HA."),
             ("Evite templates no comando. Se precisar, aceite só valores fixos (por exemplo, com uma lista de "
             "opções) ou passe o valor por um script que o valide.")),
            (f"System command built with a template: {name}",
             ("The command uses a template ({{ … }}). If the value comes from something another person or device "
             "controls (entity state, MQTT, webhook, text field), a value with ; or $( ) becomes an extra command "
             "running on HA."),
             ("Avoid templates in the command. If you need one, accept only fixed values (for example, from a list "
             "of options) or pass the value through a script that validates it.")),
            v, f"comando:{name}", name))
    return out
