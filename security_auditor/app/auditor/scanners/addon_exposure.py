"""Exposição dos add-ons na rede local: portas abertas no host e opções que enfraquecem o acesso.

Tudo vem de ``/addons/<slug>/info`` (API do Supervisor, só leitura). As opções de um add-on podem ter senhas: elas
são comparadas só em memória e nunca aparecem no relatório nem no log (só o nome da opção).
"""

from __future__ import annotations

import ipaddress
from typing import Any

from ..addons import AddonInfo
from ..models import ComponentType, Finding, Severity, en_text
from .base import ScanContext

# Porta do container -> serviço. São serviços de administração, arquivos ou dados, ou que trafegam sem criptografia.
SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 139: "Samba (SMB)", 445: "Samba (SMB)", 1883: "MQTT sem TLS",
    2375: "API do Docker", 3306: "MariaDB/MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8086: "InfluxDB", 9000: "Portainer", 27017: "MongoDB",
}
SENSITIVE_PORTS_EN: dict[int, str] = {**SENSITIVE_PORTS, 1883: "MQTT without TLS", 2375: "Docker API"}
# Senhas padrão ou triviais (comparadas sem diferenciar maiúsculas; nunca vão para o relatório).
WEAK_PASSWORDS = frozenset({
    "password", "senha", "admin", "administrator", "root", "123456", "12345678", "1234", "12345", "123456789",
    "qwerty", "homeassistant", "hassio", "changeme", "default", "letmein", "pass", "test", "guest", "mqtt",
})
_PASSWORD_KEY = ("password", "passwd", "senha", "pass")
SSH_SLUGS = ("core_ssh", "a0d7b954_ssh")


def _ports(info: dict[str, Any]) -> list[tuple[int, str, int]]:
    """(porta do container, protocolo, porta no host) das portas publicadas no host."""
    out = []
    for key, host in (info.get("network") or {}).items():
        if host in (None, "", 0):
            continue
        port, _, proto = str(key).partition("/")
        try:
            out.append((int(port), proto or "tcp", int(host)))
        except (TypeError, ValueError):
            continue
    return sorted(out)


def _passwords(options: Any, path: str = "") -> list[tuple[str, str]]:
    """(caminho da opção, valor) de opções que parecem senha."""
    out: list[tuple[str, str]] = []
    if isinstance(options, dict):
        for k, v in options.items():
            out += _passwords(v, f"{path}.{k}" if path else str(k))
    elif isinstance(options, list):
        for i, v in enumerate(options):
            out += _passwords(v, f"{path}[{i}]")
    elif isinstance(options, str) and path.rsplit(".", 1)[-1].split("[")[0].lower().endswith(_PASSWORD_KEY):
        out.append((path, options))
    return out


class AddonExposureScanner:
    name = "exposicao_addons"

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        for addon in await ctx.addons():
            out += evaluate(addon)
        return out


def evaluate(addon: AddonInfo) -> list[Finding]:
    info = addon.info
    out: list[Finding] = []

    def add(rule: str, sev: Severity, pt: tuple[str, str, str], en: tuple[str, str, str], snippet: str | None,
            key: str) -> None:
        out.append(Finding(
            component=addon.slug, component_type=ComponentType.ADDON, category="exposicao",
            rule_id=f"auditor.addon.{rule}", severity=sev, title=pt[0], explanation=pt[1], recommendation=pt[2],
            en=en_text(*en), snippet=snippet, source="supervisor",
            extra={"fingerprint_key": key, "chave_estavel": True},
        ))

    ports = _ports(info)
    sensitive = [(p, proto, host) for p, proto, host in ports if p in SENSITIVE_PORTS]
    other = [(p, proto, host) for p, proto, host in ports if p not in SENSITIVE_PORTS]
    fmt = lambda items: ", ".join(
        f"{p}/{proto}" + (f" (no host: {host})" if host != p else "") for p, proto, host in items)
    fmt_en = lambda items: ", ".join(
        f"{p}/{proto}" + (f" (on the host: {host})" if host != p else "") for p, proto, host in items)
    if sensitive:
        names = sorted({SENSITIVE_PORTS[p] for p, _, _ in sensitive})
        names_en = sorted({SENSITIVE_PORTS_EN[p] for p, _, _ in sensitive})
        add("porta-sensivel", Severity.LOW,
            (f"Porta de {', '.join(names)} aberta na rede local",
             (f"O add-on publica no host a(s) porta(s) {fmt(sensitive)}. Qualquer aparelho da rede local (inclusive "
             "um comprometido ou de visita no Wi-Fi) consegue tentar se conectar. Se o roteador encaminhar essa "
             "porta, ela fica aberta para a internet."),
             ("Se não usa esse acesso de outro aparelho, apague a porta na aba Configuração do add-on (seção Rede). "
             "Nunca encaminhe essa porta no roteador; para acesso de fora, prefira VPN.")),
            (f"{', '.join(names_en)} port open on the local network",
             (f"The add-on publishes port(s) {fmt_en(sensitive)} on the host. Any device on the local network "
             "(including a compromised one or a guest on the Wi-Fi) can try to connect. If the router forwards that "
             "port, it is open to the internet."),
             ("If you do not use this access from another device, clear the port in the add-on's Configuration tab "
             "(Network section). Never forward this port on the router; for outside access, prefer a VPN.")),
            fmt(sensitive), "portas-sensiveis")
    if other:
        add("portas-abertas", Severity.INFO,
            ("Portas abertas na rede local",
             f"O add-on publica no host a(s) porta(s) {fmt(other)}, acessíveis por qualquer aparelho da rede local.",
             "Confira se cada porta é necessária; as que não usar podem ser apagadas na seção Rede do add-on."),
            ("Ports open on the local network",
             (f"The add-on publishes port(s) {fmt_en(other)} on the host, reachable by any device on the local "
             "network."),
             ("Check that each port is needed; the ones you do not use can be cleared in the add-on's Network "
             "section.")),
            fmt(other), "portas")

    options = info.get("options") or {}
    if ports:
        weak = [path for path, value in _passwords(options) if value.strip().lower() in WEAK_PASSWORDS]
        if weak:
            add("senha-fraca", Severity.HIGH,
                ("Senha padrão ou fácil de adivinhar num add-on com porta aberta",
                 (f"A opção {', '.join(weak)} usa uma senha da lista das mais comuns, e o add-on tem porta aberta na "
                 "rede. O relatório não mostra a senha."),
                 "Troque a senha por uma longa e única na aba Configuração do add-on."),
                ("Default or easy-to-guess password on an add-on with an open port",
                 (f"The option {', '.join(weak)} uses a password from the list of the most common ones, and the "
                 "add-on has an open port on the network. The report does not show the password."),
                 "Change the password to a long, unique one in the add-on's Configuration tab."),
                ", ".join(weak), "senha-fraca")

    if addon.slug in SSH_SLUGS or addon.slug.endswith("_ssh"):
        _ssh(options, any(p == 22 for p, _, _ in ports), add)
    if addon.slug == "core_samba" or addon.slug.endswith("_samba"):
        _samba(options, add)
    return out


def _ssh(options: dict[str, Any], port_open: bool, add: Any) -> None:
    ssh = options.get("ssh") if isinstance(options.get("ssh"), dict) else options
    password = ssh.get("password")
    if port_open and isinstance(password, str) and password.strip():
        add("ssh-senha", Severity.MEDIUM,
            ("SSH aceita login por senha",
             ("A porta 22 está aberta na rede e o add-on aceita entrar com senha. Senhas podem ser adivinhadas em "
             "sequência; chaves não."),
             "Cadastre sua chave pública em authorized_keys e apague a senha na aba Configuração do add-on."),
            ("SSH accepts password login",
             ("Port 22 is open on the network and the add-on accepts password logins. Passwords can be guessed "
             "in sequence; keys cannot."),
             "Add your public key to authorized_keys and clear the password in the add-on's Configuration tab."),
            "password", "ssh-senha")
    if port_open and ssh.get("compatibility_mode") is True:
        add("ssh-compatibilidade", Severity.LOW,
            ("SSH em modo de compatibilidade (algoritmos antigos)",
             "O modo de compatibilidade liga algoritmos de criptografia antigos, mais fracos, para clientes velhos.",
             "Desligue compatibility_mode, a menos que algum cliente antigo precise dele."),
            ("SSH in compatibility mode (old algorithms)",
             "Compatibility mode turns on older, weaker encryption algorithms for old clients.",
             "Turn off compatibility_mode unless an old client needs it."),
            "compatibility_mode: true", "ssh-compatibilidade")
    forwards = [k for k in ("allow_remote_port_forwarding", "allow_tcp_forwarding") if ssh.get(k) is True]
    if port_open and forwards:
        add("ssh-encaminhamento", Severity.LOW,
            ("SSH permite encaminhar portas",
             (f"Com {', '.join(forwards)}, quem entrar por SSH pode usar o HA como ponte para outros aparelhos da "
             "rede ou abrir portas para fora."),
             "Desligue o encaminhamento se não usa túneis SSH."),
            ("SSH allows port forwarding",
             (f"With {', '.join(forwards)}, whoever logs in over SSH can use HA as a bridge to other devices on the "
             "network or open ports to the outside."),
             "Turn off forwarding if you do not use SSH tunnels."),
            ", ".join(forwards), "ssh-encaminhamento")


def _samba(options: dict[str, Any], add: Any) -> None:
    wide = []
    for v in options.get("allow_hosts") or []:
        try:
            net = ipaddress.ip_network(str(v).strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0 or not (net.is_private or net.is_loopback or net.is_link_local):
            wide.append(str(net))
    if wide:
        add("samba-redes-amplas", Severity.MEDIUM,
            ("Samba aceita conexões de fora da rede local",
             (f"allow_hosts inclui {', '.join(wide)}: o Samba dá acesso a /config, /share, /media e aos backups "
             "para quem vier dessas redes, desde que tenha a senha."),
             "Deixe em allow_hosts só as redes locais (por exemplo, 192.168.0.0/16)."),
            ("Samba accepts connections from outside the local network",
             (f"allow_hosts includes {', '.join(wide)}: Samba gives access to /config, /share, /media and the "
             "backups to anyone from those networks who has the password."),
             "Keep only local networks in allow_hosts (for example, 192.168.0.0/16)."),
            ", ".join(wide), "samba-redes")
    if options.get("compatibility_mode") is True:
        add("samba-smb1", Severity.MEDIUM,
            ("Samba com SMB1 ligado (modo de compatibilidade)",
             ("O modo de compatibilidade liga o SMB1, versão antiga do protocolo com falhas conhecidas (a usada pelo "
             "WannaCry)."),
             "Desligue compatibility_mode, a menos que um aparelho antigo só fale SMB1."),
            ("Samba with SMB1 on (compatibility mode)",
             "Compatibility mode turns on SMB1, an old protocol version with known flaws (the one WannaCry used).",
             "Turn off compatibility_mode unless an old device only speaks SMB1."),
            "compatibility_mode: true", "samba-smb1")
