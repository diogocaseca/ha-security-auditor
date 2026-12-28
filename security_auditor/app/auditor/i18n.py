"""Idiomas da interface (inglês e português).

A chave de cada texto é o próprio texto em português; ``EN`` traz a versão em inglês.
Em português a chave volta como está. Um teste confere que todo texto marcado no template
e no JavaScript tem tradução.

Textos com variáveis usam ``{nome}`` (``str.format``).
"""

from __future__ import annotations

from typing import Any

from markupsafe import Markup, escape

LANGS = ("en", "pt")
DEFAULT_LANG = "en"
HTML_LANG = {"en": "en", "pt": "pt-BR"}


class Bi(str):
    """Texto em português (o próprio valor) que carrega a versão em inglês em ``en``."""

    en: str

    def __new__(cls, pt: str, en: str | None = None) -> Bi:
        obj = super().__new__(cls, pt)
        obj.en = en if en is not None else pt
        return obj


def english(text: Any) -> str:
    """Versão em inglês de um texto (``Bi``) ou o próprio texto."""
    return getattr(text, "en", None) or str(text)


_SUPPRESSION_EN = (
    ("(lista de ignorados)", "(ignore list)"),
    ("(allowlist das configurações)", "(configuration allowlist)"),
    ("sem motivo informado", "no reason given"),
)

# Nome interno de cada etapa da varredura -> rótulo em português (o inglês fica em EN)
STEP_LABELS: dict[str, str] = {
    "lista_negra": "lista negra",
    "analise_estatica": "análise estática",
    "ofuscacao": "ofuscação",
    "pacotes_embutidos": "código dentro de pacotes",
    "arquivos_publicos": "arquivos públicos em /local",
    "repositorios": "repositórios no GitHub",
    "dependencias": "dependências",
    "integridade": "integridade",
    "permissoes_addons": "permissões dos add-ons",
    "exposicao_addons": "portas e opções dos add-ons",
    "configuracao_ha": "configuração do Home Assistant",
    "versoes_ha": "versões do Home Assistant",
    "usuarios_ha": "usuários e tokens",
    "codigo_addons": "código dos add-ons",
    "trafego_addons": "tráfego dos add-ons",
    "ameacas_codigo": "domínios do código em listas de ameaças",
    "imagens_addons": "imagens dos add-ons",
}

# Partes de uma etapa, na duração mostrada no Histórico.
PART_LABELS: dict[str, str] = {
    "semgrep_lotes": "Semgrep: arquivos de até 1 MB",
    "semgrep_grandes": "Semgrep: arquivos maiores que 1 MB",
    "semgrep_copias": "Semgrep: arquivos lidos numa cópia",
    "semgrep_tentativa": "Semgrep: nova tentativa com mais tempo",
    "bandit": "Bandit",
}

# Categoria interna do achado -> (rótulo em português, em inglês)
CATEGORY_LABELS: dict[str, tuple[str, str]] = {
    "acesso_sensivel": ("acesso a dados sensíveis", "sensitive data access"),
    "analise_incompleta": ("análise incompleta", "incomplete analysis"),
    "configuracao_ha": ("configuração do HA", "HA configuration"),
    "exposicao": ("exposição na rede", "network exposure"),
    "usuarios": ("usuários e tokens", "users and tokens"),
    "pacote_embutido": ("pacote compactado", "compressed package"),
    "arquivo_temporario": ("arquivo temporário", "temporary file"),
    "atualizacao": ("atualização", "update"),
    "bandit": ("bandit", "bandit"),
    "configuracao": ("configuração", "configuration"),
    "criptografia_fraca": ("criptografia fraca", "weak cryptography"),
    "cve": ("CVE", "CVE"),
    "dependencia": ("dependência", "dependency"),
    "dependencia_vulneravel": ("dependência vulnerável", "vulnerable dependency"),
    "dependencia_maliciosa": ("dependência maliciosa", "malicious dependency"),
    "desserializacao": ("desserialização", "deserialization"),
    "destino_suspeito": ("destino suspeito", "suspicious destination"),
    # Categorias da antiga verificação de DNS (até a 0.34): só em relatórios antigos.
    "dns_anormal": ("DNS anormal", "abnormal DNS"),
    "dns_bloqueado": ("DNS bloqueado", "blocked DNS"),
    "dns_novo": ("DNS novo", "new DNS"),
    "dns_cifrado": ("DNS cifrado", "encrypted DNS"),
    "dns_tunel": ("túnel por DNS", "DNS tunnel"),
    "dns_batimento": ("DNS em ritmo regular", "regular-paced DNS"),
    "lista_ameacas": ("lista de ameaças", "threat list"),
    "download_execucao": ("download e execução", "download and execution"),
    "execucao_de_comandos": ("execução de comandos", "command execution"),
    "execucao_dinamica": ("execução dinâmica", "dynamic execution"),
    "exposicao_publica": ("arquivo público em /local", "public file under /local"),
    "integridade": ("integridade", "integrity"),
    "link_simbolico": ("link simbólico", "symbolic link"),
    "lista_negra": ("lista negra", "blocklist"),
    "mineracao": ("mineração", "mining"),
    "ofuscacao": ("ofuscação", "obfuscation"),
    "codigo_compilado": ("código compilado", "compiled code"),
    "cadeia": ("cadeia de comportamento", "behaviour chain"),
    "capacidade": ("capacidade nova", "new capability"),
    "cadeia_suprimentos": ("cadeia de suprimentos", "supply chain"),
    "origem": ("origem", "origin"),
    "permissao": ("permissão", "permission"),
    "rede": ("rede", "network"),
    "segredo_embutido": ("segredo embutido", "embedded secret"),
    "semgrep": ("semgrep", "semgrep"),
    "tls": ("TLS", "TLS"),
    "trafego_anormal": ("tráfego anormal", "abnormal traffic"),
    "url_ip_fixo": ("URL/IP fixo", "hard-coded URL/IP"),
}


# Ferramenta/fonte que gerou o achado -> nome em inglês (as que já são nomes próprios ficam iguais)
SOURCE_EN: dict[str, str] = {
    "integridade": "integrity",
    "codigo-fonte": "source code",
    "estatisticas": "statistics",
    "lista_negra": "blocklist",
}


def normalize(lang: Any) -> str:
    value = str(lang or "").strip().lower()[:5]
    return value if value in LANGS else DEFAULT_LANG


class Translator:
    """``t(texto, **vars)`` devolve texto puro; ``h(...)`` devolve HTML confiável (só textos nossos)."""

    def __init__(self, lang: str) -> None:
        self.lang = normalize(lang)

    def _raw(self, text: str) -> str:
        if self.lang == "pt":
            return text
        return EN.get(text, text)

    def t(self, text: str, **kw: Any) -> str:
        out = self._raw(text)
        return out.format(**kw) if kw else out

    def h(self, text: str, **kw: Any) -> Markup:
        # O texto vem do catálogo (confiável); as variáveis são escapadas pelo Markup.format.
        out = Markup(self._raw(text))  # noqa: S704 - texto estático do próprio add-on
        return out.format(**{k: escape(v) for k, v in kw.items()}) if kw else out

    def category(self, key: str) -> str:
        labels = CATEGORY_LABELS.get(key)
        return (labels[1] if self.lang == "en" else labels[0]) if labels else key

    def source(self, key: str) -> str:
        return SOURCE_EN.get(key, key) if self.lang == "en" else key

    def meta(self, meta: dict, key: str) -> Any:
        """Valor de metadado no idioma: ``chave_en`` em inglês, quando existir."""
        if self.lang == "en" and meta.get(f"{key}_en") not in (None, ""):
            return meta[f"{key}_en"]
        return meta.get(key)

    def suppression(self, text: str | None) -> str:
        """Motivo de supressão ("motivo (origem)") com a origem no idioma."""
        out = text or ""
        if self.lang == "en":
            for pt, en in _SUPPRESSION_EN:
                out = out.replace(pt, en)
        return out

    def steps(self) -> dict[str, str]:
        """Rótulos das etapas no idioma (usados no status da varredura)."""
        return {k: self.t(v) for k, v in (STEP_LABELS | PART_LABELS).items()}

    def js_catalog(self) -> dict[str, str]:
        """Traduções usadas pelo JavaScript (vazio em português)."""
        return {} if self.lang == "pt" else {k: EN[k] for k in JS_KEYS if k in EN}


# Textos usados pelo app.js (passados para a página como JSON).
JS_KEYS = (
    "{n} selecionada(s) para exportar", "Exportar selecionadas ({n})", "Exportar JSON",
    "As verificações marcadas no Histórico, num JSON só",
    "Ignorar selecionados ({n})…", "Os {n} domínios selecionados: {lista}", "Ignorar domínios selecionados",
    "Ignorar achados selecionados",
    "{n} achado(s) selecionado(s) de {nome}. Achados iguais continuam escondidos; achados novos continuam aparecendo.",
    "Parando…", "Todos os domínios visíveis já têm resposta da IA.",
    "Perguntar ao {provedor} sobre {n} domínio(s)? Só o nome de cada domínio é enviado, uma pergunta por vez. O uso é cobrado pelo provedor, na sua conta.",
    "Perguntando {i} de {n}… (clique para parar)", "Parou depois de {n} resposta(s): {erro}",
    "Excluir {nome} da tabela? Ele deixa de ser analisado e só volta se for reinstalado ou atualizado. Os arquivos não são apagados.",
    "Não foi possível excluir: {erro}", "Restaurado: o componente volta à tabela na próxima varredura.",
    "Não foi possível restaurar.",
    "Ignorar componente", "Componente {nome}.", "Ignorar",
    "Ignorar achados do componente",
    "Componente {nome}: os achados atuais nos níveis marcados abaixo. Achados novos continuam aparecendo e o componente continua sendo analisado.",
    "Malicioso", "Suspeito", "Provavelmente seguro", "Desconhecido", "Consultando o {provedor}…",
    "Não foi possível consultar a IA (HTTP {status}).", "Não foi possível consultar a IA.",
    "Resposta guardada de {data} · {modelo}", "Consultado agora · {modelo}",
    "Varrendo", "Varrendo…", "Varrer agora", "Cancelando…", "Cancelar varredura",
    "Não foi possível iniciar a varredura.", "Não foi possível cancelar a varredura.",
    "Cancelar a varredura em andamento? O que já foi analisado fica salvo como relatório cancelado.",
    "({a} de {b})", "Com achados de nível: {niveis}",
    "Ignorar achado", "Ignorar níveis inteiros", "Incluir na lista de ignorados",
    "Os achados atuais destes níveis, em todos os componentes. Achados novos continuam aparecendo.",
    "Use * como curinga (ex.: semgrep.* ou */vendor/*).",
    "Níveis a ignorar em todos os componentes", "Só estes níveis (nenhum marcado = todos)",
    "Marque pelo menos um nível.",
    "Ignorar os achados atuais de nível {niveis} em todos os componentes? Achados novos continuam aparecendo.",
    "Não foi possível incluir (HTTP {status}).", "Não foi possível incluir.",
    "Remover da lista de ignorados? Os achados voltam a contar nos totais.",
    "Não foi possível remover da lista.",
    "Remover da lista de domínios ignorados? Ele volta aos achados na próxima varredura.",
    "Ignorar todos os domínios",
    "Ignorar domínio",
    "Todos os {n} domínios da tabela que ainda não estão ignorados: {lista}",
    "Salvar", "Cancelar", "Motivo",
    "Não foi possível salvar (HTTP {status}).", "Não foi possível salvar.",
    "Testando…", "Editar item {id}", "Adicionar à lista negra pessoal",
    "Remover o item {id} da lista negra pessoal?", "Não foi possível remover o item.",
)

EN: dict[str, str] = {
    # --- Cabeçalho e geral ---
    "Varredura de {data}": "Scan of {data}",
    "visualizando relatório antigo": "viewing an old report",
    "ir para o mais recente": "go to the latest",
    "Nenhuma varredura concluída ainda": "No scan completed yet",
    "Tema": "Theme",
    "Idioma": "Language",
    "Seguir o tema do sistema": "Follow the system theme",
    "Sistema": "System",
    "Claro": "Light",
    "Escuro": "Dark",
    "Varrendo": "Scanning",
    "Varrendo…": "Scanning…",
    "Próxima: {data}": "Next: {data}",
    " (todo dia às {hora})": " (daily at {hora})",
    "Agendamento desativado": "Scheduling disabled",
    "Exportar JSON": "Export JSON",
    "A última varredura completa. Para exportar outras, selecione-as no Histórico de verificações.":
        "The last full scan. To export other checks, select them in the Scan history.",
    "As verificações marcadas no Histórico, num JSON só": "The checks selected in the Scan history, in a single JSON",
    "{n} selecionada(s) para exportar": "{n} selected for export",
    "Exportar selecionadas ({n})": "Export selected ({n})",
    "Marque as verificações que quer levar no Exportar JSON; sem nenhuma marcada, ele exporta a última varredura completa.":
        "Tick the checks you want in Export JSON; with none ticked, it exports the last full scan.",
    "Selecionar todas as {n}": "Select all {n}",
    "Limpar seleção": "Clear selection",
    "Selecionar todas desta página": "Select all on this page",
    "Exportar a verificação de {d}": "Export the check from {d}",
    "Varrer agora": "Scan now",
    "Cancelando…": "Cancelling…",
    "Cancelar varredura": "Cancel scan",
    "Seções": "Sections",
    "Histórico de verificações": "Scan history",
    "Lista negra": "Blocklist",
    "Lista negra?": "Blocklist?",
    "Proteções contra sobrecarga:": "Overload protection:",
    "prioridade baixa": "low priority",
    "modo leve": "light mode",
    "aguarda o sistema desocupar": "waits for the system to be idle",
    "horário fixo": "fixed time",
    "nenhuma": "none",
    "Este relatório aponta o que <strong>merece revisão humana</strong>. Um achado não significa que "
    "o componente seja malicioso; leia a explicação e decida.":
        "This report points out what <strong>deserves human review</strong>. A finding does not mean the "
        "component is malicious; read the explanation and decide.",
    "Ainda não há relatório": "No report yet",
    "Clique em <strong>Varrer agora</strong> para executar a primeira varredura. Ela vira a linha de base "
    "para destacar o que for novo nas próximas.":
        "Click <strong>Scan now</strong> to run the first scan. It becomes the baseline used to highlight "
        "what is new in the next ones.",
    # --- Severidades e tipos ---
    "Crítica": "Critical",
    "Alta": "High",
    "Média": "Medium",
    "Baixa": "Low",
    "Informativa": "Info",
    "Aviso": "Notice",
    "Integração": "Integration",
    "Frontend (www)": "Frontend (www)",
    "Frontend": "Frontend",
    "Add-on": "Add-on",
    "Rede/DNS": "Network/DNS",
    # --- Cartões e erros ---
    "Resumo por severidade": "Summary by severity",
    "Mostrar ou esconder a lista de ignorados": "Show or hide the ignore list",
    "Etapas com erro": "Steps with errors",
    "Estas etapas não terminaram; o relatório pode estar incompleto.":
        "These steps did not finish; the report may be incomplete.",
    # --- Componentes ---
    "Componentes": "Components",
    "Tipo": "Type",
    "Filtrar componentes por tipo": "Filter components by type",
    "Todos": "All",
    "Só lista negra": "Blocklist only",
    "Esconder componentes sem achados": "Hide components without findings",
    "Ignora os achados dos níveis selecionados em todos os componentes":
        "Ignores the findings of the selected levels in every component",
    "Ignorar estes níveis…": "Ignore these levels…",
    "Componente": "Component",
    "Nota de risco": "Risk score",
    "Item {id} da lista {origem} · {categoria}": "Item {id} from the {origem} list · {categoria}",
    " · {n} itens": " · {n} items",
    "Ignorar…": "Ignore…",
    "Nenhum componente para mostrar com os filtros atuais.": "No components to show with the current filters.",
    "pessoal": "personal",
    "comunitária": "community",
    # Detalhes dos componentes (rótulos)
    "versão": "version",
    "origem": "source",
    "também em": "also in",
    "integridade": "integrity",
    "código": "code",
    "envio médio": "average upload",
    "pico de envio": "peak upload",
    "tráfego": "traffic",
    "CVEs: {c} críticas, {a} altas": "CVEs: {c} critical, {a} high",
    # --- Tela do componente ---
    "← Voltar para o resumo": "← Back to summary",
    "← Voltar": "← Back",
    "Adicionar à lista negra…": "Add to blocklist…",
    "Achados de": "Findings for",
    "Filtrar por nível": "Filter by level",
    "Filtrar por texto, arquivo, regra…": "Filter by text, file, rule…",
    "Filtrar": "Filter",
    "Só novos": "New only",
    "Mostrar suprimidos": "Show suppressed",
    "Limpar filtros": "Clear filters",
    "Novo": "New",
    "Suprimido": "Suppressed",
    "Deixar de ignorar": "Stop ignoring",
    "Arquivo": "File",
    "Regra": "Rule",
    "Por que é suspeito:": "Why it is suspicious:",
    "O que fazer:": "What to do:",
    "Evidências:": "Evidence:",
    "Ignorado: {motivo}": "Ignored: {motivo}",
    "Nenhum achado deste componente corresponde aos filtros.": "No finding of this component matches the filters.",
    "Este componente não tem achados nesta varredura.": "This component has no findings in this scan.",
    # --- Ignorados ---
    "Lista de ignorados": "Ignore list",
    "Incluir na lista…": "Add to the list…",
    "Achados ignorados continuam no relatório (marque \"Mostrar suprimidos\"), mas não contam nos totais, "
    "nas notas nem nos sensores. A mudança vale na hora para o relatório mais recente e nas próximas varreduras.":
        "Ignored findings stay in the report (tick \"Show suppressed\"), but do not count in the totals, scores "
        "or sensors. Changes apply immediately to the latest report and to the next scans.",
    "Alcance": "Scope",
    "Motivo": "Reason",
    "Origem": "Source",
    "só o achado “{titulo}”": "only the finding “{titulo}”",
    "específico": "specific",
    "arquivos": "files",
    "todos os achados": "all findings",
    "todos os achados da regra": "all findings of the rule",
    "níveis: {niveis}": "levels: {niveis}",
    "não é analisado": "not scanned",
    "Interface · {data}": "Interface · {data}",
    "Editar": "Edit",
    "Remover": "Remove",
    "Configurações": "Configuration",
    "remova na aba Configuração": "remove it in the Configuration tab",
    "Nada está sendo ignorado.": "Nothing is being ignored.",
    # --- Resolvidos ---
    "Domínio": "Domain",
    "Servidor": "Server",
    "Última": "Last",
    "Resolvidos desde a varredura anterior": "Resolved since the previous scan",
    # Etapas da varredura
    "lista negra": "blocklist",
    "análise estática": "static analysis",
    "ofuscação": "obfuscation",
    "arquivos públicos em /local": "public files under /local",
    "repositórios no GitHub": "GitHub repositories",
    "dependências": "dependencies",
    "permissões dos add-ons": "add-on permissions",
    "portas e opções dos add-ons": "add-on ports and options",
    "configuração do Home Assistant": "Home Assistant configuration",
    "versões do Home Assistant": "Home Assistant versions",
    "usuários e tokens": "users and tokens",
    "código dos add-ons": "add-on code",
    "tráfego dos add-ons": "add-on traffic",
    "imagens dos add-ons": "add-on images",
    "domínios do código em listas de ameaças": "code domains on threat lists",
    # --- Lista negra ---
    "Malicioso": "Malicious",
    "Comprometido": "Compromised",
    "Vulnerável": "Vulnerable",
    "Abandonado": "Abandoned",
    "Telemetria": "Telemetry",
    "Removido de loja": "Removed from store",
    "Incompatível": "Incompatible",
    "Componentes reportados ganham o selo <strong>Lista negra</strong> na tabela de componentes. A comparação "
    "é local; as mudanças valem na <strong>próxima varredura</strong>.":
        "Reported components get the <strong>Blocklist</strong> badge in the components table. The comparison "
        "is local; changes apply on the <strong>next scan</strong>.",
    "Lista comunitária": "Community list",
    "Desligada nas opções (<code>lista_comunitaria</code>).": "Turned off in the options (<code>lista_comunitaria</code>).",
    "<strong>{itens}</strong> itens · lista de {data} · última busca {busca} · assinatura conferida (chave {chave}).":
        "<strong>{itens}</strong> items · list from {data} · last fetch {busca} · signature verified (key {chave}).",
    "Ver no GitHub": "View on GitHub",
    "· inclui relatos da comunidade e as listas do HACS e do Home Assistant.":
        "· includes community reports and the HACS and Home Assistant lists.",
    "Ainda não baixada. Ela é buscada na próxima varredura (no máximo a cada 6 horas).":
        "Not downloaded yet. It is fetched on the next scan (at most every 6 hours).",
    "Lista pessoal": "Personal list",
    "Adicionar item…": "Add item…",
    "Vale só nesta instalação. Os itens ficam guardados no add-on (entram no backup dele) e não precisam de "
    "assinatura nem de evidência.":
        "Applies only to this installation. Items are stored in the add-on (included in its backup) and need no "
        "signature or evidence.",
    "Nível": "Level",
    "Versões": "Versions",
    "Categoria": "Category",
    "Criado em": "Created",
    "Descoberto em": "Discovered",
    "Instalação/atualização:": "Install/update:",
    "novo": "new",
    "atualizado": "updated",
    "removido": "removed",
    "verificação de instalação/atualização": "install/update check",
    "verificação de DNS (versão antiga)": "DNS check (old version)",
    "Verificação de DNS (versão antiga)": "DNS check (old version)",
    "Perguntar à IA": "Ask the AI",
    "Opinião da IA": "AI opinion",
    "Opinião da IA ({modelo})": "AI opinion ({modelo})",
    "IA:": "AI:",
    "Malicioso": "Malicious",
    "Suspeito": "Suspicious",
    "Provavelmente seguro": "Probably safe",
    "Desconhecido": "Unknown",
    "Perguntar de novo": "Ask again",
    "Ignorados": "Ignored",
    "Fechar": "Close",
    "Só o host (nome do domínio ou IP) é enviado ao {provedor}, e só quando você pede, junto com os dados públicos dele: registros DNS (consultados pelo DNS da sua casa) e o registro do domínio ou do IP (RDAP, consultado no servidor oficial indicado pela IANA). A resposta é a opinião de um modelo de linguagem: pode errar e não substitui a sua verificação.":
        "Only the host (domain name or IP) is sent to {provedor}, and only when you ask, together with its public "
        "data: DNS records (looked up through your home's DNS) and the domain or IP registration (RDAP, looked up "
        "on the official server listed by IANA). The answer is a language model's opinion: it can be wrong and "
        "does not replace your own check.",
    "Dados públicos consultados (DNS e registro):": "Public data looked up (DNS and registration):",
    "Perguntar à IA sobre {host}": "Ask the AI about {host}",
    "Consultando o {provedor}…": "Asking {provedor}…",
    "Não foi possível consultar a IA (HTTP {status}).": "Could not ask the AI (HTTP {status}).",
    "Não foi possível consultar a IA.": "Could not ask the AI.",
    "Resposta guardada de {data} · {modelo}": "Saved answer from {data} · {modelo}",
    "Consultado agora · {modelo}": "Asked just now · {modelo}",
    "descoberto em {data}": "discovered {data}",
    "qualquer tipo": "any type",
    "todas": "all",
    "Nenhum item. Use <strong>Adicionar item…</strong> ou, na tela de um componente, "
    "<strong>Adicionar à lista negra…</strong>.":
        "No items. Use <strong>Add item…</strong> or, on a component's page, <strong>Add to blocklist…</strong>.",
    # --- Como a varredura rodou ---
    "Modos: {modos}": "Modes: {modos}",
    "nenhum": "none",
    "Arquivos grandes em que o Semgrep passou do tempo normal e que rodam de novo com mais tempo.":
        "Large files where Semgrep went over the normal time and that run again with more time.",
    "Nova tentativa do Semgrep: {t} de {n} arquivos tentados, {ok} terminaram, {c} reaproveitados":
        "Semgrep second attempt: {t} of {n} files tried, {ok} finished, {c} reused",
    "Duração das etapas da varredura aberta": "Step durations of the open scan",
    "Etapa": "Step",
    "Semgrep: arquivos de até 1 MB": "Semgrep: files up to 1 MB",
    "Semgrep: arquivos maiores que 1 MB": "Semgrep: files over 1 MB",
    "Semgrep: arquivos lidos numa cópia": "Semgrep: files read from a copy",
    "Semgrep: nova tentativa com mais tempo": "Semgrep: second attempt with more time",
    "Bandit": "Bandit",
    "código dentro de pacotes": "code inside packages",
    # --- Histórico ---
    "Clique na data para abrir o relatório daquela verificação.": "Click the date to open that scan's report.",
    "{n} verificação guardada": "{n} scan stored",
    "{n} verificações guardadas": "{n} scans stored",
    "(o limite é a opção <code>report_retention</code>).": "(the limit is the <code>report_retention</code> option).",
    "Varredura": "Scan",
    "Status": "Status",
    "Duração": "Duration",
    "Novos": "New",
    "Concluída": "Completed",
    "Falhou": "Failed",
    "Cancelada": "Cancelled",
    "Em andamento": "Running",
    "Páginas do histórico": "History pages",
    "← Anterior": "← Previous",
    "Próxima →": "Next →",
    "Nenhuma verificação ainda.": "No scans yet.",
    # --- Diálogo da lista negra ---
    "Informe pelo menos o repositório do GitHub, o nome ou a imagem. O GitHub (ou a imagem) dá correspondência "
    "forte; só o nome gera \"possível correspondência\".":
        "Provide at least the GitHub repository, the name or the image. GitHub (or the image) gives a strong match; "
        "the name alone produces a \"possible match\".",
    "Qualquer": "Any",
    "Versões afetadas": "Affected versions",
    "ex.: <1.4.2 (vazio = todas)": "e.g. <1.4.2 (empty = all)",
    "Repositório do GitHub": "GitHub repository",
    "dono/repositorio": "owner/repository",
    "Nome": "Name",
    "domínio, pasta do card ou slug": "domain, card folder or slug",
    "Imagem do add-on": "Add-on image",
    "O que acontece, em uma ou duas frases": "What happens, in one or two sentences",
    "Evidências (opcional, um link https:// por linha)": "Evidence (optional, one https:// link per line)",
    "Cancelar": "Cancel",
    "Salvar": "Save",
    # --- Diálogo de ignorar ---
    "Ignorar achado": "Ignore finding",
    "O que ignorar": "What to ignore",
    "Só este achado": "Only this finding",
    "Esta regra neste arquivo": "This rule in this file",
    "Esta regra em todo o componente": "This rule in the whole component",
    "Esta regra em todos os componentes": "This rule in every component",
    "Níveis": "Levels",
    "Todos os níveis": "All levels",
    "ex.: minha_integracao ou *": "e.g. my_integration or *",
    "ex.: auditor.semgrep.eval ou semgrep.*": "e.g. auditor.semgrep.eval or semgrep.*",
    "Arquivo (opcional)": "File (optional)",
    "ex.: */vendor/*": "e.g. */vendor/*",
    "Por que isto pode ser ignorado?": "Why can this be ignored?",
    "Este componente <strong>deixa de ser analisado</strong> nas próximas varreduras: nenhuma ferramenta roda "
    "nele e ele aparece como “não verificado”. Remova da lista para voltar a analisá-lo.":
        "This component <strong>is no longer scanned</strong> in the next scans: no tool runs on it and it shows "
        "as “not scanned”. Remove it from the list to scan it again.",
    "Excluir…": "Remove…",
    "Componentes excluídos da tabela ({n})": "Components removed from the table ({n})",
    "Não são analisados enquanto continuarem iguais. Se forem reinstalados ou atualizados, voltam sozinhos.":
        "They are not scanned while they stay the same. If they are reinstalled or updated, they come back on their "
        "own.",
    "excluído em {data}": "removed on {data}",
    "Restaurar": "Restore",
    "Excluir {nome} da tabela? Ele deixa de ser analisado e só volta se for reinstalado ou atualizado. Os arquivos não são apagados.":
        "Remove {nome} from the table? It is no longer scanned and only comes back if it is reinstalled or updated. "
        "The files are not deleted.",
    "Não foi possível excluir: {erro}": "Could not remove: {erro}",
    "Restaurado: o componente volta à tabela na próxima varredura.":
        "Restored: the component comes back to the table on the next scan.",
    "Não foi possível restaurar.": "Could not restore.",
    "o componente inteiro": "the whole component",
    "Componente {nome}.": "Component {nome}.",
    "Ignorar componente": "Ignore component",
    "Ignorar achados…": "Ignore findings…",
    "Ignorar selecionados ({n})…": "Ignore selected ({n})…",
    "Selecionar todos": "Select all",
    "Selecionar este achado": "Select this finding",
    "Ignorar achados selecionados": "Ignore selected findings",
    "{n} achado(s) selecionado(s) de {nome}. Achados iguais continuam escondidos; achados novos continuam aparecendo.":
        "{n} selected finding(s) of {nome}. Identical findings stay hidden; new findings keep showing up.",
    "Ignorar achados por nível…": "Ignore findings by level…",
    "Não está mais ignorado: volta a ser analisado na próxima varredura.":
        "No longer ignored: it is scanned again on the next scan.",
    "Ignorar achados do componente": "Ignore the component's findings",
    "Componente {nome}: os achados atuais nos níveis marcados abaixo. Achados novos continuam aparecendo e o componente continua sendo analisado.":
        "Component {nome}: the current findings at the levels ticked below. New findings keep showing up and the "
        "component is still scanned.",
    "Filtrar por nome…": "Filter by name…",
    "{n} arquivos deste componente não foram analisados por completo:": "{n} files of this component were not fully analysed:",
    "{n} ocorrências desta regra neste arquivo (linhas {linhas}).": "{n} occurrences of this rule in this file (lines {linhas}).",
    "Filtrar…": "Filter…",
    "Filtrar a tabela": "Filter the table",
    "Filtrar componentes pelo nome": "Filter components by name",
    "Ignorar": "Ignore",
    # --- JavaScript ---
    "Não foi possível iniciar a varredura.": "Could not start the scan.",
    "Não foi possível cancelar a varredura.": "Could not cancel the scan.",
    "Cancelar a varredura em andamento? O que já foi analisado fica salvo como relatório cancelado.":
        "Cancel the running scan? What has been analysed so far is saved as a cancelled report.",
    "({a} de {b})": "({a} of {b})",
    "Com achados de nível: {niveis}": "With findings of level: {niveis}",
    "Ignorar níveis inteiros": "Ignore whole levels",
    "Incluir na lista de ignorados": "Add to the ignore list",
    "Os achados atuais destes níveis, em todos os componentes. Achados novos continuam aparecendo.":
        "The current findings at these levels, in every component. New findings keep showing up.",
    "Use * como curinga (ex.: semgrep.* ou */vendor/*).": "Use * as a wildcard (e.g. semgrep.* or */vendor/*).",
    "Níveis a ignorar em todos os componentes": "Levels to ignore in every component",
    "Só estes níveis (nenhum marcado = todos)": "Only these levels (none ticked = all)",
    "Marque pelo menos um nível.": "Tick at least one level.",
    "Ignorar os achados atuais de nível {niveis} em todos os componentes? Achados novos continuam aparecendo.":
        "Ignore the current findings of level {niveis} in every component? New findings keep showing up.",
    "{n} achado atual": "{n} current finding",
    "{n} achados atuais": "{n} current findings",
    "Não foi possível incluir (HTTP {status}).": "Could not add (HTTP {status}).",
    "Não foi possível incluir.": "Could not add.",
    "Remover da lista de ignorados? Os achados voltam a contar nos totais.":
        "Remove from the ignore list? The findings count in the totals again.",
    "Não foi possível remover da lista.": "Could not remove it from the list.",
    "Não foi possível salvar (HTTP {status}).": "Could not save (HTTP {status}).",
    "Não foi possível salvar.": "Could not save.",
    "Editar item {id}": "Edit item {id}",
    "Adicionar à lista negra pessoal": "Add to the personal blocklist",
    "Remover o item {id} da lista negra pessoal?": "Remove item {id} from the personal blocklist?",
    "Não foi possível remover o item.": "Could not remove the item.",
}
