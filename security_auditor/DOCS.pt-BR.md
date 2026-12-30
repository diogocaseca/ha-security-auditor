# HA Security Auditor

*[English version](DOCS.md)*

O HA Security Auditor examina a sua instalação do Home Assistant em busca de sinais de risco:
código suspeito em integrações customizadas e no frontend (`www/`), arquivos adulterados,
dependências vulneráveis, add-ons com permissões amplas, imagens com CVEs, picos anormais de
tráfego e domínios suspeitos.

> **O auditor aponta o que merece revisão humana. Ele não decide sozinho que algo é
> malicioso.** Um achado é um convite para olhar o código ou a configuração, não um veredito.
> Muitos achados têm explicações legítimas (um add-on de hardware *precisa* de acesso a
> dispositivos). A explicação de cada achado diz por que ele chamou atenção e o que fazer.

## Índice

- [Instalação](#instalação)
- [Primeiro uso](#primeiro-uso)
- [O que é verificado](#o-que-é-verificado)
- [Opções](#opções)
- [Proteções contra sobrecarga](#proteções-contra-sobrecarga)
- [Instalações e atualizações](#instalações-e-atualizações)
- [Lista de ignorados e allowlist](#lista-de-ignorados-e-allowlist)
- [Lista negra](#lista-negra)
- [Sensores](#sensores)
- [Severidades e nota de risco](#severidades-e-nota-de-risco)
- [Permissões pedidas e por quê](#permissões-pedidas-e-por-quê)
- [Para onde o auditor se conecta](#para-onde-o-auditor-se-conecta)
- [Segredos](#segredos)
- [Limitações](#limitações)
- [Dados guardados](#dados-guardados)
- [Solução de problemas](#solução-de-problemas)

## Instalação

1. Em **Configurações → Add-ons → Loja de add-ons**, abra o menu **⋮ → Repositórios**.
2. Adicione `https://github.com/diogocaseca/ha-security-auditor` e feche.
3. Procure **HA Security Auditor** na loja, instale e clique em **Iniciar**.
4. Ative **Mostrar na barra lateral** para ter o atalho **Security Auditor** no menu.
5. (Recomendado) Ative **Watchdog**. O Supervisor reinicia o add-on se ele cair ou se a
   verificação de saúde (`/api/status`) parar de responder. Varreduras longas não disparam o
   watchdog: o trabalho pesado roda fora do servidor web.

Arquiteturas suportadas: `amd64` e `aarch64` (Raspberry Pi 4/5 com sistema de 64 bits).

## Primeiro uso

Com a opção `scan_on_start` ligada (padrão), a primeira varredura começa assim que o add-on
inicia. Você também pode clicar em **Varrer agora** no topo da página. Enquanto uma varredura
roda, aparece o botão **Cancelar varredura**: as ferramentas em execução são encerradas e o que
já foi analisado fica salvo no histórico como "Cancelada" (uma varredura cancelada não vira
linha de base para a comparação).

- A **primeira varredura demora mais**: o Trivy baixa a base de vulnerabilidades (algumas
  centenas de MB, guardadas em `/data`) e o código das integrações é baixado do GitHub para
  comparação. As seguintes reaproveitam o cache.
- A primeira varredura é a **linha de base**: nada aparece como "novo". A partir da segunda,
  o relatório destaca o que surgiu e o que foi resolvido.
- Por padrão o auditor roda com **prioridade baixa** e **espera o sistema desocupar** antes das
  etapas pesadas; em Raspberry Pi, considere adicionar `modo_leve` e `horario_fixo` (veja
  [Proteções contra sobrecarga](#proteções-contra-sobrecarga)).
- A detecção de **picos de tráfego** só começa depois de cerca de 1 hora de coleta
  (12 amostras com o intervalo padrão de 5 minutos).

No relatório você encontra:

- cartões com o total por severidade: clique em um ou mais para filtrar os achados **e** a
  tabela de componentes (ficam só os componentes com achados nos níveis escolhidos); clique de
  novo para desmarcar;
- a tabela de componentes com a nota de risco e detalhes (versão, origem, integridade,
  código analisado, tráfego, CVEs). A opção **Esconder componentes sem achados** vem marcada;
  desmarque para ver também os componentes limpos. O seletor **Tipo** mostra só integrações,
frontend, add-ons etc. Os **componentes mais novos vêm primeiro**: a tabela é ordenada pela
  data de descoberta (a primeira varredura em que o auditor viu o componente, mostrada como
  "descoberto em"), com a nota de risco como desempate;
- os achados de um componente: **clique no nome dele na tabela** para abrir uma tela só com
  os achados dele, com filtros por nível. Use **Voltar para o resumo** (ou o voltar do
  navegador); os níveis que estavam marcados no resumo continuam marcados;
- cada achado com componente, tipo, data de descoberta (os achados também vêm do mais novo
  para o mais antigo), arquivo e linha, trecho de código (com segredos
  mascarados), por que é suspeito e o que fazer;
- filtros por texto, "só novos" e "mostrar suprimidos";
- o botão **Ignorar…** em cada achado e o quadrado **Ignorados**, que mostra quantos achados
  estão ignorados e abre a [lista de ignorados](#lista-de-ignorados-e-allowlist) numa aba
  própria (clique de novo, ou em "Voltar para o resumo", para voltar);
- a aba **Histórico de verificações**, com status, duração e totais de cada verificação, 10 por
  página (clique na data para abrir aquele relatório). Ficam guardadas as últimas
  `report_retention` verificações (padrão 10, até 100);
- o botão **Exportar JSON**, que baixa a última varredura completa. Para exportar outras verificações,
  marque-as na aba **Histórico de verificações**: cada linha tem uma caixa de seleção, a do cabeçalho
  seleciona a página inteira e **Selecionar todas as N** seleciona todas as páginas. Com algo marcado, o
  botão vira **Exportar selecionadas (N)** e baixa essas verificações num arquivo só, da mais nova para a
  mais antiga (até 200; **Limpar seleção** volta para a última completa). A seleção continua ao trocar de
  página no histórico enquanto a aba do navegador estiver aberta. A última varredura completa nunca é
  apagada pela limpeza do histórico;
- o seletor de tema **Sistema / Claro / Escuro**;
- o seletor de idioma **EN | PT** (inglês é o padrão). A escolha fica guardada no add-on e
  vale em qualquer navegador. Os achados também aparecem no idioma escolhido (relatórios
  anteriores à versão 0.14.0 ficam em português até a próxima varredura).

## O que é verificado

### Integrações customizadas e frontend (`/config/custom_components` e `/config/www`)

**Análise estática** com o [Semgrep](https://semgrep.dev) (regras próprias) e o
[Bandit](https://bandit.readthedocs.io). A lista de arquivos é montada pelo auditor e passada
explicitamente, então arquivos `*.min.js` e pastas `tests/` (que o Semgrep ignora por padrão)
também são analisados. Quando o Bandit e o Semgrep apontam a mesma linha, fica um achado só.

| Regra | O que procura | Severidade |
|---|---|---|
| `auditor.py.ofuscacao-decodifica-e-executa` | base64/zlib/marshal/hex decodificado e executado | Crítica |
| `auditor.py.download-e-execucao` | conteúdo baixado da rede chegando a `exec`/`eval`/subprocess | Crítica |
| `auditor.py.shell-reverso` | socket redirecionado para um shell | Crítica |
| `auditor.py.acesso-storage-auth` | leitura de `.storage/auth*` (usuários e tokens) ou `.storage/core.config_entries` (credenciais de todas as integrações) | Crítica |
| `auditor.py.eval-dinamico` | `eval`/`exec`/`compile` com dados dinâmicos | Alta |
| `auditor.py.marshal-loads` | carregamento de bytecode | Alta |
| `auditor.py.builtins-indireto` | `getattr(__builtins__, ...)` e afins | Alta |
| `auditor.py.shell-true` | comando executado via shell | Alta |
| `auditor.py.instalacao-de-pacote-em-tempo-de-execucao` | `pip install` feito pela própria integração | Alta |
| `auditor.py.destino-suspeito` | webhooks, pastebins, túneis, bots do Discord e do Telegram | Alta |
| `auditor.py.acesso-secrets-yaml` | leitura direta do `secrets.yaml` | Alta |
| `auditor.py.compara-secrets-yaml` | nome comparado com `secrets.yaml` (quase sempre para pular o arquivo) | Baixa |
| `auditor.codigo.dominio-em-lista-de-ameacas` | domínio citado no código (integrações e cards) que está na lista de ameaças do HaGeZi (*Threat Intelligence Feeds*, versão média, baixada do GitHub a cada 12 horas e comparada aqui dentro), mesmo que o componente ainda não o tenha usado. Só conta nome numa URL ou sozinho entre aspas, não chamadas como `console.info(` | Alta (numa URL); Média (só entre aspas) |
| `auditor.py.acesso-storage` | outros usos da `.storage` (normalmente o arquivo de dados da própria integração) | Baixa |
| `auditor.py.execucao-de-comandos` | `subprocess`, `os.system`, `os.exec*` | Média |
| `auditor.py.carregamento-dinamico-de-modulo` | módulos carregados de caminhos arbitrários | Média |
| `auditor.py.ip-fixo-publico` | IP público fixo no código (fora versões tipo `Chrome/124.0.0.0`, faixas de documentação, a faixa de CGNAT/Tailscale `100.64.0.0/10` e redes em notação CIDR como `52.0.0.0/8`) | Média |
| `auditor.py.tokens-de-acesso` | criação de usuários/tokens do HA | Média |
| `auditor.py.lista-usuarios` | leitura da lista de usuários do HA | Info |
| `auditor.py.blob-codificado` | string longa em base64/hex | Média |
| `auditor.py.url-fixa` | URLs fixas (para conferência) | Informativa |
| `auditor.py.conteudo-github` | arquivos "raw" do GitHub ou gists (normalmente dados; vale saber o que é baixado) | Informativa |
| `auditor.js.ofuscacao-decodifica-e-executa` | `eval(atob(...))` e afins | Crítica |
| `auditor.js.acesso-token-ha` | leitura do token de acesso (`hassTokens`) no navegador | Alta |
| `auditor.js.token-api-local` | token de acesso usado só num `fetch("/api/...")` relativo, para o próprio HA | Baixa |
| `auditor.js.destino-suspeito` | serviços de exfiltração em scripts | Alta |
| `auditor.js.eval-dinamico` | `eval`/`new Function` com dados dinâmicos | Média |
| `auditor.js.codigo-remoto` | script carregado de endereço externo (`import()`, `importScripts()` ou `.src =` com endereço terminado em `.js`/`.mjs`) | Média |
| `auditor.js.ip-fixo-publico` | conexão com IP público fixo (fora a faixa de CGNAT/Tailscale `100.64.0.0/10`) | Média |
| `bandit.*` | outros avisos do Bandit (pickle, TLS desativado...) | o do Bandit (hash fraco, B324, e "0.0.0.0", B104, são sempre Baixa; `yaml.load`, B506, é Baixa com loader seguro ou próprio) |

Repetições da mesma regra no mesmo arquivo aparecem como **um** achado, com o número de
ocorrências e as linhas; arquivos que o Semgrep não conseguiu analisar por completo ficam listados
num achado por componente. Em arquivos grandes, qual regra estoura o tempo varia com a carga da
máquina. Por isso, quando o Semgrep não termina um arquivo e o componente não mudou desde a varredura
anterior, os achados anteriores do Semgrep nesse arquivo continuam no relatório, com a nota "achado da
varredura anterior". Sem isso, um achado e a cadeia que ele formava sumiam numa rodada e voltavam na
seguinte. Só é mantido o que foi achado com as mesmas regras e a mesma versão do Semgrep: quando uma atualização do
auditor muda as regras, um achado que elas não encontram mais (um falso positivo corrigido, por exemplo) sai do relatório.
Se o tempo ou a memória acabou no arquivo, o achado que sai assim não entra em "Resolvidos", porque não foi
conferido; se ele ainda existir, volta como novo quando o Semgrep terminar o arquivo.

**Nova tentativa nos arquivos que estouraram o tempo.** Na passada normal, cada regra tem 30 s por
arquivo. Nos arquivos em que alguma regra passou disso, o Semgrep roda de novo, um arquivo por vez, com
120 s por regra e sempre numa cópia (há arquivos que ele só consegue abrir assim). A fila é um rodízio entre as
varreduras: primeiro os que nunca tiveram a tentativa ou mudaram, depois os que a tiveram há mais tempo.
O resultado de um arquivo que termina fica guardado por até 90 dias (só a regra, a posição e a mensagem de
erro mascarada, sem o código) e é reaproveitado enquanto o arquivo, as regras e o Semgrep não mudarem.
Um arquivo em que duas regras estouram, ou que passa de 5 min, dá lugar ao próximo. A nova tentativa tem
um tempo total por varredura (20 min; 10 min no `modo_leve`) e espera o sistema desocupar, como as outras etapas pesadas (essa espera não sai do tempo reservado). O topo do
relatório e a exportação mostram os modos usados e quantos arquivos foram tentados, terminaram e foram
reaproveitados. A aba Histórico e a exportação mostram também quanto durou cada etapa da varredura.
O arquivo que termina
deixa de aparecer como analisado só em parte; o que não termina, ou não cabe no tempo, continua, e o
achado diz qual dos dois aconteceu. Arquivos com erro de sintaxe ("PartialParsing", "Syntax error") não
mudam com mais tempo e ficam como estão. Quando o arquivo analisado só em parte é igual ao da release
oficial (conferido pela verificação de integridade), o achado diz isso: não esconde nada, mas ajuda a
separar uma biblioteca do autor de um arquivo alterado na sua instalação.

**Arquivos que o Semgrep não lê.** Em alguns cards o Semgrep não entende a sintaxe do arquivo inteiro ("Syntax
error") ou fica sem memória, e nenhuma regra vê nada. Nesses casos o achado diz "Arquivo não analisado pelo
Semgrep" (e não "só em parte") e o auditor procura os sinais principais por texto: `eval`/`Function`, código
remoto, decodificar e executar, token do Home Assistant, destinos suspeitos e IP fixo. É menos preciso e o achado
avisa. Se o arquivo também não for confirmado como igual ao da release oficial, o nível sobe para Médio. Em
"PartialParsing" as regras rodam e só o trecho perto do erro pode escapar.

**Código dentro de pacotes.** Uma integração pode trazer o próprio código e as bibliotecas dentro de `.whl`,
`.zip` ou `.tar.gz`. O auditor abre esses pacotes (inclusive um zip com outra extensão e um pacote dentro de
outro), sem executar nem instalar nada, e passa o código pelas mesmas regras. Bibliotecas comuns usam `eval`,
`subprocess` etc.: isso vai num achado Médio só por componente, com a lista dos pacotes. Um pacote com algo
que uma biblioteca normal não faz (código escondido, baixar e executar, ler segredos ou tokens do HA, `.pyc`)
ganha um achado próprio. O resultado de cada arquivo fica guardado por até 90 dias (só regra e linha, sem o código). A primeira
análise de um pacote grande pode levar mais de uma varredura (até cerca de 20 min em cada; 10 no `modo_leve`); o que faltar, passar
do limite ou estiver protegido por senha aparece como não analisado. Bibliotecas nativas (`.so`) são só
apontadas, e as versões das bibliotecas empacotadas não são comparadas com a base de vulnerabilidades.

**Dependências.** Os `requirements` do `manifest.json` são auditados com o
[pip-audit](https://pypi.org/project/pip-audit/) contra a base [OSV](https://osv.dev). Ele roda
em modo `--no-deps --disable-pip`: só consulta a base e nunca instala nem resolve pacotes, porque
resolver poderia executar `setup.py` de terceiros. Por isso só requisitos com versão exata
(`==`) podem ser auditados; os demais aparecem como informativos. Dependências instaladas de
URL ou repositório git aparecem como Média. O nome de cada requisito (com ou sem versão) também é
comparado com o catálogo de **pacotes maliciosos** da OSV (avisos `MAL-…`, da OpenSSF; só o nome do
pacote é enviado) = Crítica, e com uma lista de pacotes populares para pegar **typosquatting** (um
nome a uma letra de, por exemplo, `requests` ou `aiohttp`) = Média.

**Ofuscação e código compilado.** Além das regras do Semgrep, o auditor procura em cada arquivo
Python: texto montado com `chr()` em sequência, sequências longas de `\xNN`, nomes de variáveis como
`O0O0O0`, linhas de código com mais de 2000 caracteres e dados compactados (`zlib`, `lzma`, `bz2`,
`gzip`, `marshal`) junto com `exec`/`eval`. Também marca arquivos compilados dentro de integrações e
cards: `.pyc` fora de `__pycache__` (o Python importa mesmo sem o `.py`, e nada mais o analisa),
bibliotecas nativas e executáveis (ELF, PE, Mach-O) = Alta.

**Capacidades e cadeias de comportamento.** A partir dos achados, cada componente ganha um perfil de
capacidades, mostrado como selos na tabela de componentes: 🌐 acessa a rede, 🖥️ executa comandos,
🔑 lê segredos ou tokens, ⚙️ executa código dinâmico, 📦 instala pacotes, 🕶️ tem código escondido.
Algumas combinações viram um achado próprio, com as peças e onde cada uma está:

| Cadeia | Severidade |
|---|---|
| Lê credenciais **e** acessa a rede | Crítica |
| Código escondido **e** capacidade perigosa (rede, segredos, comandos, código dinâmico, pacotes) | Crítica |
| Acessa a rede **e** executa código dinâmico | Alta |

Ignorar as peças não esconde a cadeia; se ela for esperada, ignore a própria cadeia. Achados em
arquivos de testes (pasta `tests/`, `test_*.py`, `conftest.py`, `*.test.js`) aparecem sozinhos, mas
não contam para o perfil nem para as cadeias: o Home Assistant não carrega esses arquivos.

**Capacidade nova numa atualização.** O perfil fica guardado por versão. Quando uma atualização traz
uma capacidade que a versão anterior não tinha (por exemplo, a 1.4.3 passa a ler o `.storage/auth`),
o auditor cria o achado Alto "Atualização trouxe capacidade nova", que fica até a próxima
atualização. É o sinal típico de repositório que mudou de mãos ou foi invadido. Regras novas do
próprio auditor não disparam esse aviso: ele só compara quando a versão do componente muda. Se a versão
anterior foi analisada só em parte (por exemplo, código ofuscado que o Semgrep não conseguiu ler inteiro),
o achado é Médio e avisa que a capacidade pode já existir antes e só ter ficado visível agora.

**Sinais de cadeia de suprimentos no GitHub** (componentes do HACS, só leitura, cada repositório no
máximo uma vez por dia): a tag da versão instalada passou a apontar para outro commit = Alta; o
repositório mudou de nome ou de dono desde que o HACS o instalou = Média; o repositório foi
arquivado = Informativa.

**Integridade.** Para cada integração com repositório identificável (pelo HACS, em
`.storage/marketplace.repositories` do Marketplace, antigo HACS, ou pelas URLs do `manifest.json`), o auditor baixa do GitHub a
versão instalada e compara arquivo a arquivo por SHA-256:

- tenta a tag com e sem o prefixo `v` e o commit gravado pelo HACS;
- respeita `zip_release`, `content_in_root` e `persistent_directory` do `hacs.json`;
- quando o HACS não sabe a versão instalada, a referência vem do `manifest.json`, que muitos
  autores esquecem de atualizar. Se os arquivos não baterem com essa versão, o auditor testa também
  as 5 releases mais recentes; se alguma bater arquivo a arquivo, os alertas altos viram um único
  achado Informativo ("Versão do manifest desatualizada") e o componente aparece verificado contra
  essa release;
- quando os arquivos não batem com a versão de referência (mesmo a registrada pelo HACS), o auditor
  testa também as releases mais novas e o branch principal; se alguma bater arquivo a arquivo, vira
  um achado Informativo ("Arquivos de outra versão do repositório oficial", por exemplo instalação
  beta);
- **arquivo alterado** ou **arquivo de código extra** (`.py`, `.js`, binários) = Alta, com o diff
  (ou o início do arquivo) no relatório; arquivo extra que não é código (YAML, JSON, imagens) =
  Baixa; arquivo ausente = Baixa;
- sem repositório identificável (instalação manual) = Baixa; versão não encontrada no
  repositório = Informativa.

**Cards do HACS** (`www/community/<repositório>`) também são conferidos, contra a versão que o HACS
registrou. Cada arquivo instalado é comparado com o de mesmo nome nos anexos da release (inclusive dentro
dos `.zip`, que o HACS instala com subpastas como `chunks/`), em `dist/` ou na raiz do repositório
(de onde o HACS o tira). As cópias `.js.gz` que o HACS cria são
descompactadas e comparadas com o `.js` delas: o Home Assistant serve o `.gz` no lugar do original,
então um `.gz` diferente trocaria o código que roda no navegador. JavaScript alterado ou extra, ou
`.gz` diferente = Alta; outro arquivo alterado ou extra (README, imagem…) = Baixa. Cards sem registro
no HACS não são comparados (a linha diz o motivo).

O HACS não apaga os arquivos da versão anterior ao atualizar. Por isso, um arquivo que não bate com
a versão registrada é procurado nas outras releases do repositório, pelo SHA-256 que o GitHub
informa de cada anexo (sem baixar nada a mais): se bater, vira **Sobra de uma versão anterior**
(pode ser apagado) ou **Arquivo de outra versão** (atualização interrompida), as duas Informativas.
Só a pasta com o nome exato do repositório fica ligada ao registro do HACS; uma pasta que só difere
em maiúsculas (instalação antiga ou manual) aparece como manual.

**Pastas de integrações em `www/`.** Algumas integrações copiam o próprio painel para
`www/<nome>` (por exemplo, a `ha_tracker` para `www/ha-tracker`). Quando o nome da pasta bate com o
domínio ou com o nome do repositório de uma integração (sem diferenciar maiúsculas, `-` e `_`), os
arquivos dela são analisados como parte dessa integração: os achados aparecem nela, contam para as
capacidades e cadeias dela, e a linha mostra "também em: www/<nome>". A integridade continua comparando
só `custom_components/<nome>`. O que sobra em `www/` fora de `community/` fica no componente `www`.

**Arquivos públicos em `/local`.** O Home Assistant publica tudo o que está em `/config/www` no endereço
`/local/…` **sem pedir login**. O auditor procura ali, só pelo nome e pelo tipo (o conteúdo nunca é lido
nem vai para o relatório), arquivos que não deveriam estar públicos:

| Regra | O que procura | Severidade |
|---|---|---|
| `auditor.www.segredos` | `secrets.yaml`, `secrets*.yaml`, `.env` | Crítica |
| `auditor.www.chave-privada` | `id_rsa`, `id_ed25519` e afins, `.key`, `.p12`, `.pfx`, `.ppk`, `.pem` (fora `cert*.pem` e `*chain*.pem`) | Crítica |
| `auditor.www.storage-ha` | pasta `.storage` (usuários, tokens, credenciais) | Crítica |
| `auditor.www.git` | pasta `.git` (o histórico traz versões antigas, inclusive segredos apagados) | Alta |
| `auditor.www.banco` | bancos SQLite (`.db`, `.sqlite`, `.db-wal`…) | Alta |
| `auditor.www.backup` | arquivos compactados (`.tar`, `.tar.gz`, `.tgz`, `.zip`, `.7z`, `.rar`) | Alta |
| `auditor.www.config-ha` | `configuration.yaml`, `automations.yaml`, `known_devices.yaml` e outros da configuração | Alta |
| `auditor.www.log` | logs (`.log`, `.log.1`…) | Média |
| `auditor.www.copia` | cópias esquecidas (`.bak`, `.old`, `.orig`, `.swp`, `~`) | Média |
| `auditor.www.yaml` | outros arquivos YAML | Baixa |

O achado fica no componente dono da pasta (card, integração ou `www`) e mostra o endereço `/local/…`.
Links simbólicos não são seguidos, e cada componente gera no máximo 30 desses achados. Arquivos de
cards que a integridade confirmou iguais aos de uma release oficial (um `secrets.yaml` de exemplo em
`dist/`, o `.zip` da release) ficam de fora: são do autor e já estão públicos no GitHub.

### O próprio Home Assistant

Os achados aparecem na tabela de componentes com o tipo **Sistema**: "configuracao_ha" para a
configuração e "homeassistant" para as versões. Como não dependem de um componente instalado, só
as varreduras completas refazem essas verificações; as parciais repetem o resultado da última
completa.

**Configuração.** O auditor lê o `configuration.yaml` e o que ele inclui (`!include`,
`!include_dir_*` e os pacotes de `homeassistant: packages:`), sem sair de `/config` e sem ler o
`secrets.yaml` (esse só serve para mascarar). Nenhum valor vai para o relatório: um segredo
aparece só como arquivo, linha e nome da chave.

| Regra | O que indica | Severidade |
|---|---|---|
| `auditor.ha.redes-confiaveis-amplas` | provedor `trusted_networks` que deixa entrar sem senha quem vem de qualquer endereço (`0.0.0.0/0`) ou de uma faixa pública | Crítica (qualquer endereço) / Alta |
| `auditor.ha.proxy-confiavel-amplo` | `use_x_forwarded_for` com `trusted_proxies` aberto para qualquer endereço ou faixa pública: dá para fingir outro IP | Alta (qualquer endereço) / Média |
| `auditor.ha.senha-api-legada` | provedor `legacy_api_password` ou `api_password`: uma senha única, sem usuário, com acesso de administrador | Alta |
| `auditor.ha.segredo-no-yaml` | senha, token ou chave escritos direto num arquivo YAML da configuração, fora do `secrets.yaml` (um achado por arquivo, com as chaves e linhas). Arquivos `.json` incluídos, como o `SERVICE_ACCOUNT.json` do Google Assistant, são de credencial por natureza e ficam de fora | Média |
| `auditor.ha.comando-com-template` | `shell_command` ou `command_line` com template no comando: um valor vindo de fora pode virar um comando extra | Média |
| `auditor.ha.cors-qualquer-origem` | `cors_allowed_origins` com `"*"` | Média |
| `auditor.ha.login-sem-tela` | `trusted_networks` com `allow_bypass_login`: quem está na rede local entra sem tela de login | Média |
| `auditor.ha.sem-bloqueio-ip` | sem `login_attempts_threshold` (o padrão do HA não bloqueia ninguém) ou `ip_ban_enabled: false` | Baixa com proxy reverso ou certificado próprio / Informativa |

Desde o HA 2026.12, as opções de `http:` (bloqueio de IP, proxy reverso, CORS) são ajustadas pela
interface e ficam em `.storage/http`; depois que o HA migra o `http:` do YAML para lá, o do YAML é
ignorado. Quando esse arquivo existe, o auditor confere as opções dele (a configuração pendente, se
houver e não tiver falhado; senão, a estável) no lugar do YAML.

Os arquivos de fora do `configuration.yaml` (ESPHome, painéis em YAML) não são lidos.

**Versões e avisos de segurança.** Pela API do Supervisor, o auditor lê as versões do Core, do OS e
do Supervisor, e gera um achado **Baixo** para cada atualização pendente. Depois, consulta na
[OSV](https://osv.dev) os avisos de segurança do Home Assistant Core que afetam a versão instalada
(os avisos do GitHub do `home-assistant/core`). A consulta envia só o nome do pacote
(`homeassistant`) e a versão. Cada aviso vira um achado com a severidade do próprio aviso e a
versão que corrige. Os alertas de `alerts.home-assistant.io` não entram: o próprio HA já os mostra
em Configurações → Reparos.

**Usuários e tokens (opção `verificar_usuarios`, desligada por padrão).** Lê o `.storage/auth` e
os arquivos dos módulos de verificação em duas etapas (`auth_module.totp` e `auth_module.notify`).
São os arquivos mais sensíveis da instalação, por isso a leitura copia só uma lista fechada de
campos e descarta o resto na hora:

- **usuários:** nome, se é dono, se está ativo, se é administrador e se tem login com senha;
- **tokens:** tipo, nome do cliente, data de criação e último uso;
- **MFA:** só quais usuários têm um módulo configurado.

O token, a chave de assinatura (`jwt_key`), o último IP usado, os nomes de login, o hash da senha
e os segredos do MFA nunca saem da função de leitura. Com a opção desligada, esses arquivos nem são
abertos. Os achados aparecem no componente "usuarios_ha" e trazem os nomes dos usuários e dos
clientes dos tokens (por exemplo, "Node-RED"), que vão junto quando você exporta o relatório.

| Regra | O que indica | Severidade |
|---|---|---|
| `auditor.ha.admin-sem-mfa` | administradores com login por senha e sem verificação em duas etapas | Média |
| `auditor.ha.token-sem-uso` | token de longa duração nunca usado (criado há mais de 30 dias) ou sem uso há mais de 90 dias | Baixa |
| `auditor.ha.usuario-inativo` | usuário ativo, com login por senha, sem acesso há mais de 6 meses | Baixa |
| `auditor.ha.tokens-longa-duracao` | lista dos tokens de longa duração (cliente, usuário, criação e último uso), para conferir se reconhece cada um | Informativa |
| `auditor.ha.muitos-admins` | mais de 3 administradores | Informativa |

### Outros add-ons (via API do Supervisor)

O próprio Security Auditor fica de fora (permissões, código, imagem e tráfego): ele se
identifica por `/addons/self/info`. As permissões dele estão explicadas em
[Permissões pedidas e por quê](#permissões-pedidas-e-por-quê).

**Permissões e estado**, lidos de `/addons/<slug>/info`:

| Situação | Severidade |
|---|---|
| `docker_api` | Crítica |
| `full_access`, `host_pid`, módulos de kernel, capacidades como `SYS_ADMIN`/`SYS_MODULE`/`SYS_PTRACE`, AppArmor desativado, modo de proteção desligado, papel `admin` no Supervisor | Alta |
| `host_network`, D-Bus do host, API do Home Assistant, papel `manager`, nota de segurança ≤ 2 | Média |
| `auth_api`, papéis `backup`/`homeassistant`, outras capacidades, nota 3, atualização pendente | Baixa |
| Acesso a dispositivos, perfil AppArmor genérico, add-on local ou de terceiros | Informativa |

**Portas e opções.** Também a partir de `/addons/<slug>/info`. As opções podem ter senhas: elas são
comparadas só em memória, e o relatório mostra só o nome da opção.

| Regra | O que indica | Severidade |
|---|---|---|
| `auditor.addon.senha-fraca` | opção de senha com valor da lista das mais comuns (`admin`, `123456`…) num add-on com porta aberta | Alta |
| `auditor.addon.ssh-senha` | add-on de SSH com a porta 22 aberta e login por senha | Média |
| `auditor.addon.samba-redes-amplas` | Samba com `allow_hosts` fora da rede local | Média |
| `auditor.addon.samba-smb1` | Samba com `compatibility_mode` (liga o SMB1) | Média |
| `auditor.addon.porta-sensivel` | porta de SSH, Telnet, FTP, SMB, MQTT sem TLS, banco de dados, VNC, RDP, API do Docker ou Portainer publicada no host | Baixa |
| `auditor.addon.ssh-compatibilidade`, `auditor.addon.ssh-encaminhamento` | SSH com algoritmos antigos ou encaminhamento de portas ligado | Baixa |
| `auditor.addon.portas-abertas` | outras portas publicadas no host | Informativa |

**Código-fonte.** O auditor procura o código do add-on no GitHub (repositório do campo `url`
e repositório da loja), tentando a tag da versão instalada e, por último, o `HEAD`. Se o código
analisado for de outra versão, o relatório avisa. Ele avalia o `map` do `config.yaml`
(`/config` com escrita = Alta, porque permite instalar uma integração e executar código dentro
do HA Core) e aplica as regras abaixo ao Dockerfile e aos scripts, além das regras Python/JS:

| Regra | O que procura | Severidade |
|---|---|---|
| `auditor.sh.decodifica-e-executa` | comando em base64 decodificado e executado | Crítica |
| `auditor.sh.shell-reverso` | `/dev/tcp`, `nc -e`, `socat exec:` | Crítica |
| `auditor.sh.baixa-e-executa` | `curl ... \| sh` | Alta |
| `auditor.sh.token-supervisor-externo` | `SUPERVISOR_TOKEN` enviado a host que não é o Supervisor | Alta |
| `auditor.sh.acesso-sensivel` | leitura de `secrets.yaml` ou `.storage/auth` | Alta |
| `auditor.sh.destino-suspeito` | serviços de exfiltração | Alta |
| `auditor.sh.tls-desativado` | `curl -k`, `wget --no-check-certificate` (fora testes em `127.0.0.1`/`localhost`) | Média |
| `auditor.docker.add-de-url` | `ADD https://...` sem verificação de hash | Baixa |
| `auditor.sh.permissao-777` | `chmod 777` | Baixa |

**Imagens.** O [Trivy](https://trivy.dev) varre a imagem de cada add-on **direto no
registro** (ghcr.io, Docker Hub...), sem daemon Docker, procurando CVEs e segredos embutidos.
As CVEs viram um achado por add-on: Alta se há CVE crítica com correção disponível, Média se há
CVE alta com correção, Baixa se as críticas/altas ainda não têm correção. Segredos embutidos
viram achados Alta separados. Add-ons construídos localmente não têm imagem no registro.

**Tráfego.** Um coletor em segundo plano grava CPU, memória e rede (rx/tx) de cada add-on a cada
`stats_interval_minutes`. Um **pico de envio** é registrado quando a taxa passa, ao mesmo tempo,
de: média + 4 desvios-padrão do próprio add-on nos últimos 7 dias, 3× a média e 50 KiB/s. Os
picos aparecem uma vez, na varredura seguinte (Média; Alta se ≥ 20× a média e ≥ 1 MiB/s). Na varredura
depois dessa eles somem sem entrar em "Resolvidos": o intervalo passou, nada foi corrigido.

### Perguntar à IA (opcional)

Com `ia_provedor` em `gemini` ou `claude` e `ia_chave_api` preenchida, os achados cujo trecho de
código tem uma URL ou um IP ganham o botão **Perguntar à IA sobre <host>**, um por host (até 5). O
auditor pergunta ao modelo escolhido se o host é conhecido como malicioso, suspeito ou provavelmente
seguro e mostra o veredito com uma explicação curta. É o único recurso que manda algo para fora do
add-on, por isso segue regras estritas:

- vem **desligado** e só roda quando você clica no botão;
- envia **só o host** (nome de domínio ou IP; nada de contagens, componentes, caminhos, tokens ou
  configuração), e só de hosts que aparecem nos achados do relatório mais recente. De
  `https://usuario:senha@api.exemplo.com/v1?token=…` sai só `api.exemplo.com`; caminho, query (onde
  ficam tokens) e usuário/senha ficam de fora. IPs da rede local (192.168.x, 10.x, 127.x…), nomes
  locais (`.local`, `localhost`…) e endereços de documentação não são oferecidos;
- a conexão só aceita o host do provedor escolhido, e a chave nunca aparece nos logs.

**Dados públicos que vão junto.** Antes de perguntar, o auditor junta dados públicos do host e manda
para a IA como evidência; eles também aparecem no diálogo, abaixo da resposta:

- **DNS**, consultado pelo DNS que a sua casa já usa (nenhum destino novo): IPs, cadeia de CNAME,
  servidores de nome e se o domínio tem MX, SPF e DMARC (o TTL fica de fora: o cache da casa mostra
  só o tempo que falta, o que enganaria a IA). O texto dos registros TXT não é
  enviado. Se o seu filtro de DNS (AdGuard, Pi-hole) bloquear o domínio (`0.0.0.0` ou NXDOMAIN), a
  IA é avisada, para não concluir que ele não existe. A consulta é feita em Python (`dnspython`), sem
  rodar `dig`;
- **registro (RDAP)**, o "whois" moderno: data de registro (e há quantos dias), expiração,
  registrador e status do domínio; para um IP, a rede, a organização dona e o país. O servidor é o
  indicado pela lista oficial da IANA (`data.iana.org/rdap`, guardada por uma semana), e só sai o
  domínio registrado (ex.: `exemplo.com.br`) ou o IP.

Um domínio registrado há poucos dias, CNAME para serviços de túnel ou hospedagem
gratuita e ausência de MX/SPF num domínio que diz ser de uma empresa são sinais que a IA leva em
conta.

A resposta fica guardada e aparece como selo "IA: …" ao lado do botão; clicar de novo mostra a
resposta guardada sem custo, e **Perguntar de novo** consulta o provedor outra vez. A resposta é a
opinião de um modelo de linguagem, baseada no que ele aprendeu no treinamento: pode errar, não
conhece domínios muito novos e não gera achados nem decide nada sozinha. Para IP solto a resposta
costuma ser "desconhecido", porque IPs mudam de dono com frequência. Com `ia_pesquisa_web` ligada, a
IA antes pesquisa o host na web (a busca do próprio provedor: a da Anthropic no Claude, a do Google no
Gemini), o que ajuda com domínios e IPs novos; a resposta guardada mostra "+ web" ao lado do modelo.
O uso é cobrado pelo provedor, na sua conta.

## Opções

| Opção | Padrão | Descrição |
|---|---|---|
| `scan_interval_hours` | `24` | Intervalo entre varreduras agendadas. `0` desativa o agendamento (só o botão). |
| `scan_on_start` | `true` | Varre logo que o add-on inicia. |
| `modo_execucao` | `prioridade_baixa`, `aguardar_folga` | Proteções contra sobrecarga, combináveis. Veja [Proteções contra sobrecarga](#proteções-contra-sobrecarga). |
| `horario_varredura` | `03:30` | Horário diário (HH:MM, fuso do HA) usado com o modo `horario_fixo`. |
| `memoria_minima_mb` | `500` | Memória livre mínima para o modo `aguardar_folga`. A varredura de imagens exige o valor inteiro; as demais etapas pesadas, a metade. |
| `carga_maxima_por_cpu` | `1.5` | Carga média de 1 minuto por núcleo acima da qual o modo `aguardar_folga` espera. |
| `log_level` | `info` | `debug`, `info`, `warning` ou `error`. |
| `github_token` | vazio | Token do GitHub **sem nenhum escopo**, só para subir o limite da API de 60 para 5000 requisições/hora. Recomendado com muitas integrações que usam `zip_release`. Nunca é registrado em log. |
| `report_retention` | `10` | Quantos relatórios guardar. |
| `addons_scan` | `true` | Audita os outros add-ons (permissões, código, imagens, tráfego). |
| `image_scan` | `true` | Varre as imagens com o Trivy. É a etapa mais demorada; consome banda e espaço em `/data`. |
| `image_scan_skip` | `[]` | Slugs de add-ons cujas imagens não devem ser varridas (ex.: `core_mosquitto`). |
| `stats_interval_minutes` | `5` | Intervalo de coleta de CPU/memória/rede. `0` desativa. |
| `limite_arquivo_mb` | `6` | Tamanho máximo (1 a 64 MB) de cada arquivo na análise de código. Maiores aparecem como "Arquivo grande não analisado". Mais alto deixa a varredura mais lenta e usa mais memória. |
| `lista_comunitaria` | `true` | Baixa e usa a [lista negra comunitária](#lista-negra) assinada. |
| `verificar_usuarios` | `false` | Lê o `.storage/auth` para verificar [usuários e tokens](#o-próprio-home-assistant): MFA dos administradores, tokens esquecidos e usuários inativos. |
| `verificar_instalacoes` | `true` | Verificar instalações e atualizações logo em seguida. Veja [Instalações e atualizações](#instalações-e-atualizações). |
| `intervalo_verificacao_minutos` | `2` | De quanto em quanto tempo (1 a 60 minutos) o auditor olha o que está instalado. É uma conferência leve; só varre quando algo mudou. |
| `aviso_nivel_minimo` | `alta` | Nível mínimo que gera notificação depois de uma instalação ou de uma atualização: `critica`, `alta`, `media`, `baixa` ou `desligado` (sem notificação). |
| `ia_provedor` | `desligado` | IA usada pelo botão **Perguntar à IA** dos achados: `desligado`, `gemini` ou `claude`. Veja [Perguntar à IA](#perguntar-à-ia-opcional). |
| `ia_chave_api` | | Chave da API do Google AI Studio (Gemini) ou do Claude Console (Claude). O uso é cobrado pelo provedor, na sua conta. |
| `ia_modelo` | | Modelo usado; vazio = `gemini-3.5-flash-lite` (Gemini) ou `claude-opus-5-5` (Claude). |
| `ia_pesquisa_web` | `false` | A IA pesquisa o host na web antes de responder (relatórios de abuso, listas de bloqueio, quem o opera). Respostas melhores para domínios e IPs novos, mas cada consulta custa mais. A busca é feita pelo provedor, que só recebe o host. |
| `allowlist` | `[]` | Exceções; veja abaixo. |

## Proteções contra sobrecarga

O HA OS não permite limitar a CPU ou a memória de um add-on, então o próprio auditor se
contém. Em **`modo_execucao`** você adiciona quantos modos quiser; eles se combinam. Lista
vazia = sem proteções (a varredura fica mais rápida, mas pode pesar no HA).

| Modo | O que faz | Custo |
|---|---|---|
| `prioridade_baixa` | O auditor e tudo o que ele inicia (Semgrep, Bandit, pip-audit, Trivy) rodam com prioridade mínima de CPU (`nice 19`) e de disco (classe "ociosa": só usa o disco quando ninguém mais está usando). | Nenhum perceptível. |
| `modo_leve` | Semgrep com 1 processo e teto de 768 MB de memória; Trivy com paralelismo 1; pausa de 2 s entre componentes. | Varredura bem mais lenta. Recomendado em Raspberry Pi e máquinas com pouca memória. |
| `aguardar_folga` | Antes de cada etapa pesada (análise estática, código dos add-ons, cada imagem), confere a carga e a memória livre **do host**. Se passar de `carga_maxima_por_cpu` ou ficar abaixo de `memoria_minima_mb`, espera (até 10 min, checando a cada 30 s). Se não desocupar, **adia** a etapa e registra o achado informativo "Etapa adiada"; ela roda na próxima varredura. | A varredura pode ficar incompleta em horários de pico. |
| `horario_fixo` | A varredura agendada passa a rodar **uma vez por dia** em `horario_varredura`, no fuso do HA, em vez de a cada `scan_interval_hours` contados do início do add-on. O botão "Varrer agora" continua funcionando a qualquer hora. | Nenhum. |

Combinações úteis:

- **Padrão** (`prioridade_baixa` + `aguardar_folga`): bom para a maioria das instalações.
- **Raspberry Pi**: os quatro modos, com `horario_varredura` numa hora calma (madrugada).
- **Máquina folgada que você quer varrer rápido**: só `prioridade_baixa`.

O topo do relatório mostra quais proteções estão ativas e, com `horario_fixo`, o horário da
próxima varredura.

Limitações:

- O Docker põe cada container num grupo de CPU próprio. A prioridade baixa vale dentro do
  container e no disco, mas **não garante sozinha** que o HA Core fique com a CPU quando os dois
  disputam; por isso os outros modos existem.
- Com `scan_on_start` ligado, a varredura de inicialização ignora o `horario_fixo`. Desligue
  `scan_on_start` para que as varreduras automáticas rodem só no horário escolhido.
- A carga do host inclui o que o próprio auditor acabou de fazer; com o limite padrão
  (1,5 por núcleo), as etapas do auditor sozinhas não costumam disparar a espera.

## Instalações e atualizações

Com `verificar_instalacoes` ligado (padrão), a cada `intervalo_verificacao_minutos` (padrão 2) o
auditor tira uma foto leve do que está instalado: nome, tamanho e data de cada arquivo em
`custom_components/<nome>` e `www/community/<nome>` (sem ler o conteúdo) e a versão de cada add-on
(`GET /addons`). Quando algo é **instalado, atualizado ou removido**, ele espera a foto parar de
mudar (o HACS grava os arquivos aos poucos, então a varredura começa na conferência seguinte) e roda
uma **varredura só desse componente**, que leva segundos. O resto do relatório vem da última
varredura completa. A varredura aparece no histórico como "Instalação/atualização: nome (novo)".
Se uma varredura completa rodar antes disso (por exemplo a do início, quando o auditor reinicia
junto com outras atualizações), ela avisa sobre o que mudou do mesmo jeito. Se a varredura do
componente falhar, ele tenta de novo nas conferências seguintes (até 3 vezes); depois disso, a
próxima varredura completa analisa e avisa.

Depois ele **avisa no HA**:

- uma **notificação** (o sino) quando o componente tem achados a partir de `aviso_nivel_minimo`
  (padrão: alta e crítica) ou aparece na lista negra, com os principais achados e um link para o
  relatório. Cada componente tem a sua notificação, substituída na próxima atualização;
- o **evento `security_auditor_alerta`**, sempre, para cada componente verificado, para você montar
  as suas automações (por exemplo, um aviso no celular):

```yaml
automation:
  - alias: Avisar sobre instalações suspeitas
    triggers:
      - trigger: event
        event_type: security_auditor_alerta
        event_data:
          alerta: true
    actions:
      - action: notify.mobile_app_meu_celular
        data:
          title: Security Auditor
          message: >-
            {{ trigger.event.data.componente }} {{ trigger.event.data.versao or '' }}
            ({{ trigger.event.data.mudanca }}): {{ trigger.event.data.achados.critical }} crítico(s),
            {{ trigger.event.data.achados.high }} alto(s)
            {{- ', na lista negra' if trigger.event.data.lista_negra else '' }}.
```

Dados do evento: `tipo` (`integracao`, `frontend`, `addon`), `componente`, `mudanca` (`novo` ou
`atualizado`), `versao`, `achados` (contagem por nível: `critical`, `high`, `medium`, `low`,
`info`), `lista_negra`, `alerta` (se atingiu o nível da notificação) e `scan_id`.

O que saber:

- O auditor **avisa, não bloqueia**: quando ele varre, os arquivos já estão no disco. Se o HA for
  reiniciado nesse intervalo, o código da integração roda antes da verificação. Bloquear exigiria
  escrever no `/config` ou interceptar o HACS, contra o princípio de que o auditor nunca pode virar o
  maior risco da instalação.
- Só rodam as etapas que olham o próprio componente (lista negra, análise estática, dependências,
  integridade, permissões, código e imagem dos add-ons). Picos de tráfego ficam para a
  varredura completa.
- Arquivos de `www/` fora de `community/` não são vigiados (mudam muito, ex.: fotos de câmera); a
  varredura completa continua verificando-os. Uma pasta `www/<nome>` ligada a uma integração é
  analisada de novo junto com ela quando a integração é atualizada.
- Um componente atualizado **durante** uma varredura completa fica "não verificada: atualizado durante a
  varredura" na integridade dessa varredura: comparar arquivos novos com a versão antiga do registro daria
  "arquivo diferente da release" por engano. A verificação de instalações compara de novo assim que a
  varredura termina.
- Componentes ignorados com **Ignorar…** na linha deles não são varridos nem avisados; os
  tirados da tabela com **Excluir…** também não, enquanto os arquivos continuarem iguais (veja a
  [lista de ignorados](#lista-de-ignorados-e-allowlist)).
- Se já houver uma varredura em andamento, a verificação espera ela terminar. Sem um relatório
  completo anterior, a primeira verificação vira uma varredura completa.

## Lista de ignorados e allowlist

Use para silenciar falsos positivos que você já revisou. A lista abre numa aba própria ao clicar no
quadrado **Ignorados**, ao lado dos cartões de nível. **Achados ignorados continuam no
relatório** (marque "Mostrar suprimidos"); eles só deixam de contar nos totais, nos sensores
e na nota de risco. Assim nada some em silêncio. Há dois jeitos de ignorar, e os dois valem
juntos:

**Pela interface (lista de ignorados).** Em cada achado do relatório mais recente, clique em
**Ignorar…**, escolha o alcance e escreva o motivo:

| Alcance | O que deixa de contar |
|---|---|
| Só este achado | Apenas esse achado (identificado pela impressão digital: componente, regra, arquivo e trecho). Se o código mudar, ele volta a aparecer. |
| Esta regra neste arquivo | Todos os achados da regra naquele arquivo. |
| Esta regra em todo o componente | Todos os achados da regra no componente. |
| Esta regra em todos os componentes | A regra inteira, em qualquer componente. |

Para ignorar vários achados de uma vez, marque as caixas deles na tela de achados do componente
(**Selecionar todos** marca os visíveis) e use **Ignorar selecionados (n)…**: eles viram um único
item da lista, e cada um funciona como "Só este achado" (achados iguais continuam escondidos; os
novos aparecem).

Também dá para ignorar a partir da **tabela de componentes**:

- **Ignorar achados…** na linha de um componente ignora **os achados atuais do componente** nos
  níveis que você marcar (um, vários ou **Todos os níveis**). Um achado igual a um deles continua
  escondido; achados novos continuam aparecendo, e o componente continua sendo analisado. Os níveis
  marcados nos cartões já vêm selecionados.
  A mesma opção fica na tela de achados do componente, como **Ignorar achados por nível…** no topo
  da lista.
- **Ignorar…** na linha de um componente tira o componente **da varredura** (veja abaixo).
- Com um ou mais níveis marcados nos cartões, aparece **Ignorar estes níveis…**. Ele ignora **os
  achados que existem agora** nos níveis escolhidos, em todos os componentes, num único item da
  lista ("37 achados atuais"). Um achado igual a um deles continua escondido nas próximas
  varreduras, mas **achados novos nesses níveis continuam aparecendo**. Pede confirmação. **Todos
  os níveis** também é aceito (todos os achados atuais). (Itens de nível criados antes da 0.21.0 são regras e
  escondem também os achados futuros; remova e ignore de novo para mudar.)

Itens restritos a níveis mostram os níveis na coluna **Alcance** da lista.

**Ignorar o componente pula a verificação.** **Ignorar…** na linha de um componente (pede um
motivo e mostra um aviso) faz o componente **deixar de ser analisado**: nenhuma ferramenta roda
nele e ele **sai da tabela de componentes**; aparece só na lista de ignorados, como "o componente
inteiro · não é analisado". Use para os seus próprios apps e os que você considera confiáveis; é
por sua conta. Para voltar a analisar, remova o item da lista: ele volta para a tabela na hora,
com um aviso, e é analisado na próxima varredura. Os outros jeitos de ignorar (um achado, uma
regra, um arquivo, níveis) nunca pulam a verificação; só deixam de contar o que foi ignorado.

**Excluir…** na linha de um componente serve para componentes que você já removeu do HA, mas cujos
arquivos ficaram no disco (remover uma integração em **Configurações → Dispositivos e serviços**
apaga só a configuração; quem apaga os arquivos é o HACS). O componente sai da tabela e da
varredura sem entrar na lista de ignorados e **volta sozinho** se for reinstalado ou atualizado (os
arquivos mudam). Se os arquivos sumirem, a exclusão é apagada, e uma instalação futura é analisada
normalmente. O auditor nunca apaga arquivos: o `/config` é só leitura. Os componentes excluídos
ficam listados abaixo da tabela de componentes, com **Restaurar**.

Nos outros casos (só alguns níveis, só uma regra, um arquivo ou um achado) vale o mesmo: o
componente continua sendo analisado e só os achados ignorados deixam de contar.
Se um achado ignorado com "só este achado" mudar (o trecho de código for alterado, por
exemplo), ele vira outro achado e volta a contar.

O motivo de cada item da interface pode ser alterado com **Editar** na lista.

Também dá para incluir manualmente em **Lista de ignorados → Incluir na lista…** (componente,
regra, arquivo e níveis, com curingas) e tirar com **Remover** ou com **Deixar de ignorar** no próprio
achado. A mudança vale **na hora** para o relatório mais recente e para os sensores, sem precisar
varrer de novo, e também para as próximas varreduras. Relatórios antigos do histórico não são
alterados. A lista fica em `/data/auditor.db` e entra no backup do add-on. Por segurança, não é
aceito componente `*` com regra `*` sem arquivo (isso ignoraria tudo).

**Pela configuração (allowlist).** A opção `allowlist` continua funcionando e aparece na lista
de ignorados com a origem "Configurações"; essas entradas só podem ser removidas na aba
**Configuração** do add-on. Cada entrada tem:

- `component`: nome da integração, slug do add-on ou `*` (qualquer);
- `rule`: id da regra (o relatório mostra), aceita curingas como `bandit.*` ou `*`;
- `path` (opcional): curinga do arquivo, como aparece no relatório;
- `reason`: por que é aceitável (aparece no relatório).

Exemplo (modo YAML das opções):

```yaml
allowlist:
  - component: ping_customizado
    rule: auditor.py.execucao-de-comandos
    reason: Chama o ping do sistema, revisado em 12/11/2026
  - component: minha_integracao
    rule: auditor.integridade.arquivo-extra
    path: custom_components/minha_integracao/cache/*
    reason: A integração grava cache na própria pasta
  - component: "*"
    rule: auditor.py.url-fixa
    reason: Não quero ver URLs fixas
```

## Lista negra

Componentes **reportados** como maliciosos, comprometidos, vulneráveis, abandonados ou com
telemetria não declarada ganham o selo **Lista negra** na tabela de componentes e um achado com
o motivo, as versões afetadas e os links de evidência. É um relato, não um veredito: confira as
evidências antes de decidir. Tudo fica na aba **Lista negra**.

### Lista pessoal

Para marcar o que você mesmo quiser, sem assinatura nem evidência:

1. Abra a aba **Lista negra → Adicionar item…**, ou, na tela de um componente, clique em
   **Adicionar à lista negra…** (já vem com o tipo, o GitHub, o nome e, em add-ons, a imagem).
2. Escolha o nível e a categoria, escreva o motivo e salve.
3. Clique em **Varrer agora**: os selos são calculados na varredura.

Na mesma aba dá para **Editar** e **Remover** os itens. Eles ficam guardados no banco do add-on
(`/data`, que entra no backup dele); não é preciso criar pasta nem arquivo no `/config`.

Campos do formulário:

| Campo | Para quê |
|---|---|
| Tipo | Integração, Frontend, Add-on ou qualquer um |
| Repositório do GitHub | `dono/repo`; correspondência forte (prefira este) |
| Nome | Domínio da integração, pasta do card ou slug do add-on; aceita `*`. Sozinho gera "possível correspondência" |
| Imagem do add-on | Ex.: `ghcr.io/dono/{arch}-addon-x` (`{arch}` vale qualquer arquitetura); correspondência forte |
| Versões afetadas | Faixa no formato do pip, ex.: `<1.4.2` ou `>=1.0,<1.2`; vazio = todas |
| Nível | Crítica, Alta, Média ou Aviso |
| Categoria | Malicioso, Comprometido, Vulnerável, Abandonado, Telemetria, Removido de loja, Incompatível |
| Motivo e evidências | O que acontece e, se quiser, links `https://` (um por linha) |

É preciso informar o GitHub, o nome ou a imagem. Para descobrir o GitHub ou o nome de um
componente, veja a linha dele na tabela de componentes (`repositorio: dono/repo`).

### Lista comunitária

Mantida em [diogocaseca/ha-security-blocklist](https://github.com/diogocaseca/ha-security-blocklist).
Além dos relatos da comunidade, ela inclui a **lista de removidos do HACS** (repositórios tirados
da lista padrão: crítico, blacklist, removido, abandonado) e a **lista de bloqueados do Home
Assistant** (versões de integrações que o próprio HA não carrega). O achado mostra a fonte de
cada item. É baixada a cada varredura (no máximo a cada 6 horas) e somada à pessoal; a opção
`lista_comunitaria` (ligada por padrão) a desliga. A aba **Lista negra** mostra quantos itens ela
tem, a data da lista, a última busca e a chave da assinatura.

Ela só é usada se estiver **assinada** pelo mantenedor (Ed25519; a chave pública vem embutida
no add-on). Uma lista com assinatura inválida, de chave desconhecida, com formato errado ou mais
antiga que a cópia local é recusada, e o auditor continua com a cópia anterior. O download é do
arquivo inteiro, sem enviar nada sobre a instalação. No log:

```
INFO  Lista negra comunitária atualizada: 560 item(ns), lista de 2026-11-13, assinatura OK (chave 539f9e99d82adfd9)
WARNING Lista negra comunitária: lista recusada: assinatura inválida (...); mantendo a cópia anterior
```

Se a lista nunca pôde ser baixada, o relatório mostra "Lista negra comunitária indisponível"
(informativo); se a cópia local passar de 7 dias porque as atualizações estão falhando,
"Lista negra comunitária desatualizada".

**Para sugerir um item para todos**, abra uma issue *Relatar um componente* ou um Pull Request
no [repositório da lista](https://github.com/diogocaseca/ha-security-blocklist/blob/main/README.pt-BR.md#como-adicionar-um-item),
que tem o passo a passo completo.

### Como a correspondência é feita

| Correspondência | Selo | Severidade |
|---|---|---|
| Mesmo repositório do GitHub (HACS, manifest ou loja de add-ons) ou mesma imagem | **Lista negra** (vermelho) | a do item |
| Domínio de uma integração bloqueada pelo Home Assistant | **Lista negra** (vermelho) | a do item |
| Só pelo nome | **Lista negra?** (amarelo), "possível correspondência" | um nível abaixo |
| Nome igual, mas o componente tem outro repositório | nenhum (é outro projeto) | — |
| Versão instalada fora da faixa de versões | nenhum (já corrigido) | — |

Para ver só os componentes marcados, use **Só lista negra** no cabeçalho da tabela de
componentes (aparece quando há algum).

Itens com erro são ignorados e geram o achado "Lista negra com erro", dizendo qual item e por
quê; o resto da lista continua valendo. A lista só **acrescenta** avisos: ela não libera nem
esconde nada, e a comparação é toda local.

## Sensores

Depois de cada varredura (e a cada 15 minutos, porque estados criados por API não sobrevivem a
um reinício do Core), o add-on publica:

| Entidade | Conteúdo |
|---|---|
| `sensor.security_auditor_alertas_criticos` | achados críticos não suprimidos |
| `sensor.security_auditor_alertas_altos` | achados altos |
| `sensor.security_auditor_alertas_medios` | achados médios |
| `sensor.security_auditor_alertas_baixos` | achados baixos |
| `sensor.security_auditor_novos_achados` | achados novos desde a varredura anterior |
| `sensor.security_auditor_ultima_varredura` | data/hora da última varredura (`timestamp`) |
| `sensor.security_auditor_status` | `ocioso`, `varrendo`, `concluida`, `cancelada` ou `falhou` (esses valores não mudam com o idioma; os nomes dos sensores seguem o idioma escolhido na interface) |

Exemplo de automação:

```yaml
automation:
  - alias: Avisar sobre achados novos de segurança
    triggers:
      - trigger: numeric_state
        entity_id: sensor.security_auditor_novos_achados
        above: 0
    actions:
      - action: notify.notify
        data:
          title: Security Auditor
          message: >-
            {{ states('sensor.security_auditor_novos_achados') }} achado(s) novo(s).
            Altos: {{ states('sensor.security_auditor_alertas_altos') }},
            críticos: {{ states('sensor.security_auditor_alertas_criticos') }}.
```

## Severidades e nota de risco

| Severidade | Significado |
|---|---|
| **Crítica** | Padrão típico de código malicioso (ofuscação + execução, roubo de credenciais, shell reverso) ou permissão que dá controle total do host. Revise já. |
| **Alta** | Muito incomum em componentes legítimos, ou arquivo diferente da release oficial. |
| **Média** | Pode ser legítimo, mas amplia muito o estrago se o componente for comprometido. |
| **Baixa** | Vale saber; raramente exige ação. |
| **Informativa** | Contexto (URLs usadas, etapas que não puderam rodar). |

A **nota de risco** de cada componente (0 a 100) soma 40 por crítica, 15 por alta, 5 por média
e 1 por baixa, sem contar suprimidos. Ela só ordena o que revisar primeiro; **não é uma
probabilidade de o componente ser malicioso**.

## Permissões pedidas e por quê

O auditor foi desenhado para não virar o maior risco da sua instalação. Ele pede só o
necessário:

| Permissão | Por quê |
|---|---|
| `map: homeassistant_config` **somente leitura** em `/config` | Ler integrações, `www/`, o registro do Marketplace/HACS (`.storage/marketplace.*` ou `.storage/hacs.*`) e o `secrets.yaml` (este último só para mascarar os valores; veja [Segredos](#segredos)). Não é possível escrever em `/config`. |
| `hassio_api: true` com `hassio_role: manager` | Listar os add-ons e ler permissões, estatísticas, repositórios da loja e IPs do host. O papel `default` só libera endpoints terminados em `/info`; listar os add-ons (`/addons`), ler os repositórios da loja e as estatísticas de **outros** add-ons (`/stats`) exige `manager`. **Esse papel permitiria alterações**, por isso a garantia de leitura está no código: o cliente do Supervisor só faz `GET`, e só numa lista fixa de caminhos (`/addons`, `/addons/<slug>/info`, `/addons/<slug>/stats`, `/store`, `/store/repositories`, `/info`, `/core/info`, `/os/info`, `/supervisor/info`, `/network/info`). Qualquer outro caminho é recusado antes de sair do add-on. |
| `homeassistant_api: true` | Publicar os sensores e avisar sobre instalações. O cliente só aceita gravar entidades `sensor.security_auditor_*`, criar notificações com id começando por `security_auditor_` e disparar o evento `security_auditor_alerta`; não lê nem controla outras entidades. |
| `ingress: true` | Mostrar o relatório na barra lateral, com o login do próprio HA. O servidor web só aceita conexões vindas do Ingress (`172.30.32.2`), usa CSP restritiva e token anti-CSRF no botão "Varrer agora". Nenhuma porta é aberta na rede. |
| `apparmor: true` com perfil próprio | Ver abaixo. |
| `init: true` | O tini do Docker como processo inicial, para repassar sinais e recolher processos das ferramentas. |
| `watchdog` | Endereço de saúde (`/api/status`) que o Supervisor consulta quando a chave Watchdog está ligada. Só devolve o estado do agendador, sem dados da instalação. |

O que o auditor **não** pede: `docker_api`, `full_access`, `host_network`, `privileged`,
`host_pid`, acesso a dispositivos ou papel `admin`.

**Perfil AppArmor** (`apparmor.txt`):

- nenhuma capacidade do kernel: o root do container não tem `dac_override`, `sys_admin`,
  `net_admin` etc.;
- escrita só em `/data`, `/tmp` e `/dev/shm`; `/config` somente leitura (negação explícita);
- **nada pode ser executado** de `/data`, `/tmp`, `/dev/shm` ou `/config`: código baixado ou
  analisado nunca roda;
- execução só nas pastas do sistema (somente leitura no container), sempre herdando o mesmo
  perfil.

As ferramentas externas (Semgrep, Bandit, pip-audit, Trivy) rodam com ambiente mínimo: o
`SUPERVISOR_TOKEN` e as opções do add-on **não** são repassados a elas, o `HOME` é um diretório
temporário isolado e a telemetria e a checagem de versão de cada uma estão desligadas.

## Para onde o auditor se conecta

O auditor **nunca envia dados da sua instalação para serviços externos por conta própria**. As
únicas saídas são downloads e consultas a bases de vulnerabilidades, mais a
[consulta à IA](#perguntar-à-ia-opcional) opcional, que você liga e aciona:

| Destino | Para quê | Quem acessa |
|---|---|---|
| `api.github.com`, `github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `raw.githubusercontent.com` | Baixar o código das integrações e add-ons para comparação e análise | Auditor (Python) |
| `raw.githubusercontent.com` (`diogocaseca/ha-security-blocklist`) | Baixar a lista negra comunitária e a assinatura (arquivo inteiro; nada é enviado) | Auditor (Python) |
| `raw.githubusercontent.com` (`hagezi/dns-blocklists`) | Baixar a lista de ameaças (arquivo inteiro, a cada 12 h; nada é enviado) | Auditor (Python) |
| `api.osv.dev` | Consultar vulnerabilidades dos requirements (envia só nome e versão do pacote) | pip-audit |
| `api.osv.dev` | Ver se um requisito é pacote malicioso catalogado (envia só o nome do pacote) | Auditor (Python) |
| `api.osv.dev` | Avisos de segurança do Home Assistant Core (envia só `homeassistant` e a versão instalada) | Auditor (Python) |
| Registros das imagens (`ghcr.io`, Docker Hub e o registro que cada add-on usar) | Baixar manifesto e camadas das imagens | Trivy |
| `mirror.gcr.io`, `ghcr.io` | Baixar a base de vulnerabilidades do Trivy | Trivy |
| `generativelanguage.googleapis.com` (Gemini) ou `api.anthropic.com` (Claude) | Só com `ia_provedor` preenchido e só quando você clica em **Perguntar à IA**: envia **só o host (domínio ou IP)** e os dados públicos dele (DNS e RDAP) | Auditor (Python) |
| `data.iana.org` e os servidores RDAP da lista da IANA (ex.: `rdap.verisign.com`, `rdap.registro.br`, `rdap.arin.net`) | Só quando você clica em **Perguntar à IA**: data de registro e dono do domínio ou IP (envia só o domínio registrado ou o IP) | Auditor (Python) |

No código Python, toda conexão passa por um cliente único que exige HTTPS e confere o host de
cada requisição **e de cada redirecionamento** contra a lista acima. O token do GitHub só é
enviado para hosts do próprio GitHub, nunca para as CDNs para onde a API redireciona. HTTP sem TLS
nunca é aceito. A consulta à IA tem um cliente próprio, que só fala com o host do provedor
escolhido.

O AppArmor não consegue filtrar rede por domínio; por isso o filtro fica no código. As conexões
do Trivy e do pip-audit são limitadas ao que essas ferramentas fazem (registros, bases de
vulnerabilidades) e às flags com que o auditor as chama.

## Segredos

Tokens, senhas e o conteúdo do `secrets.yaml` **nunca** vão para o log nem para o relatório:

- os valores do `secrets.yaml`, o `SUPERVISOR_TOKEN`, o `github_token` e a chave da IA são
  carregados **só em memória** e trocados por `****` onde aparecerem (trechos de código, diffs,
  mensagens de erro, tracebacks);
- formatos conhecidos são mascarados mesmo sem estar no `secrets.yaml`: JWT (inclusive os
  tokens de longa duração do HA), tokens do GitHub, AWS, Slack, Telegram e Google, chaves
  privadas PEM, senhas em URLs (`usuario:senha@host`) e atribuições como `password = "..."`;
- o mesmo filtro é aplicado a toda mensagem de log, de qualquer biblioteca;
- com `verificar_usuarios` ligado, os tokens, chaves e segredos do `.storage/auth` e do MFA são
  descartados na leitura e nem chegam ao mascaramento.

O mascaramento distingue código de valores: `token = open(...)` aparece normalmente, para não
esconder a evidência de um achado.

## Limitações

Leia antes de concluir que "está tudo limpo":

- **A análise estática não vê código baixado em tempo de execução.** Se uma integração baixa e
  executa código depois de instalada, o auditor pode detectar o *padrão* (download + execução,
  carregamento dinâmico de módulo), mas não o conteúdo que será executado nem mudanças
  feitas pelo servidor remoto depois.
- **Ofuscação suficientemente criativa escapa das regras.** As regras cobrem as técnicas
  comuns; código feito para enganar ferramentas específicas pode passar. A verificação de
  integridade ajuda: código adulterado depois da instalação aparece como arquivo alterado.
- **Integridade só prova que o arquivo é igual à release.** Se a própria release oficial for
  maliciosa (repositório comprometido), a integridade passa; a análise estática é a outra
  camada. Integrações instaladas manualmente, sem repositório no GitHub, não podem ser
  comparadas. Os cards de `www/community/` são comparados com a release quando têm registro no
  HACS; os instalados à mão, não.
- **Código-fonte de add-ons pode não corresponder à imagem.** Repositórios de add-ons raramente
  têm tag por versão; sem tag, o código analisado é o do `HEAD`. Para add-ons com imagem pronta,
  a imagem pode ter sido construída de um código diferente do publicado; a varredura da imagem
  com o Trivy cobre essa lacuna só em parte (CVEs e segredos, não comportamento).
- **CVEs não são necessariamente exploráveis.** Muitas CVEs de imagem estão em pacotes que o
  add-on nem usa. Use a contagem para identificar imagens desatualizadas.
- **Tráfego de add-ons com `host_network` não é medido**: o Docker não separa o tráfego deles
  do host. Picos legítimos (backups, uploads) também disparam alertas.
- **Arquivos que o root sem capacidades não consegue ler** (por exemplo, `0600` de outro
  usuário em `/config`) ficam fora da análise.

## Dados guardados

Tudo fica em `/data` do add-on (incluído nos backups do add-on):

- `auditor.db` (SQLite): histórico de varreduras, lista de ignorados, lista negra pessoal da tela, estatísticas dos add-ons (30 dias), picos de
  tráfego, as respostas da IA sobre hosts, os componentes excluídos da tabela e a data de descoberta de cada
  componente e achado;
- `reports/*.json`: os últimos `report_retention` relatórios, os mesmos que o Histórico de verificações lista;
- `cache/`: código de referência do GitHub (integridade e add-ons), base do Trivy, cache do
  pip-audit e a lista negra comunitária (`lista_comunitaria.json`).

Nada disso é enviado para fora. Apagar `cache/` só faz o próximo download demorar mais.

## Solução de problemas

**O add-on não inicia e o log mostra `Permission denied`.** É o AppArmor negando algo. Abra
**Configurações → Sistema → Logs → Host** e procure linhas com `apparmor="DENIED"` e
`profile="security_auditor"`; elas dizem qual arquivo e qual permissão faltou. Abra uma issue
no repositório com essas linhas.

**"Integridade não verificada: limite de requisições do GitHub".** Crie um token em
**GitHub → Settings → Developer settings → Fine-grained tokens** sem nenhuma permissão
(apenas acesso a repositórios públicos) e coloque em `github_token`.

**"Integridade não verificada: nenhuma versão correspondente".** A versão instalada não existe
como tag no repositório. É comum em integrações instaladas de um branch. Se a versão deveria
existir, desconfie: o código pode não ser o que se diz.

**A varredura de imagens demora ou enche o disco.** Desative `image_scan` ou liste os add-ons
mais pesados em `image_scan_skip`. A base do Trivy fica em `/data/cache/trivy`.

**O HA fica lento durante a varredura.** Adicione `modo_leve` (e `horario_fixo` com um horário
de madrugada) em `modo_execucao`; veja [Proteções contra sobrecarga](#proteções-contra-sobrecarga).

**Aparece sempre "Etapa adiada".** O sistema está ocupado no horário da varredura. Use
`horario_fixo` para um horário calmo ou aumente `carga_maxima_por_cpu` / reduza
`memoria_minima_mb` (com cuidado: o Trivy é a etapa que mais consome memória).

**Muitos falsos positivos de uma regra.** Use a [allowlist](#lista-de-ignorados-e-allowlist). Se a regra
erra com frequência em integrações populares, abra uma issue com o trecho de código (sem
segredos) para ajustarmos a regra.
