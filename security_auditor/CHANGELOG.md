# Changelog

## 0.42.1

- **Busca por texto**: não aponta mais `Function` com texto fixo entre crases nem a palavra dentro de uma expressão
  regular. Um achado da busca por texto que deixa de existir sai do relatório, em vez de ser mantido.

## 0.42.0

- **Arquivos que o Semgrep não lê**: com "Syntax error" ou falta de memória nenhuma regra via o arquivo, mas o
  relatório dizia "analisado só em parte". Agora ele diz "não analisado", e o auditor procura os sinais principais
  por texto (eval, código remoto, decodificar e executar, token do HA, destinos suspeitos).
- Um arquivo assim que também não foi confirmado como igual ao da release oficial sobe para Médio.

## 0.41.1

- **Nova tentativa do Semgrep sempre numa cópia**: a correção da 0.41.0 não cobria o arquivo em que o "Permission
  denied" só aparecia na nova tentativa; ele continuava sem leitura completa.
- **Pacotes**: só aparece como "sem nada a destacar" o pacote lido por inteiro (antes entravam também os que ainda
  estavam na fila). Os pacotes menores são analisados primeiro, e um achado de pacote que só mudou de conteúdo não
  aparece mais como resolvido.

## 0.41.0

- **Código dentro de pacotes**: o conteúdo de `.whl`, `.zip` e `.tar.gz` que vêm junto com uma integração ou card
  agora é analisado; antes não era lido nem avisado. Nada é executado. Recursos comuns em bibliotecas vão num
  achado só por componente; código escondido, download e execução, leitura de segredos e `.pyc` ganham achado
  próprio. O que não puder ser lido aparece no relatório. O resultado fica guardado, então só a primeira
  varredura de cada pacote demora mais.
- **Nova tentativa do Semgrep**: um arquivo que estourava o tempo e também não abria ("Permission denied") era
  contado como terminado e reaproveitado sem ter sido lido por inteiro. Agora ele é analisado numa cópia, e os
  resultados guardados desse jeito são descartados.

## 0.40.9

- **Duração de cada etapa**: a aba Histórico mostra quanto durou cada etapa da varredura aberta, da mais
  demorada para a mais rápida, com o Semgrep separado em arquivos pequenos, grandes, lidos em cópia e nova
  tentativa. Os mesmos números vão na exportação (`details.etapas`).

## 0.40.8

- **Atualizar o auditor não apaga mais achados de arquivos que o Semgrep não terminou**: eles só eram mantidos
  na mesma versão do auditor, e uma atualização sem mudança nas regras tirou do relatório uma cadeia Crítica que
  continuava valendo. Agora o achado fica enquanto o componente, as regras e a versão do Semgrep forem os
  mesmos, inclusive os salvos desde a 0.38.1.

## 0.40.7

- **Arquivo grande que termina não é analisado de novo à toa**: o resultado da nova tentativa do Semgrep fica
  guardado e vale enquanto o arquivo, as regras e a versão do Semgrep não mudarem. O tempo vai para os
  arquivos que faltam, e a passada normal também pula os que já terminaram. O código dos arquivos não é
  guardado, só a regra e a posição.
- **Como a varredura rodou**: o topo do relatório e a exportação (`details`) mostram os modos ligados e quantos
  arquivos tiveram a nova tentativa, terminaram e foram reaproveitados.
- No modo `aguardar_folga`, a espera pelo sistema não sai mais do tempo reservado para a nova tentativa, e o
  achado diz quando o motivo foi o sistema ocupado.
- "Capacidade nova" não aparece mais como resolvida quando o arquivo que a mostrava não foi analisado até o fim.

## 0.40.6

- **Rodízio na nova tentativa dos arquivos grandes**: a fila ia sempre dos menores para os maiores, e dois
  arquivos que nunca terminam gastavam o tempo reservado em toda varredura; 24 de 26 componentes ficavam sem
  vez. Agora vão primeiro os que nunca tiveram a tentativa (ou mudaram) e depois os que a tiveram há mais
  tempo. Cada arquivo também tem um limite: duas regras estouradas ou 5 minutos.
- A nota "Achado da varredura anterior" não se repete mais a cada varredura no mesmo achado.

## 0.40.5

- **Nova tentativa também nos arquivos analisados em cópia**: o Semgrep não consegue abrir parte dos `.js`
  no HA, e o auditor os analisa numa cópia. Quando o tempo de uma regra estourava na cópia, o arquivo
  ficava sem a nova tentativa com mais tempo da 0.38.0 (18 de 26 componentes numa varredura real). Agora
  ele entra na mesma fila, dentro do mesmo tempo total.
- **Achado não conferido não aparece mais como resolvido**: quando o tempo ou a memória acaba num arquivo, um
  achado anterior dele que saiu do relatório (depois de atualizar o auditor, por exemplo) não entra em
  "Resolvidos", nem a cadeia que ele formava.

## 0.40.4

- **Opções de `http:` lidas de onde o HA 2026.12 as guarda**: desde essa versão, o bloqueio de IP, o
  proxy reverso e o CORS são ajustados pela interface e ficam em `.storage/http`, e o `http:` do YAML é
  ignorado depois da migração. O auditor só olhava o YAML e dizia "login_attempts_threshold não
  definido" mesmo com o bloqueio ligado e 5 tentativas na interface. Agora, quando o `.storage/http`
  existe, ele confere as opções de lá (a configuração pendente, se não falhou; senão, a estável). A
  recomendação passa a apontar a seção Bloqueio de IP da interface, e o valor -1 aparece como
  "tentativas de login ilimitadas".

## 0.40.3

- **Integridade dos cards abre os anexos `.zip` da release**: o Mushroom v5.5.0 publica `mushroom.js` e
  `mushroom.zip`, e o HACS instalou o zip (um `mushroom.js` menor e a pasta `chunks/`). Como o auditor
  só comparava com os anexos soltos, `dist/` e a raiz do repositório, os 66 arquivos apareciam como
  extras ou alterados (66 achados Altos). Agora o conteúdo dos `.zip` também conta como oficial, com
  limite de tamanho descompactado. Um arquivo adulterado dentro de `chunks/` continua sendo apontado.

## 0.40.2

- **"Senha ou token escritos direto" só nos arquivos YAML**: o `SERVICE_ACCOUNT.json` do Google
  Assistant, incluído com `!include` como manda a documentação do HA, aparecia com o `private_key`
  como segredo fora do lugar (Médio). Arquivos `.json` incluídos são de credencial por natureza, como
  o `secrets.yaml`, e ficam de fora.

## 0.40.1

- O app deixa de aparecer como *experimental* na loja (saiu o `stage: experimental` do
  `config.yaml`). O aviso do README sobre falsos positivos continua, sem falar em fase experimental.

## 0.40.0

- **Usuários e tokens (opção nova `verificar_usuarios`, desligada por padrão)**: lê o `.storage/auth`
  e os arquivos de MFA para apontar administradores sem verificação em duas etapas, tokens de longa
  duração nunca usados ou sem uso há mais de 90 dias, usuários ativos sem acesso há mais de 6 meses e
  mais de 3 administradores, além de listar os tokens de longa duração para você conferir. A leitura
  copia só uma lista fechada de campos (nomes, datas, tipo e cliente dos tokens). O token, a chave de
  assinatura, o último IP, os nomes de login, o hash da senha e os segredos do MFA são descartados na
  hora. Os testes conferem que nenhum deles aparece no relatório, no JSON salvo, no HTML ou no log.
  Com a opção desligada, os arquivos nem são abertos.

## 0.39.0

- **Configuração do próprio Home Assistant**: o auditor lê o `configuration.yaml` e o que ele inclui
  (`!include`, `!include_dir_*`, pacotes), sem sair de `/config` e sem mostrar valores. Avisa sobre:
  `trusted_networks` aberto para fora ou com entrada sem tela de login, `trusted_proxies` aberto
  demais, `legacy_api_password`, CORS liberado para qualquer site, falta de bloqueio de IP após
  tentativas de login, senhas e tokens escritos direto no YAML (fora do `secrets.yaml`) e
  `shell_command`/`command_line` com template no comando.
- **Versões e avisos de segurança do Home Assistant**: atualização pendente do Core, do OS e do
  Supervisor, e avisos de segurança do Core que afetam a versão instalada, consultados na OSV (só o
  nome `homeassistant` e a versão são enviados). A API do Supervisor passa a aceitar a leitura de
  `/os/info`.
- **Exposição dos add-ons na rede**: portas publicadas no host (com destaque para SSH, SMB, MQTT sem
  TLS, bancos de dados, VNC e outras sensíveis), senha padrão ou fácil num add-on com porta aberta,
  SSH com login por senha, algoritmos antigos ou encaminhamento de portas, e Samba aceitando redes
  de fora ou com SMB1. As senhas são comparadas só em memória e nunca aparecem no relatório.
- DOCS: a seção "Limitações" dizia que os cards não eram comparados com a release; eles são, quando
  têm registro no HACS.

## 0.38.1

- **Achado corrigido não fica mais preso como "achado da varredura anterior"**: o auditor mantém os
  achados de um arquivo que o Semgrep não terminou, quando o componente não mudou. Ele não conferia se o
  achado tinha sido gerado pelas mesmas regras. No lovelace-plotly-graph-card, o "Script carregado de
  endereço externo" (o ícone `.svg` do jsdelivr, corrigido na 0.37.4) e a cadeia Alta continuavam no
  relatório. Como esse arquivo tem erro de sintaxe e nunca é analisado por inteiro, isso duraria para
  sempre. Agora cada achado guarda a versão do auditor que o gerou, e só é mantido o que veio da mesma
  versão. Na primeira varredura com esta versão nada é mantido; achados de arquivos que estourarem o tempo
  podem aparecer como resolvidos e voltar como novos uma vez.

## 0.38.0

- **Nova tentativa nos arquivos em que uma regra estourou o tempo**: depois da passada normal (30 s por
  regra), os arquivos com estouro de tempo passam de novo pelo Semgrep, um por vez, com 120 s por regra e
  sem o limite de 3 estouros. Ela vai dos arquivos menores para os maiores, dentro de um tempo total por
  varredura (20 min; 10 min no `modo_leve`), e espera o sistema desocupar. O que termina deixa de ser
  "analisado só em parte" e os achados entram normalmente. Testado com o Semgrep de verdade no
  `pdf.worker.min.js` do blueprint_studio: com o tempo curto, o `eval` sumia; com a nova tentativa, é
  achado. Quando não termina ou não cabe no tempo, o achado diz isso.
- **"Analisado só em parte" diz quando o arquivo é igual ao da release oficial**: a verificação de
  integridade das integrações agora também registra os arquivos idênticos aos da release (antes só a dos
  cards). O nível não muda nem nada é escondido; ajuda a separar uma biblioteca do autor de um arquivo
  alterado na instalação.

## 0.37.4

- **"Script carregado de endereço externo" pegava qualquer endereço com ".js" no meio**: no
  lovelace-plotly-graph-card, um ícone `.svg` carregado de `cdn.jsdelivr.net` virou esse achado (Médio),
  porque o "`.js`" de "jsdelivr" bastava. Junto com o `eval` que o card já tinha, ele formou a cadeia Alta
  "acessa a rede e executa código dinâmico". Agora o endereço precisa terminar em `.js` ou `.mjs` (com ou sem
  `?query`). Na próxima varredura, o achado e a cadeia somem.

## 0.37.3

- **"IP público fixo" não pega mais faixas de rede**: o remote_homeassistant 4.7 identifica se o endereço do
  HA principal é do Tailscale com `ip_network("100.64.0.0/10")`. Isso virou "IP público fixo no código"
  (Média) e, com ele, "Atualização trouxe capacidade nova: acessa a rede" (Alta). Mas `100.64.0.0/10` é a
  faixa de CGNAT/Tailscale, que não é pública, e é uma faixa usada para classificar endereços, não um
  servidor. Agora a regra ignora a faixa `100.64.0.0/10` e redes em notação CIDR (`52.0.0.0/8`); IPs em URL
  e IPs soltos continuam sendo achados. Na próxima varredura, o alerta de capacidade nova some.

## 0.37.2

- **Picos de tráfego não aparecem mais em "Resolvidos"**: cada achado de pico cobre só o intervalo desde a
  varredura anterior. Todo dia o pico de ontem aparecia como resolvido e o de hoje como novo, para o mesmo
  add-on (Vaultwarden e NGINX, por exemplo), sem nada ter sido corrigido. Agora o pico de ontem só sai; o de
  hoje continua aparecendo como novo.

## 0.37.1

- **"Capacidade nova" comparada com uma versão que não foi analisada por inteiro**: a v4.09 do Statistics
  Graph Chart Card era ofuscada e o Semgrep não conseguia ler o arquivo ("Syntax error"), então o
  `new Function` que ela já tinha não aparecia. A v2026.12.1, legível, gerou o achado Alto "Atualização
  trouxe capacidade nova: executa código dinâmico" sem o card ter passado a fazer nada novo. Agora, quando a
  versão anterior teve arquivo analisado só em parte, o achado continua aparecendo, mas como Médio e com a
  nota de que a capacidade pode já existir antes. Alertas de antes desta versão são conferidos uma vez nos
  relatórios guardados.

## 0.37.0

- **Exportar escolhendo as verificações**: o botão **Exportar JSON** agora baixa só a última varredura
  completa. Para levar outras, marque-as no **Histórico de verificações**: cada linha ganhou uma caixa de
  seleção, a do cabeçalho seleciona a página e **Selecionar todas as N** seleciona todas as páginas. Com
  algo marcado, o botão vira **Exportar selecionadas (N)** e baixa as escolhidas num arquivo só, da mais
  nova para a mais antiga. **Limpar seleção** volta para a última completa. A seleção continua ao trocar
  de página no histórico.

## 0.36.4

- **Achado que sumia porque o Semgrep não terminou o arquivo**: em arquivos grandes (bibliotecas
  minificadas), qual regra estoura o tempo varia com a carga da máquina. Quando o tempo estourava
  justamente na regra que achava algo, o achado sumia, levando junto a cadeia que ele formava. Exemplo: o
  `eval` do `pdf.worker.min.js` e a cadeia Alta "acessa a rede e executa código dinâmico" do
  `blueprint_studio` apareceram como resolvidos sem o código ter mudado. Agora, quando o Semgrep não termina
  um arquivo e o componente não mudou desde a varredura anterior (mesmos arquivos, tamanhos e datas), os
  achados anteriores do Semgrep nesse arquivo continuam, com a nota "achado da varredura anterior". Se o
  componente mudou, nada é mantido.

## 0.36.3

- **"Arquivo analisado só em parte" não aparece mais como resolvido e novo a cada varredura**: o tipo do
  erro do Semgrep (Timeout, falta de memória, erro de sintaxe) muda de uma rodada para outra conforme a
  carga da máquina e fazia parte da identidade do achado. Agora a identidade é só o arquivo; o tipo do erro
  continua na explicação. Na primeira varredura depois desta versão, esses achados (todos Informativos)
  mudam de identidade uma vez.

## 0.36.2

- **Sem falso "arquivo diferente da release oficial" para o que foi atualizado durante a varredura
  completa**: o registro do HACS é lido no início, e uma atualização feita no meio da varredura (que leva
  cerca de duas horas) deixava arquivos novos comparados com a versão antiga, gerando achados Altos que a
  verificação de instalações resolvia minutos depois. Agora, se os arquivos do componente mudaram depois do
  inventário, a integridade dele fica "não verificada: atualizado durante a varredura" e a verificação de
  instalações faz a comparação logo em seguida.

## 0.36.1

- **Arquivos públicos em `/local` sem falso alarme para arquivos do autor**: um card que publica exemplos
  em `dist/` (por exemplo, um `secrets.yaml` de controle remoto) ou que deixa o `.zip` da release na pasta
  gerava achados Críticos e Altos. Agora, os arquivos que a integridade confirmou iguais aos de uma
  release oficial ficam de fora: são do autor e já estão públicos no GitHub. Para isso, a etapa passou a
  rodar depois da integridade. Um arquivo do mesmo tipo que não veio da release continua sendo avisado.
- **YAML genérico em `/local`** caiu de Média para Baixa (configurações de plugins como o
  `custom-sidebar-config.yaml` precisam ficar ali).
- **Achados do código-fonte dos add-ons não aparecem mais como resolvidos e novos depois de uma
  atualização**: a versão (`dono/repo@versão:`) saiu da identidade do achado. Na primeira varredura
  depois desta versão, esses achados mudam de identidade uma vez; achados já ignorados continuam
  ignorados.

## 0.36.0

A pasta `www` é publicada pelo Home Assistant em `/local/…` **sem login**. Duas mudanças por causa disso:

- **Pastas de integrações em `www/`**: quando uma integração copia o próprio painel para `www/<nome>`
  (ex.: `ha_tracker` → `www/ha-tracker`), os arquivos dessa pasta passam a ser analisados como parte da
  integração. Antes, os achados (leitura do token, por exemplo) caíam no componente genérico `www`, longe
  da integração que os instala, e ficavam fora das capacidades e cadeias dela. A ligação é pelo nome da
  pasta igual ao domínio ou ao nome do repositório (sem diferenciar maiúsculas, `-` e `_`), e a linha
  do componente mostra "também em: www/<nome>". Os achados antigos dessas pastas saem do componente `www`
  na próxima varredura.
- **Arquivos sensíveis públicos em `/local`** (etapa nova "arquivos públicos em /local"): cópias do
  `secrets.yaml` ou `.env`, chaves privadas e a pasta `.storage` (Crítica); pasta `.git`, bancos SQLite,
  backups compactados e arquivos da configuração do HA (Alta); logs, cópias `.bak`/`.old` e outros YAML
  (Média). Só o nome e o tipo do arquivo são usados: o conteúdo nunca é lido nem vai para o relatório. O
  achado mostra o endereço `/local/…` e fica no componente dono da pasta.

## 0.35.1

- **Trecho vazio ("…") em código minificado**: se o arquivo mudava entre a análise e a leitura do
  trecho (por exemplo, um card atualizado pelo HACS no meio da varredura), a coluna apontada pelo
  Semgrep ficava além do fim da linha e o trecho saía vazio. Como o trecho entra na identidade do
  achado, o mesmo achado aparecia como resolvido e novo. Agora o recorte fica com o fim da linha.

## 0.35.0

**A verificação de DNS saiu.** O auditor passa a focar só na análise do código dos componentes.

- Saem a leitura do log do AdGuard Home e do Pi-hole, a aba **DNS**, a verificação de DNS entre as
  varreduras completas, o vigia de DNS, o cache das consultas, os domínios ignorados e o teste de
  conexão com os servidores DNS.
- Saem também as opções `adguard_url`, `adguard_username`, `adguard_password`, `pihole_url`,
  `pihole_password`, `dns_client_ips`, `dns_verify_tls`, `intervalo_dns_minutos` e
  `vigia_dns_minutos`. Se ainda estiverem salvas, o Supervisor as descarta e o auditor as ignora.
- Continuam, porque fazem parte da análise de código:
  - a **lista de ameaças do HaGeZi** comparada com os domínios citados no código das integrações e
    dos cards (`auditor.codigo.dominio-em-lista-de-ameacas`). A lista de DNS cifrado, que só servia
    para as consultas, não é mais baixada;
  - o botão **Perguntar à IA** nos achados com URL ou IP, com os dados públicos do host (DNS e RDAP).
    As respostas já guardadas continuam valendo.
- Limpeza do que ficou da versão anterior: as tabelas de domínios vistos e ignorados saem do banco, o
  cache das consultas sai de `/data`, e os achados de DNS do último relatório somem na próxima
  varredura (completa ou de instalação). Relatórios antigos do histórico continuam abrindo.
- O cliente HTTP do auditor não aceita mais HTTP sem TLS em nenhum caso; só o servidor DNS da rede
  local precisava disso.

## 0.34.1

Segurança da própria imagem do auditor, a partir de uma auditoria com o Trivy dela mesma:

- **Pacotes do Alpine atualizados no build** (`apk upgrade`): a imagem base do HA vinha com versões
  que já tinham correção, entre elas o **OpenSSL** (`libssl3`/`libcrypto3`, CVE-2026-124709), que
  cuida de todas as conexões HTTPS do auditor, o **expat** (4 CVEs) e o **libxml2** (7 CVEs). Todas
  as CVEs Altas do sistema somem.
- **Trivy 0.76.1 → 0.76.2**, com SHA-256 conferido: corrige `containerd`, `go-jose` e
  `golang.org/x/net` no próprio binário do Trivy, que conversa com os registros de imagens.
- Continuam, sem correção possível por aqui:
  - `mcp` 1.29.0 (CVE-2026-115563 e outras), `opentelemetry-api` e `wcmatch`, que vêm do Semgrep. Ele
    fixa essas versões, inclusive na 1.187.0, e o auditor não usa essas partes: o servidor MCP e a
    telemetria ficam desligados;
  - o `setuptools` 70.3.0 embutido no `pip` (CVE-2025-47273). A falha fica no módulo de baixar
    pacotes, que essa cópia não traz. O pip precisa ficar porque o pip-audit depende dele;
  - o `tempio`, da imagem base do HA. Só roda na inicialização, sem rede.

## 0.34.0

- **Vigia de DNS** (opção nova `vigia_dns_minutos`, padrão 5; 0 desliga): a cada poucos minutos o
  auditor pede ao AdGuard Home ou ao Pi-hole **só as consultas novas** e roda a mesma análise da
  verificação de DNS sobre as últimas 24 h, **sem gravar relatório**. Se aparecer um achado novo que
  daria aviso pelo `aviso_nivel_minimo` (domínio em lista de ameaças, túnel, mineração, destino
  suspeito…), ele roda a verificação de DNS na hora, que atualiza o relatório e avisa. O aviso chega
  em minutos, e não mais só no próximo `intervalo_dns_minutos`.
- **DNS incremental:** as consultas das últimas 24 h ficam num cache local, em `/data`, com um arquivo
  por hora e por fonte que só recebe linhas novas, pensado para não desgastar o cartão SD. A
  verificação de DNS e o vigia baixam do servidor só o que veio depois da última consulta guardada,
  em vez das 24 h inteiras (até 20 mil consultas por cliente). Se a busca falhar, aquela fonte é
  baixada inteira de novo na rodada seguinte. Nada sai da instalação.
- Não existe socket ou fluxo em tempo real nas APIs do AdGuard Home e do Pi-hole v6. Escutar o tráfego
  de DNS direto exigiria `host_network`/`NET_RAW`, que o auditor não usa por segurança. O vigia é a
  forma de chegar perto do tempo real sem permissão nova.

## 0.33.11

- **Achados que apareciam como "resolvidos" e "novos" ao mesmo tempo:** cadeias ("lê credenciais e
  acessa a rede"…), "Atualização trouxe capacidade nova" e as vulnerabilidades do Trivy levavam o
  trecho mostrado para a identidade do achado. Esse trecho muda sozinho: uma linha de código que muda
  de lugar, uma evidência a mais, a base de CVEs atualizada (370 → 369). Com isso, o mesmo achado
  sumia e voltava como novo. Agora a identidade é a cadeia, a mudança de versão ou a imagem
  (`imagem:versão`). Uma versão nova da imagem continua gerando um achado novo.
- Na primeira varredura com esta versão, esses achados ainda aparecem uma última vez como novos,
  porque a identidade mudou. Nas varreduras seguintes, eles ficam estáveis.

## 0.33.10

- **Card com dois registros no HACS para a mesma pasta** (ex.: o `bar-card` original, de
  custom-cards e abandonado, e o fork mantido de vogon1, os dois instalando em
  `www/community/bar-card`): o auditor pegava um dos dois conforme a ordem do arquivo do HACS, e essa
  ordem mudava. Isso gerava "Arquivo do card diferente da release oficial" (Alta) e "abandonado" (lista
  negra) comparando com o repositório errado. Agora ele compara o card com cada registro e fica com o
  que o arquivo instalado bate. A lista negra passou a rodar depois da integridade, para olhar o
  repositório certo.

## 0.33.9

- **Token de acesso usado só na API do próprio Home Assistant:** quando o token lido no navegador
  vai direto num `fetch("/api/...")` relativo, sem outro domínio, WebSocket ou imagem no caminho, o
  achado agora é **"Token de acesso usado na API do próprio Home Assistant"** (Baixa). Antes ele era
  Alto e montava a cadeia crítica "lê credenciais e acessa a rede". É o caso do
  market_ticker_ultra, que envia a imagem de fundo do card para `/api/image/upload`. Qualquer outro
  uso do token continua Alto.

## 0.33.8

Ajustes a partir da primeira varredura completa sem erros (27/11):

- **Falso positivo crítico: "Dependência catalogada como pacote malicioso" no `num2words==0.5.14`
  (sentient).** O aviso MAL-2025-6794 vale só para as versões 0.5.15 e 0.5.16, publicadas quando a
  conta do autor foi invadida. O auditor consultava a OSV pelo nome do pacote e não conferia a
  versão. Agora ele baixa o aviso pelo id, enviando só o id, e compara as versões aqui dentro:
  - versão pedida entre as maliciosas, ou pacote malicioso por inteiro: **Crítica**, como antes;
  - faixa pedida (por exemplo `>=0.5.10`) que aceita uma versão maliciosa: **Média**, para conferir
    a versão instalada;
  - versão pedida fora das maliciosas: **Informativa**, só para registrar que o pacote já teve
    versões invadidas.
- **"Atualização trouxe capacidade nova" falso:** a varredura de 26/11, em que a análise de código
  falhou, gravou "nenhuma capacidade" como perfil das versões antigas. Na atualização seguinte, tudo
  pareceu novo (ha_mcp_tools, battery_notes, localthings, sentient, bodymiscale). Agora o perfil só
  é atualizado quando a análise de código rodou por inteiro, e nas verificações parciais só para
  os componentes analisados de novo. Nas de DNS, nunca.
- **Python com `match`/`case`** (Python 3.10) e com `type` de colchetes aninhados
  (`type Hook[K: Key, P: Port[Any]] = ...`): também são analisados numa cópia reescrita, como já
  acontecia com `type X = ...`.
- **"Arquivo analisado só em parte" por memória ou tempo** agora explica que o arquivo passou no
  `limite_arquivo_mb` e entrou na análise, mas parou no teto de memória do Semgrep (com o valor
  usado na máquina) ou no tempo de uma regra. Também deixa claro que aumentar o limite de tamanho
  não resolve. É o caso do `card.js` do ha-diorama.
- **Mensagens do Semgrep** não mostram mais o caminho da cópia temporária
  (`/tmp/.../semgrep-compat/...`), mesmo quando o nome do arquivo tem espaço.

## 0.33.7

Ajustes a partir da primeira exportação com histórico, que mostrou os erros da varredura completa:

- **Semgrep passava de 30 minutos num lote e perdia a análise de código** (`semgrep excedeu 1800s`).
  Arquivos de 1 MB ou mais (bundles minificados de cards) agora rodam um por vez, com até 10 minutos
  cada. Um arquivo lento fica marcado como "Tempo esgotado" sozinho, sem levar junto os outros 300 do
  lote. Na 0.33.5 isso já não derrubava mais o Bandit, mas o lote inteiro ainda ficava sem análise.
- **pip-audit falhava inteiro com pacotes repetidos** (`package tinytuya has duplicate requirements`):
  o mesmo pacote pedido por duas integrações, ou escrito de jeitos diferentes, virava duas linhas, e
  o pip-audit recusava a lista toda. Agora cada pacote e versão aparece uma vez só, e versões
  diferentes do mesmo pacote vão para listas separadas.

## 0.33.6

- **Exportar JSON:** passa a baixar a **última varredura completa** e **todas as verificações feitas
  depois dela** até o momento da exportação (parciais, de DNS, canceladas ou com erro), da mais nova
  para a mais antiga. Antes eram a verificação aberta e as 9 anteriores.
- A limpeza do histórico (`report_retention`) nunca apaga a última varredura completa concluída, que
  é a base das parciais, das de DNS e da exportação.

## 0.33.5

- **Correção: a análise de código inteira se perdia por causa de um arquivo grande.** Com o limite em
  6 MB, o `card.js` do ha-diorama passou a entrar no Semgrep, que chegou a mais de 2 GB de memória e
  foi morto pelo sistema. O lote inteiro falhava, o Bandit nem rodava, e integrações e cards ficavam
  sem nenhum achado de código, parecendo mais seguros do que são. Agora:
  - o Semgrep tem sempre um teto de memória: de 512 MB a 1,5 GB, conforme a memória livre. Um arquivo
    que passa do teto vira "Arquivo analisado só em parte (Out of memory)" e o resto segue;
  - se mesmo assim um lote falhar, ele é dividido até isolar o arquivo problemático, que fica marcado
    como não analisado;
  - se o Semgrep falhar por completo, o Bandit continua, e aparece o achado **"Análise de código do
    Semgrep não rodou"** (Média), com o erro.
- **Exportar JSON com histórico:** o botão agora baixa num arquivo só a verificação aberta e as
  anteriores guardadas, até 10, da mais nova para a mais antiga. Uma verificação de DNS ou parcial
  vem junto da última varredura completa e dos erros dela. O endereço antigo `api/report.json`
  continua exportando um relatório só.

## 0.33.4

- **Nova opção `limite_arquivo_mb`** (padrão 6, de 1 a 64): tamanho máximo de cada arquivo na
  análise de código (Semgrep e buscas de código ofuscado e de domínios). O padrão passa de 8 MB (0.33.3)
  para 6 MB, que ainda cobre cards como o `ha-diorama` e pesa menos na máquina. Arquivos maiores aparecem como
  "Arquivo grande não analisado", e o achado agora diz qual é o limite e onde mudá-lo. Ao mudar o limite,
  o índice de domínios citados no código é refeito na varredura seguinte.

## 0.33.3

Ajustes a partir da primeira varredura com o Trivy funcionando:

- **Python com a sintaxe nova de tipos (PEP 695):** o Semgrep do app não entendia
  `type MinhaConfigEntry = ConfigEntry[...]`, padrão nas integrações atuais, e deixava o arquivo
  inteiro sem análise (cerca de 30 arquivos). Esses arquivos agora são analisados de novo numa cópia
  temporária, com a linha reescrita na forma antiga equivalente e o mesmo número de linhas. Os achados
  voltam para o arquivo original. O mesmo vale para `def f[T](...)` e `class C[T]:`.
- **Cards que o Semgrep não conseguia abrir:** a maior parte dos "Arquivo analisado só em parte" em
  JavaScript (119 de 128) não era erro de sintaxe, e sim `Permission denied` ao abrir o arquivo. O
  Semgrep não abre parte dos `.js` de `/config` dentro do HA, embora o auditor consiga ler. Esses
  arquivos agora são copiados para a pasta de trabalho e analisados na cópia, e os achados voltam para o
  original. Se a cópia tiver um erro de verdade, o achado mostra esse erro.
- **Trivy na arquitetura certa:** sem indicar a plataforma, o Trivy analisava a variante amd64 das
  imagens multiarquitetura, mesmo numa máquina aarch64. Assim ele mostrava as CVEs da imagem errada, ou
  falhava quando ela não existia (Chromium). Agora ele pede a plataforma da máquina.
- **Imagem dos add-ons da comunidade:** os repositórios `hassio-addons/app-*` não declaram `image` no
  código. A imagem agora vem do `config.yaml` do repositório da loja (`hassio-addons/repository`), e
  SSH, AdGuard, Vaultwarden, Grafana e outros passam a ter a imagem analisada.
- **"Arquivo analisado só em parte":** a linha agora sai da própria mensagem do Semgrep, sem o
  caminho completo do arquivo.
- **Limite de tamanho da análise de código subiu de 5 MB para 8 MB por arquivo.** Cards maiores,
  como o `ha-diorama` (cerca de 6 MB), passam a ser analisados pelo Semgrep e pelas buscas de código
  ofuscado e de domínios. A varredura fica um pouco mais lenta nesses arquivos.

## 0.33.2

- **Correção: as imagens dos add-ons não eram analisadas pelo Trivy.** O Supervisor não informa a
  imagem no `/addons/<slug>/info`, então todo add-on parecia "construído localmente" e a etapa era
  pulada. A imagem agora vem do `config.yaml` do código-fonte do add-on, que o auditor já baixa, com
  `{arch}` trocado pela arquitetura da máquina. A próxima varredura completa vai analisar as imagens
  pela primeira vez, e é normal aparecerem CVEs novas.
- **"Código analisado é de outra versão" falso:** os repositórios oficiais gravam `version: dev` no
  `config.yaml` e só põem a versão certa na hora de montar a imagem. Se o código veio da tag da
  versão instalada, o aviso não aparece mais.
- **"Arquivo analisado só em parte":** o achado agora mostra a linha e a mensagem de erro do
  Semgrep, para dar para ver o trecho que ele não entendeu. Em arquivos Python o achado avisa que o
  Bandit continua analisando o arquivo.

## 0.33.1

Ajustes a partir da varredura de 24/11:

- **Diff de cards minificados:** quando o arquivo alterado é uma linha só, enorme (código minificado),
  o diff agora mostra o trecho a partir de pouco antes da primeira diferença, com a coluna. Antes ele
  cortava a linha no começo, igual nas duas versões, e não dava para ver o que mudou.
- **Bandit:** `autoescape` desligado no Jinja2 (B701) passa a Baixa, porque nas integrações o Jinja
  monta templates do HA, não páginas HTML. O aviso de "pyCrypto" (B413) também passa a Baixa: o
  pycryptodome, mantido, usa o mesmo nome `Crypto`. A cifra fraca continua marcada à parte.
- **`tarfile.extractall` sem filtro (B202):** passa a Baixa quando é só o caminho alternativo, para
  Pythons antigos, logo depois do mesmo `extractall` com `filter="data"`.
- **Arquivos de testes:** achados da análise de código em `tests/`, `test_*.py`, `conftest.py` e
  similares ficam no máximo em Baixa, com uma nota explicando. O Home Assistant não carrega esses
  arquivos. A verificação de integridade (arquivo alterado ou extra) continua com a severidade normal.
- **DNS públicos conhecidos:** IPs de Cloudflare, Google, Quad9, OpenDNS e AdGuard (como `1.1.1.1`)
  saem de "IP público fixo" (Média) e viram um achado informativo próprio.

## 0.33.0

- **Imagem pronta:** o app agora baixa a imagem publicada em `ghcr.io/diogocaseca/security-auditor`
  (amd64 e aarch64, montada e assinada pelo GitHub Actions) em vez de montar tudo na máquina. A
  instalação e as atualizações ficam bem mais rápidas, principalmente em Raspberry Pi, e todo mundo
  roda exatamente a mesma imagem.
- Depois de publicar uma versão, a imagem leva alguns minutos para ficar pronta no GitHub; atualizar
  antes disso dá erro de download (basta tentar de novo depois).

## 0.32.2

Preparação para distribuir o app com imagens prontas:

- **GitHub Actions** (`.github/workflows/build.yaml`): a cada versão, monta as imagens amd64 e
  aarch64 (em máquinas ARM nativas, sem emulação), assina com Cosign e publica em
  `ghcr.io/diogocaseca/security-auditor`, com manifesto multiarquitetura. Uma versão publicada
  nunca é sobrescrita. Todas as actions são fixadas por commit. Pull requests só montam, sem publicar.
- **Dockerfile no formato novo do Home Assistant:** imagem base multiarquitetura
  (`ghcr.io/home-assistant/base-python:3.12-alpine3.22`) direto no `FROM` e rótulos no próprio
  Dockerfile; o `build.yaml` (formato antigo, que o Supervisor vai deixar de ler) saiu.
- **Estágio experimental:** o app aparece como *experimental* na loja enquanto as regras são
  ajustadas a partir de instalações reais.
- README: instalação com o nome novo do menu (**Apps**) e aviso de projeto experimental.

Por enquanto o HA ainda monta a imagem na própria máquina: o `config.yaml` só passa a apontar para
a imagem pronta depois que a primeira publicação for conferida.

## 0.32.1

Correções a partir da primeira varredura real com o registro do Marketplace e as listas de ameaças:

- **Domínios no código:** só contam nomes numa URL (`https://…`) ou sozinhos entre aspas. Antes,
  chamadas como `console.info(`, `performance.now()` e `subprocess.run` viravam "domínios" (os TLDs
  .info, .now e .run existem, e golpistas registraram esses nomes), o que gerou 195 achados Altos
  falsos. Domínio só entre aspas (pode ser uma chave de tradução) agora é Média.
- **Integridade dos cards:**
  - todos os anexos da release são conferidos (antes, só os 20 primeiros; cards com mais anexos
    tinham arquivos legítimos marcados como "extras");
  - arquivo idêntico ao de outra release do repositório (pelo SHA-256 que o GitHub informa) vira
    "Sobra de uma versão anterior" ou "Arquivo de outra versão", Informativa: o HACS não apaga os
    arquivos antigos ao atualizar;
  - arquivo alterado que não é código (README, imagem) é Baixa;
  - o cache antigo é completado no lugar, sem baixar de novo o código-fonte dos cards.
- **Pastas com maiúsculas diferentes:** só a pasta com o nome exato do repositório fica ligada ao
  registro do HACS (uma instalação antiga em `tradingview-widget-card` herdava o registro de
  `Tradingview-Widget-Card` e era comparada com a versão errada).

## 0.32.0

DNS mais esperto, sem mandar nada da sua casa para fora:

- **Lista de ameaças do HaGeZi:** os domínios consultados são comparados com os *Threat
  Intelligence Feeds* (versão média, ~378 mil domínios de malware, phishing, C2 e golpes), baixados
  do GitHub a cada 12 h e comparados aqui dentro. Domínio da lista vira achado Alto (Médio se o seu
  filtro bloqueou todas as consultas).
- **Domínios do código na lista de ameaças:** todo nome de domínio citado no código das integrações
  e dos cards é comparado com a mesma lista; um domínio da lista vira achado Alto no componente,
  com arquivo e linha, mesmo que nunca tenha sido consultado.
- **Quem usa cada domínio:** os achados e a tabela de domínios dizem em que componente o domínio
  aparece no código ("citado no código de…") e se a primeira consulta veio logo depois de instalar
  ou atualizar algo ("primeira consulta logo depois de…").
- **DNS cifrado (DoH/DoT):** consulta a servidores como `dns.google` ou `cloudflare-dns.com`, que
  contornam o AdGuard/Pi-hole, vira achado Médio (lista *Encrypted DNS Bypass* do HaGeZi, com uma
  lista curta embutida de reserva).
- **Túnel por DNS por volume:** 50+ nomes diferentes ou 20+ consultas TXT sob o mesmo domínio em
  24 h.
- **Ritmo regular ("batimento cardíaco"):** domínio novo, que nenhum componente cita, consultado
  em intervalos quase iguais (sinal fraco, Baixa).
- O tipo da consulta (A, AAAA, TXT…) agora é lido do AdGuard Home e do Pi-hole.

## 0.31.0

- **Mais dados para a IA:** ao clicar em **Perguntar à IA**, o auditor junta dados públicos do host e
  manda como evidência, e eles aparecem no diálogo abaixo da resposta:
  - **DNS** (pelo DNS da sua casa, sem destino novo): IPs, cadeia de CNAME, servidores de nome e se há
    MX, SPF e DMARC (sem o TTL, que no cache da casa engana). Diz quando o AdGuard/Pi-hole bloqueia o domínio. Feito em Python
    (`dnspython`), sem rodar `dig`; o texto dos registros TXT não é enviado;
  - **registro (RDAP)**: data de registro e idade, expiração, registrador e status do domínio; para
    IP, rede, organização e país. O servidor vem da lista oficial da IANA (`data.iana.org/rdap`,
    guardada por uma semana) e só sai o domínio registrado ou o IP.
- **Saídas novas:** `data.iana.org` e os servidores RDAP listados pela IANA, só no clique.
- **Dependência nova:** `dnspython` 2.9.2 (com hash fixo, sem dependências).

## 0.30.8

- **HACS virou Marketplace:** o registro agora fica em `.storage/marketplace.repositories` (antes,
  `.storage/hacs.repositories`), e o auditor só procurava os arquivos `hacs.*`. Com isso, todas as
  integrações e cards apareciam como "manual", sem a integridade dos cards e sem os sinais do GitHub.
  Agora lê os dois nomes, nos dois formatos.
- **Diagnóstico no log:** avisa também quando o registro existe mas nenhum repositório aparece como
  baixado.

## 0.30.7

- **Registro do HACS no formato novo:** o auditor só lia `.storage/hacs.repositories`. Versões novas
  do HACS guardam os repositórios em `.storage/hacs.data` (por categoria), e aí todas as integrações
  e cards apareciam como "manual", sem a verificação de integridade dos cards e sem os sinais do
  GitHub (tag reescrita, repositório transferido). Agora lê os dois formatos.
- **Só os baixados:** repositórios que estão só no catálogo do HACS (nunca instalados) não são mais
  confundidos com um card ou integração de mesmo nome.
- **Diagnóstico no log:** cada varredura informa quantos repositórios baixados vieram do registro
  do HACS, e avisa se houver arquivos do HACS num formato desconhecido.

## 0.30.6

- **`secrets.yaml` em comparações:** `nome == "secrets.yaml"`, `!=` e `in (...)` (quase sempre para
  pular o arquivo) viraram a regra `auditor.py.compara-secrets-yaml`, Baixa, que não conta como
  "lê segredos" nas cadeias. Abrir o arquivo ou colocá-lo numa lista que permite ler continua Alta.
- **Bandit B506 (`yaml.load`):** com o loader do Home Assistant, o `SafeLoader` ou um loader próprio,
  agora é Baixa. Continua Média sem loader ou com `Loader`, `UnsafeLoader` ou `FullLoader`.

## 0.30.5

Falsos positivos vistos numa varredura real:

- **IP público fixo:** versões no User-Agent (`Chrome/124.0.0.0`) não contam mais como IP, e as
  faixas reservadas para documentação (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) ficam
  de fora.
- **Bandit B104** (`"0.0.0.0"`) agora é sempre Baixa: o Bandit marca qualquer texto `"0.0.0.0"`,
  inclusive comparações e listas, e só às vezes é uma porta aberta em todas as interfaces.
- **Download sem verificar o certificado:** `curl -k`/`wget --no-check-certificate` só para
  `127.0.0.1` ou `localhost` (teste do próprio container no `HEALTHCHECK`) não é mais marcado.
- **Typosquatting:** `aiofile` é um pacote legítimo e saiu da suspeita de imitar `aiofiles`.

## 0.30.4

- **"Excluir…" de um componente já apagado do HA:** dava o erro "Este componente não pode ser
  excluído da tabela" quando a pasta já não existia (o relatório ainda não sabia da remoção). Agora
  ele só sai do relatório, sem erro; se for instalado de novo, volta a ser analisado.

## 0.30.3

- **Atualizações sem aviso:** uma varredura completa que rodava com atualizações ainda na fila (por
  exemplo a do início, quando o auditor reinicia junto com outras atualizações, ou uma agendada ou
  manual logo depois de atualizar) analisava essas atualizações mas não notificava nem disparava o
  evento `security_auditor_alerta`. Agora a completa avisa sobre cada componente novo ou atualizado
  desde a última referência.
- **Varredura de instalação com falha:** as mudanças não saem mais da fila sem aviso; o auditor tenta
  de novo nas conferências seguintes (até 3 vezes) e, se continuar falhando, deixa para a próxima
  varredura completa, que analisa e avisa.

## 0.30.2

Mais três falsos positivos, vistos numa varredura real:

- **Destino suspeito:** os domínios (`transfer.sh`, `interact.sh`, `file.io`, `paste.ee`…) agora
  precisam aparecer inteiros. Antes `t('transfer.show')` era marcado como `transfer.sh`.
- **`secrets.yaml`:** só conta o nome ou caminho do arquivo, não um texto que o menciona (docstring,
  mensagem). Listas que protegem o arquivo (`PROTECTED_PATHS`, `DENY_…`, `BLOCKED_…`, `EXCLUDE_…`)
  deixaram de ser marcadas; listas que permitem a leitura continuam.
- **Arquivos de testes** (pasta `tests/`, `test_*.py`, `conftest.py`, `*.test.js`…) continuam com
  achados próprios, mas não entram mais no perfil de capacidades nem nas cadeias: o Home Assistant
  não carrega esses arquivos.

## 0.30.1

Dois falsos positivos que geravam cadeias críticas (vistos na integração sentient):

- **Lista de usuários:** `hass.auth.async_get_users()` saiu de "Criação de usuários ou tokens de
  acesso" e virou a regra informativa `auditor.py.lista-usuarios`, que não conta como "lê segredos"
  nas cadeias. Criar usuários ou tokens continua Média e entra nas cadeias.
- **Linha de código enorme:** uma linha que é quase só texto entre aspas, com palavras separadas por
  espaço (um prompt, uma mensagem), não é mais marcada. Continuam marcados código compactado, texto
  codificado (base64, hex) e qualquer linha que execute o texto com `exec`/`eval`.

## 0.30.0

Ajustes de ruído a partir de um relatório real (1.448 achados visíveis caíram para cerca de 725;
altos e críticos de 274 para cerca de 58):

- **`raw.githubusercontent.com` e gists** saíram de "destino suspeito" (Alta) e viraram a regra
  informativa `auditor.py.conteudo-github`. Pastebins, webhooks, túneis e bots continuam Alta.
- **`.storage`:** a regra genérica caiu para Baixa e não conta mais como "lê segredos" nas cadeias
  (costuma ser a integração usando o próprio arquivo). A regra crítica de autenticação passou a
  cobrir também o `.storage/core.config_entries`, que guarda as credenciais das outras integrações.
- **Bandit B324** (`md5`/`sha1` para gerar identificadores) agora é sempre Baixa.
- **Repetições agrupadas:** a mesma regra no mesmo arquivo vira um achado, com o número de
  ocorrências e as linhas; a análise incompleta vira um achado por componente.
- **Integridade:** quando os arquivos não batem com a versão registrada (inclusive pelo HACS), o
  auditor testa as releases mais novas e o branch principal; se bater, é Informativa ("Arquivos de
  outra versão do repositório oficial"). Arquivo extra que não é código passou a Baixa. As consultas
  de releases e do repositório ficam guardadas por um dia.

## 0.29.1

- **Regra de shell reverso (scripts e Dockerfile dos add-ons):** `/dev/tcp` para `127.0.0.1`,
  `localhost` ou `0.0.0.0` sem shell ligado à conexão deixou de ser marcado. É o teste de porta usado
  em `HEALTHCHECK` (ex.: `bash -c '</dev/tcp/127.0.0.1/1883'` no MQTT). Continuam marcados `/dev/tcp`
  para fora do container e qualquer shell ligado à conexão (`bash -i`, `>&`, `0>&1`), mesmo local.

## 0.29.0

- **Cadeias de comportamento:** combinações perigosas no mesmo componente viram um achado próprio,
  com as peças: lê credenciais e acessa a rede (Crítica), código escondido com capacidade perigosa
  (Crítica), acessa a rede e executa código dinâmico (Alta).
- **Perfil de capacidades:** selos na tabela de componentes (rede, comandos, segredos, código
  dinâmico, pacotes, código escondido).
- **Capacidade nova numa atualização:** quando uma versão nova traz uma capacidade que a anterior
  não tinha, sai um achado Alto (sinal típico de repositório que mudou de mãos).
- **Sinais do GitHub:** tag da versão reescrita (Alta), repositório transferido ou renomeado
  (Média) e repositório arquivado (Informativa). Cada repositório é consultado no máximo uma vez
  por dia.
- **Dependências:** pacotes maliciosos catalogados na OSV (`MAL-…`, Crítica) e nomes de
  typosquatting (Média).
- **Ofuscação e código compilado:** `chr()` em sequência, escapes `\xNN`, nomes ofuscados, linhas
  enormes, dados compactados com `exec`/`eval`, `.pyc` fora de `__pycache__` e binários dentro do
  componente.

## 0.28.0

- **Integridade dos cards do HACS** (`www/community`): cada arquivo é comparado com a release
  oficial (anexos da release, `dist/` ou raiz do repositório) na versão que o HACS registrou, e
  cada `.js.gz` criado pelo HACS é conferido contra o `.js` dele (o HA serve o `.gz` no lugar do
  original). Arquivo alterado, JavaScript extra ou `.gz` diferente = Alta.
- **Pesquisa na web para a IA:** nova opção `ia_pesquisa_web` (padrão `false`). Com ela, a IA
  pesquisa o host antes de responder (busca do próprio provedor); a resposta guardada mostra
  "+ web" no modelo. Cada consulta custa mais.
- **Testes do JavaScript da interface** (desenvolvimento): o `app.js` roda em jsdom sobre páginas
  geradas pelo template real e é testado em busca, realce, seleção, filtros, janelas e chamadas à
  API.

## 0.27.0

- **Seleção para ignorar** na tabela de domínios do DNS e na lista de achados: caixa de seleção em
  cada linha/achado, caixa para selecionar todos os visíveis (respeita a busca e os filtros) e o
  botão **Ignorar selecionados (n)…**, com um motivo só.
- Os achados selecionados viram um único item da lista de ignorados; cada um funciona como "Só
  este achado" (achados iguais continuam escondidos e os novos aparecem).

## 0.26.0

- **Integridade com manifest desatualizado:** quando o HACS não informa a versão instalada e os
  arquivos não batem com a versão do `manifest.json`, o auditor testa as 5 releases mais recentes
  do repositório. Se alguma for idêntica arquivo a arquivo, os alertas "Arquivo diferente da
  release oficial" dão lugar a um achado informativo "Versão do manifest desatualizada" (caso do
  `gensyn/ssh_docker`, que declara 1.2.0 em todas as versões até a v1.3.2). Se nenhuma bater,
  ficam os alertas de sempre.

## 0.25.1

- **DNS:** com "Mostrar domínios ignorados" marcado, os botões **Ignorar todos…** e **Perguntar à
  IA sobre todos…** ficam escondidos (eles valem para a tabela de domínios consultados).

## 0.25.0

- **Perguntar à IA nos achados:** quando o trecho de código de um achado tem uma URL ou um IP, ele
  ganha o botão **Perguntar à IA sobre <host>** (um por host, até 5). A resposta usa a mesma
  janela e o mesmo cache da aba DNS e aparece como selo "IA: …" no achado.
- Só o host sai do add-on: da URL, caminho, query (onde ficam tokens) e usuário/senha ficam de
  fora. IPs da rede local, nomes locais e endereços de documentação não são oferecidos. A API só
  aceita domínios vistos no DNS ou hosts dos achados do relatório mais recente.

## 0.24.0

- **Perguntar à IA sobre todos…:** novo botão no topo da tabela de domínios do DNS (com a IA
  configurada). Pergunta pelos domínios visíveis que ainda não têm resposta guardada, um por vez,
  depois de mostrar quantos são e pedir confirmação. Dá para parar clicando de novo; para no
  primeiro erro (chave recusada, limite de uso etc.).

## 0.23.3

- **Busca e realce da linha** também na lista de ignorados, na tabela de domínios do DNS e na lista
  de domínios ignorados. A caixa "Filtrar…" mostra só as linhas com o texto digitado (em qualquer
  coluna); clicar numa linha realça ela.

## 0.23.2

- **Realce da linha clicada** nas tabelas de componentes e de domínios do DNS. Clicar em outra
  linha move o realce; clicar de novo na mesma tira. Botões e links da linha funcionam como antes.

## 0.23.1

- **Ignorar achados por nível…:** botão único no topo da lista de achados (tela de um componente).
  Abre a escolha de níveis e ignora os achados atuais do componente nesses níveis; achados novos
  continuam aparecendo. Os níveis marcados nos chips já vêm selecionados.

## 0.23.0

- **Componentes ignorados saem da tabela de componentes.** Quem foi ignorado com **Ignorar…**
  (fora da varredura) aparece só na lista de ignorados. Para voltar a analisar, remova o item da
  lista: o componente volta para a tabela na hora, com um aviso, e é analisado na próxima
  varredura.
- O botão **Voltar a analisar** (0.22.1) saiu, porque a lista de ignorados já faz isso.
- Com o quadro **Ignorados** aberto, clicar num quadro de nível fecha a lista de ignorados e mostra
  o resumo filtrado por aquele nível.

## 0.22.2

- **Correção:** o botão da linha do componente (**Ignorar…** ou **Voltar a analisar**) agora segue
  a lista de ignorados atual, e não o relatório da última varredura. Antes, um componente que já
  tinha saído da lista ainda mostrava **Voltar a analisar**, e o botão dava "Este componente não
  está ignorado". Enquanto a próxima varredura não roda, a linha avisa que a mudança está pendente.

## 0.22.1

- **Voltar a analisar:** componentes ignorados (fora da varredura) mostram este botão na linha, no
  lugar de **Ignorar…**. Ele remove o item da lista de ignorados e o componente volta a ser
  analisado na próxima varredura. Se o componente estiver ignorado por um curinga (ex.: `meu_*`),
  o auditor explica e pede para remover pela lista, porque o item vale para outros componentes.

## 0.22.0

- **Ignorar achados…:** novo botão em cada linha da tabela de componentes (com achados). Ignora os
  achados atuais do componente nos níveis escolhidos (um, vários ou todos). Achados iguais
  continuam escondidos, achados novos aparecem, e o componente continua sendo analisado.
- **Ignorar estes níveis…** agora tem a opção **Todos os níveis** (todos os achados atuais, em
  todos os componentes; os novos continuam aparecendo).

## 0.21.0

- **Ignorar estes níveis…** agora ignora só os achados que existem no momento, num único item da
  lista ("N achados atuais"). Achados iguais a eles continuam escondidos; achados novos nesses
  níveis aparecem normalmente. Itens de nível antigos continuam valendo como regra.
- **Ignorar…** na linha do componente volta a tirar o componente da varredura (como até a
  0.19.x), agora sem escolha de níveis e para qualquer componente. O botão **Não analisar…** da
  0.20.0 saiu, porque fazia a mesma coisa. Itens antigos de componente inteiro (regra `*`, todos
  os níveis) voltam a tirar o componente da varredura.
- **Busca por nome** na tabela de componentes: a caixa "Filtrar por nome…" mostra só os componentes
  cujo nome contém o texto, inclusive os sem achados.

## 0.20.0

- **Ignorar não tira mais o componente da varredura.** Ignorar todas as regras em todos os níveis
  só esconde os achados; o componente continua sendo analisado. Itens antigos que pulavam o
  componente passam a só esconder os achados.
- **Não analisar…:** novo botão na tabela de componentes para tirar um componente da varredura de
  propósito (fica na lista de ignorados, marcado "não é analisado").
- **Excluir…:** novo botão na tabela de componentes para componentes removidos do HA cujos
  arquivos ficaram no disco. O componente sai da tabela e da varredura e volta sozinho se for
  reinstalado ou atualizado; se os arquivos sumirem, a exclusão é apagada. A lista de excluídos
  fica abaixo da tabela, com **Restaurar**. O auditor não apaga arquivos.
- **Correção:** incluir algo na lista de ignorados apagava a data de descoberta dos componentes
  (e a ordem "mais novos no topo") até a próxima varredura.

## 0.19.3

- **Quadro "Ignorados":** o texto agora é só "Ignorados", com a quantidade de itens da lista no
  número.

## 0.19.2

- **Correção:** o link "Abrir o Security Auditor" dos avisos no HA abria o dashboard principal.
  Ele usava `/hassio/ingress/<slug>`, endereço que o HA não tem mais. Agora abre o painel do
  auditor na barra lateral (`/<slug>`) ou, com "Mostrar na barra lateral" desligado, a página do
  add-on (`/config/app/<slug>/info`). Avisos já criados continuam com o link antigo.

## 0.19.1

- **Quadro "Ignorados":** o número grande agora é a quantidade de itens na lista de ignorados (o
  que o quadro abre), e embaixo aparece quantos achados eles escondem nesta varredura. Antes o
  número era o de achados escondidos, e mostrava "0" com itens na lista quando eles pulam
  componentes inteiros ou não batem com nenhum achado do relatório atual.

## 0.19.0

- **Perguntar à IA (aba DNS):** novo botão em cada linha da tabela de domínios que pergunta ao
  Gemini ou ao Claude se o domínio é conhecido como malicioso, suspeito ou provavelmente seguro,
  com uma explicação curta. A resposta fica guardada e aparece como selo "IA: …" na linha;
  **Perguntar de novo** consulta outra vez.
- Novas opções `ia_provedor` (`desligado`, `gemini` ou `claude`; padrão `desligado`),
  `ia_chave_api` e `ia_modelo` (vazio = `gemini-3.5-flash-lite` ou `claude-opus-5-5`).
- É a única saída de dados do add-on, e é opcional: só o nome do domínio é enviado, só quando o
  usuário clica, só para domínios que o auditor viu, e o cliente HTTP só aceita o host do provedor
  escolhido. A chave é mascarada nos logs. A resposta é a opinião de um modelo e não gera achados.

## 0.18.0

- **Verificação de DNS separada:** a cada `intervalo_dns_minutos` (0 a 1440, padrão 120) o auditor
  relê o log do AdGuard/Pi-hole e atualiza só a parte de DNS do relatório, sem varrer os
  componentes de novo. Verificações de DNS seguidas viram uma entrada só no histórico ("Verificação
  de DNS"), para não empurrar as varreduras completas para fora da retenção. Com `0`, o DNS roda só
  junto com a varredura completa, como antes.
- **Aviso de DNS no HA:** achado de DNS novo a partir de `aviso_nivel_minimo` cria a notificação
  `security_auditor_rede_dns` e dispara o evento `security_auditor_alerta` (`componente: dns`,
  `mudanca: verificacao_dns`).
- **Correção:** achados de DNS não aparecem mais como "novos" só porque mudou o horário da última
  consulta ou a contagem; a identidade deles agora é só o domínio (ou a lista de domínios). Na
  primeira varredura depois de atualizar, os achados de DNS existentes aparecem como novos uma vez.

## 0.17.2

- Nova opção `intervalo_verificacao_minutos` (1 a 60, padrão 2), logo abaixo de
  `verificar_instalacoes`: define de quanto em quanto tempo o auditor confere o que está
  instalado.

## 0.17.1

- **DNS:** "Mostrar domínios ignorados" agora troca a tabela de domínios consultados pela lista de
  domínios ignorados (e volta ao desmarcar); a escolha continua depois de editar ou remover um
  item. O botão **Ignorar domínio…** foi para o topo da tabela, ao lado de **Ignorar todos…**.

## 0.17.0

- **Verificação de instalações e atualizações:** a cada 2 minutos o auditor confere o que está
  instalado (arquivos de `custom_components/` e `www/community/`, sem ler o conteúdo, e versão dos
  add-ons). Quando algo é instalado, atualizado ou removido, espera a instalação terminar e varre
  **só aquele componente** (segundos); o resto do relatório vem da última varredura completa. No
  histórico aparece como "Instalação/atualização: nome (novo)". Opção `verificar_instalacoes`.
- **Avisos no HA:** notificação persistente quando o componente verificado tem achados a partir
  de `aviso_nivel_minimo` (padrão: alta) ou está na lista negra, e o evento
  `security_auditor_alerta` sempre, para automações (ex.: aviso no celular). O auditor avisa, não
  bloqueia.
- **DNS:** botão **Ignorar todos…** na tabela de domínios, que ignora de uma vez todos os domínios
  da tabela que ainda não estão ignorados.

## 0.16.0

- **Mais novos no topo:** a tabela de componentes e a lista de achados de cada componente são
  ordenadas pela data de descoberta (a primeira varredura em que apareceram), da mais nova para a
  mais antiga; a data aparece na linha do componente ("descoberto em") e em cada achado. Na
  primeira varredura depois da atualização, as datas são recuperadas dos relatórios guardados.
- A lista de ignorados e a lista negra pessoal também mostram os itens mais novos primeiro.
- **Domínios ignorados no DNS:** botão **Ignorar…** em cada linha da tabela de domínios e
  **Ignorar domínio…** abaixo dela, com motivo editável e curingas (`*.exemplo.com` vale para o
  domínio e todos os subdomínios). Os domínios ignorados saem dos achados de DNS (aleatórios,
  bloqueados, novos e suspeitos) a partir da próxima varredura e ficam escondidos na tabela
  ("Mostrar domínios ignorados" para vê-los).
- **Tabela de domínios:** os descobertos por último ficam no topo (data da primeira consulta, na
  nova coluna "Descoberto em"), com os mais consultados como desempate.
- **Celular:** a barra do topo não fica mais presa ao rolar a tela.

## 0.15.0

- **Tradução completa da interface para o inglês:** detalhes dos componentes (integridade,
  tráfego, "não verificado"), categorias e fontes dos achados, trechos explicativos (linhas do
  DNS, quadro da lista negra, picos de tráfego), título e aviso da tabela de domínios, motivos
  do teste de conexão DNS, status da varredura (nome da etapa), mensagens de erro da API e o
  sufixo do motivo de itens ignorados.
- **Sensores:** os nomes exibidos no HA seguem o idioma escolhido; entity_id, valores de estado e
  unidade não mudam (automações e estatísticas continuam funcionando).
- **Documentação em inglês** (DOCS.md e README.md, exibidos no HA); as versões em português ficam
  em DOCS.pt-BR.md e README.pt-BR.md.
- Os logs continuam em português.

## 0.14.0

- **Achados em inglês:** título, explicação e recomendação de todos os achados (33 regras do
  Semgrep, Bandit, integridade, dependências, permissões, código e imagem dos add-ons, tráfego,
  DNS, lista negra e avisos do auditor) são gerados nas duas línguas e exibidos no idioma
  escolhido. O mascaramento de segredos também vale para o texto em inglês.
- Relatórios gerados antes desta versão continuam em português até a próxima varredura.
- Ainda em português: detalhes dos componentes na tabela, título e aviso da tabela de domínios,
  mensagens de erro da API, sensores e documentação.

## 0.13.2

- A aba **DNS** fica logo depois de **Componentes**.

## 0.13.1

- Nova aba **DNS** (aparece com AdGuard/Pi-hole configurado): situação dos servidores com
  "Testar conexão", resumo dos achados de DNS com "Ver achados" e a tabela de domínios. O
  item Rede/DNS saiu da tabela de componentes. "Voltar" na lista de achados retorna à aba de
  origem.
- A aba "Início" passou a se chamar **Componentes**.

## 0.13.0

- **Interface em inglês e português**, com o seletor **EN | PT** no topo. O padrão é inglês; a
  escolha fica guardada no add-on e vale em qualquer navegador (inclusive no app do HA).
- Datas no formato de cada idioma.
- Ainda em português: o texto dos achados (título, explicação e recomendação), os detalhes
  gerados na varredura e as mensagens de erro da API.

## 0.12.1

- Filtro **Só lista negra** na tabela de componentes: mostra só os componentes com o selo
  (inclusive "possível correspondência"). Aparece quando há algum marcado e fica na URL.

## 0.12.0

- Nova aba **Lista negra**: mostra a situação da lista comunitária e permite adicionar, editar e
  remover itens da lista pessoal pela tela (formulário com a mesma validação do arquivo).
- Na tela de um componente, **Adicionar à lista negra…** abre o formulário já preenchido com o
  tipo, o GitHub, o nome e (add-ons) a imagem.
- Os itens ficam no banco do add-on (o `/config` continua somente leitura).
- **A lista pessoal por arquivo (`/config/security_auditor/lista_negra.json`) foi removida:** o
  arquivo não é mais lido. Se você o usava, recrie os itens na aba Lista negra e apague o arquivo
  (o log avisa enquanto ele existir).

## 0.11.0

- **Lista negra (fase 4):** a lista comunitária passa a incluir a lista de removidos do HACS e a
  de integrações bloqueadas pelo Home Assistant. Novas categorias `removido` e `incompativel`;
  o achado mostra a fonte de cada item. Itens do HA casam pelo domínio da integração (é como o
  próprio HA bloqueia), com a severidade cheia.
- Compatibilidade: itens com categoria, tipo ou fonte de uma versão mais nova do formato são
  ignorados (com aviso no log) em vez de virar erro.

## 0.10.0

- **Lista negra comunitária (fase 2):** baixada do repositório `diogocaseca/ha-security-blocklist`
  a cada varredura (no máximo a cada 6 horas) e somada à lista pessoal.
  - Só é usada com **assinatura Ed25519 válida** (chave pública embutida no add-on); listas com
    assinatura inválida, chave desconhecida, formato errado ou mais antigas que a cópia local
    são recusadas, mantendo a cópia anterior.
  - Avisos no relatório quando a lista nunca pôde ser baixada ou quando a cópia passa de 7 dias.
  - Nova opção `lista_comunitaria` (ligada por padrão). Logs de cada verificação.

## 0.9.0

- **Lista negra (fase 1):** componentes reportados ganham o selo **Lista negra** na tabela e um
  achado com motivo, versões afetadas e links de evidência. Compara pelo repositório do GitHub,
  pela imagem do add-on (forte) ou só pelo nome ("possível correspondência", um nível abaixo),
  respeitando a faixa de versões. A lista só acrescenta avisos e a comparação é toda local.
- Lista pessoal em `/config/security_auditor/lista_negra.json`. A lista comunitária
  (`diogocaseca/ha-security-blocklist`) já é lida do cache; o download automático vem na fase 2.

## 0.8.2

- Espaço entre a linha "Servidores DNS" e o aviso de revisão humana na tela inicial.

## 0.8.1

- **Teste de conexão com o AdGuard Home e o Pi-hole** ao iniciar o add-on: faz login e lê a
  versão de cada servidor. O resultado aparece no topo da tela inicial (✓ conectado com a
  versão, ou ✗ com o motivo: senha recusada, endereço/porta, certificado, tempo esgotado…) e no
  log, com o tempo de resposta. O botão **Testar conexão** repete o teste a qualquer hora.
- Filtro de **tipo** na tabela de componentes (integração, frontend, add-on…), guardado na URL
  como os níveis.

## 0.8.0

- **Componentes ignorados por inteiro não são mais varridos.** Um item da lista de ignorados
  (ou da `allowlist`) com o nome do componente, regra `*`, todos os níveis e sem arquivo ou
  achado específico faz o componente ser pulado: nenhuma ferramenta roda nele (Semgrep,
  Bandit, pip-audit, integridade, permissões, código, Trivy). Ele aparece na tabela como "não
  verificado" e a lista de ignorados marca esses itens com "não é verificado". O diálogo de
  ignorar avisa antes de confirmar. Itens com só alguns níveis ou só uma regra continuam sendo
  verificados normalmente. Um curinga sozinho (`*`) nunca pula nada.

## 0.7.9

- Lista de ignorados: botão **Editar** para mudar o motivo de um item (Enter salva, Esc
  cancela). O motivo novo aparece na hora nos achados ignorados do relatório.

## 0.7.8

- Diálogo de ignorar: opção **Todos os níveis**, que marca ou desmarca todos de uma vez.
  Não aparece em "Ignorar estes níveis…", em que todos os níveis em todos os componentes
  ignorariam tudo.

## 0.7.7

- Opção **Esconder componentes sem achados** na tabela de componentes, marcada por padrão e
  lembrada no navegador. Componentes cujos achados foram todos ignorados também somem.

## 0.7.6

- Histórico de verificações com paginação (10 por página) e o total de verificações guardadas.

## 0.7.5

- Duas abas no topo: **Início** (o resumo) e **Histórico de verificações**, que agora fica só
  na sua aba, fora da tela inicial.
- O histórico ganhou a coluna **Duração** de cada verificação.

## 0.7.4

- O quadrado **Ignorados** abre uma aba própria com a lista de ignorados: a tabela de
  componentes, o histórico e o resto do resumo ficam escondidos. Volta pelo próprio quadrado,
  por "Voltar para o resumo" ou pelo voltar do navegador.
- Removido o quadrado "Novos desde a anterior". Os achados novos continuam marcados com
  "Novo", há o filtro "Só novos" e o sensor `sensor.security_auditor_novos_achados`.

## 0.7.3

- Clicar num componente abre uma **tela só com os achados dele** (com filtros por nível,
  contagem por nível e botão "Voltar para o resumo"), em vez de rolar a página. O voltar do
  navegador também funciona, e os níveis marcados no resumo continuam marcados ao voltar
  (ficam na URL, então recarregar a página também os mantém).
- Quadrado **Ignorados** junto dos cartões de nível: mostra quantos achados estão ignorados e
  abre ou fecha a lista de ignorados (que agora fica escondida até ser aberta).

## 0.7.2

- Removidas as opções antigas de DNS (`dns_provider`, `dns_url`, `dns_username`,
  `dns_password`). Use `adguard_*` e `pihole_*`. Se você ainda usava as antigas, copie os
  valores para os campos novos antes ou depois de atualizar.

## 0.7.1

- Ícone e logo do add-on (casa com escudo), exibidos na loja e na lista de add-ons do HA.

## 0.7.0

- O auditor não audita mais a si mesmo: o próprio add-on sai das análises de permissões,
  código, imagem e tráfego.
- DNS: **AdGuard Home e Pi-hole juntos**. Novas opções `adguard_url`, `adguard_username`,
  `adguard_password`, `pihole_url` e `pihole_password`; com os dois preenchidos, as consultas
  são somadas e a tabela mostra em qual servidor cada domínio apareceu. Se um falhar, o outro
  continua sendo usado.
- As opções antigas `dns_provider`, `dns_url`, `dns_username` e `dns_password` continuam
  aceitas.
- Lista de ignorados: botão **Ignorar…** em cada linha da tabela de componentes (respeita os
  níveis marcados nos cartões) e **Ignorar estes níveis…** para ignorar um nível inteiro em todos
  os componentes. Itens da lista podem ser restritos por nível.

## 0.6.0

- Botão **Cancelar varredura**: encerra as ferramentas em execução e salva o parcial como
  "Cancelada" (mascarado, fora da comparação). O agendamento continua normalmente.
- **Lista de ignorados** na interface: botão "Ignorar…" em cada achado (só o achado, a regra no
  arquivo, no componente ou em todos), inclusão manual e remoção. Vale na hora para o relatório
  mais recente e os sensores. As entradas da `allowlist` aparecem na lista como "Configurações".
- Os cartões de severidade agora filtram também a **tabela de componentes**; dá para marcar mais
  de um nível ao mesmo tempo.

## 0.5.0

- Proteções contra sobrecarga do HA, combináveis na nova opção `modo_execucao`:
  - `prioridade_baixa`: CPU `nice 19` e disco na classe ociosa para o auditor e as ferramentas;
  - `modo_leve`: Semgrep com 1 processo e teto de memória, Trivy com paralelismo 1, pausas;
  - `aguardar_folga`: espera a carga e a memória do host antes das etapas pesadas e adia a
    etapa (achado "Etapa adiada") se o sistema não desocupar;
  - `horario_fixo`: varredura diária em `horario_varredura`, no fuso do HA.
- Padrão: `prioridade_baixa` + `aguardar_folga`.
- Novas opções: `horario_varredura`, `memoria_minima_mb`, `carga_maxima_por_cpu`.
- O topo do relatório mostra as proteções ativas.

## 0.4.2

- Segurança: varreduras canceladas (por exemplo, ao atualizar ou parar o add-on) ou que
  falhavam no meio salvavam o relatório parcial sem mascarar segredos nos trechos de código.
  Agora o mascaramento é aplicado sempre antes de salvar. Recomenda-se atualizar.

## 0.4.1

- Verificação de saúde para o Watchdog (`/api/status`): com a chave Watchdog ligada, o
  Supervisor reinicia o add-on também se ele travar sem cair.
- Documentação completa (DOCS.md).

## 0.4.0

- Fase 3: domínios consultados pelo host do HA via AdGuard Home ou Pi-hole v6 (opcional).
  Achados para serviços de exfiltração, pools de mineração, domínios aleatórios, bloqueados e
  novos; seção "Domínios consultados" no relatório.
- Licença MIT.

## 0.3.1

- Corrige o perfil AppArmor que impedia o add-on de iniciar
  (`env: can't execute 'bashio': Permission denied`). Execução continua proibida em `/data`,
  `/tmp`, `/dev/shm` e `/config`.

## 0.3.0

- Fase 2: auditoria dos outros add-ons: permissões, código-fonte no GitHub (Dockerfile,
  scripts, `map`), imagens com Trivy em modo remoto, histórico de CPU/memória/rede e picos de
  tráfego de saída.
- Novas opções: `addons_scan`, `image_scan`, `image_scan_skip`, `stats_interval_minutes`.

## 0.2.0

- Fase 1: integrações customizadas e `www/`: Semgrep com regras próprias e Bandit,
  pip-audit via OSV, integridade contra a release do GitHub.
- Seletor de tema Sistema / Claro / Escuro.

## 0.1.0

- Base: Ingress, varredura agendada e manual, sensores, relatório HTML/JSON, comparação com a
  varredura anterior, allowlist e mascaramento de segredos.
