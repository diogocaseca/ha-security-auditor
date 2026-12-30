# HA Security Auditor

*[Versão em português](DOCS.pt-BR.md)*

HA Security Auditor examines your Home Assistant installation for signs of risk: suspicious code
in custom integrations and in the frontend (`www/`), tampered files, vulnerable dependencies,
add-ons with broad permissions, images with CVEs, abnormal traffic spikes and suspicious domains.

> **The auditor points out what deserves human review. It does not decide on its own that
> something is malicious.** A finding is an invitation to look at the code or the configuration,
> not a verdict. Many findings have legitimate explanations (a hardware add-on *needs* device
> access). Each finding explains why it caught attention and what to do.

## Contents

- [Installation](#installation)
- [First use](#first-use)
- [What is checked](#what-is-checked)
- [Options](#options)
- [Overload protection](#overload-protection)
- [Installs and updates](#installs-and-updates)
- [Ignore list and allowlist](#ignore-list-and-allowlist)
- [Blocklist](#blocklist)
- [Sensors](#sensors)
- [Severities and risk score](#severities-and-risk-score)
- [Requested permissions and why](#requested-permissions-and-why)
- [Where the auditor connects to](#where-the-auditor-connects-to)
- [Secrets](#secrets)
- [Limitations](#limitations)
- [Stored data](#stored-data)
- [Troubleshooting](#troubleshooting)

## Installation

1. In **Settings → Add-ons → Add-on store**, open the **⋮ → Repositories** menu.
2. Add `https://github.com/diogocaseca/ha-security-auditor` and close.
3. Find **HA Security Auditor** in the store, install it and click **Start**.
4. Turn on **Show in sidebar** to get the **Security Auditor** shortcut in the menu.
5. (Recommended) Turn on **Watchdog**. The Supervisor restarts the add-on if it crashes or if the
   health check (`/api/status`) stops answering. Long scans do not trigger the watchdog: the heavy
   work runs outside the web server.

Supported architectures: `amd64` and `aarch64` (Raspberry Pi 4/5 with a 64-bit system).

## First use

With the `scan_on_start` option on (default), the first scan starts as soon as the add-on starts.
You can also click **Scan now** at the top of the page. While a scan runs, a **Cancel scan** button
appears: running tools are stopped and what was already analysed is saved in the history as
"Cancelled" (a cancelled scan does not become the comparison baseline).

- The **first scan takes longer**: Trivy downloads its vulnerability database (a few hundred MB,
  kept in `/data`) and the integrations' code is downloaded from GitHub for comparison. Later scans
  reuse the cache.
- The first scan is the **baseline**: nothing shows as "new". From the second one on, the report
  highlights what appeared and what was resolved.
- By default the auditor runs with **low priority** and **waits for the system to be idle** before
  the heavy steps; on a Raspberry Pi, consider adding `modo_leve` and `horario_fixo` (see
  [Overload protection](#overload-protection)).
- **Traffic spike** detection only starts after about 1 hour of collection (12 samples with the
  default 5-minute interval).

The page has the tabs **Components**, **Scan history** and **Blocklist**. In the report you find:

- cards with the total per severity: click one or more to filter the components table (only
  components with findings at the chosen levels remain); click again to clear;
- the components table with the risk score and details (version, source, integrity, analysed
  code, traffic, CVEs). **Hide components without findings** is ticked by default; untick it to see
  clean components too. The **Type** selector shows only integrations, frontend, add-ons, etc., and
  **Blocklist only** (shown when some component is flagged) shows only blocklisted components.
  The **newest components come first**: the table is ordered by discovery date (the first scan in
  which the auditor saw the component, shown as "discovered"), with the risk score as tie-breaker;
- a component's findings: **click its name in the table** to open a page with only its findings,
  with level filters. Use **← Back** (or the browser's back); the levels that were ticked stay
  ticked;
- each finding with component, type, discovery date (findings are ordered newest first too),
  file and line, code snippet (with secrets masked), why it is
  suspicious and what to do;
- filters by text, "New only" and "Show suppressed";
- the **Ignore…** button on each finding and the **Ignored** card, which shows how many findings are
  ignored and opens the [ignore list](#ignore-list-and-allowlist) in its own view;
- the **Scan history** tab, with status, duration and totals of each scan, 10 per page (click the
  date to open that report). The last `report_retention` scans are kept (default 10, up to 100);
- the **Export JSON** button, which downloads the last full scan. To export other checks, tick them in
  the **Scan history** tab: each row has a checkbox, the header one selects the whole page and **Select
  all N** selects every page. With something ticked, the button becomes **Export selected (N)** and
  downloads those checks in a single file, newest first (up to 200; **Clear selection** goes back to the
  last full scan). The selection survives page changes in the history while the browser tab stays open.
  The last full scan is never removed by the history cleanup;
- the **System / Light / Dark** theme selector;
- the **EN | PT** language selector (English is the default). The choice is stored in the add-on
  and applies to any browser, including the HA mobile app. Findings also show in the chosen
  language (reports created before version 0.14.0 stay in Portuguese until the next scan).

## What is checked

### Custom integrations and frontend (`/config/custom_components` and `/config/www`)

**Static analysis** with [Semgrep](https://semgrep.dev) (custom rules) and
[Bandit](https://bandit.readthedocs.io). The auditor builds the file list and passes it
explicitly, so `*.min.js` files and `tests/` folders (which Semgrep skips by default) are analysed
too. When Bandit and Semgrep flag the same line, only one finding is kept.

| Rule | What it looks for | Severity |
|---|---|---|
| `auditor.py.ofuscacao-decodifica-e-executa` | base64/zlib/marshal/hex decoded and executed | Critical |
| `auditor.py.download-e-execucao` | content downloaded from the network reaching `exec`/`eval`/subprocess | Critical |
| `auditor.py.shell-reverso` | socket redirected to a shell | Critical |
| `auditor.py.acesso-storage-auth` | reading `.storage/auth*` (users and tokens) or `.storage/core.config_entries` (credentials of every integration) | Critical |
| `auditor.py.eval-dinamico` | `eval`/`exec`/`compile` with dynamic data | High |
| `auditor.py.marshal-loads` | bytecode loading | High |
| `auditor.py.builtins-indireto` | `getattr(__builtins__, ...)` and similar | High |
| `auditor.py.shell-true` | command run through a shell | High |
| `auditor.py.instalacao-de-pacote-em-tempo-de-execucao` | `pip install` done by the integration itself | High |
| `auditor.py.destino-suspeito` | webhooks, pastebins, tunnels, Discord and Telegram bots | High |
| `auditor.py.acesso-secrets-yaml` | direct read of `secrets.yaml` | High |
| `auditor.py.compara-secrets-yaml` | name compared with `secrets.yaml` (almost always to skip the file) | Low |
| `auditor.codigo.dominio-em-lista-de-ameacas` | domain mentioned in the code (integrations and cards) that is on HaGeZi's threat list (*Threat Intelligence Feeds*, medium version, downloaded from GitHub every 12 hours and compared in here), even if the component has not used it yet. Only names in a URL or alone between quotes count, not calls like `console.info(` | High (in a URL); Medium (only between quotes) |
| `auditor.py.acesso-storage` | other uses of `.storage` (usually the integration's own data file) | Low |
| `auditor.py.execucao-de-comandos` | `subprocess`, `os.system`, `os.exec*` | Medium |
| `auditor.py.carregamento-dinamico-de-modulo` | modules loaded from arbitrary paths | Medium |
| `auditor.py.ip-fixo-publico` | hard-coded public IP in the code (not versions like `Chrome/124.0.0.0`, documentation ranges, the CGNAT/Tailscale range `100.64.0.0/10` or networks in CIDR notation like `52.0.0.0/8`) | Medium |
| `auditor.py.tokens-de-acesso` | creation of HA users/tokens | Medium |
| `auditor.py.lista-usuarios` | reading the HA user list | Info |
| `auditor.py.blob-codificado` | long base64/hex string | Medium |
| `auditor.py.url-fixa` | hard-coded URLs (for review) | Info |
| `auditor.py.conteudo-github` | GitHub "raw" files or gists (usually data; worth knowing what is downloaded) | Info |
| `auditor.js.ofuscacao-decodifica-e-executa` | `eval(atob(...))` and similar | Critical |
| `auditor.js.acesso-token-ha` | reading the access token (`hassTokens`) in the browser | High |
| `auditor.js.token-api-local` | access token used only in a relative `fetch("/api/...")`, to HA itself | Low |
| `auditor.js.destino-suspeito` | exfiltration services in scripts | High |
| `auditor.js.eval-dinamico` | `eval`/`new Function` with dynamic data | Medium |
| `auditor.js.codigo-remoto` | script loaded from an external address (`import()`, `importScripts()` or `.src =` with an address ending in `.js`/`.mjs`) | Medium |
| `auditor.js.ip-fixo-publico` | connection to a hard-coded public IP (not the CGNAT/Tailscale range `100.64.0.0/10`) | Medium |
| `bandit.*` | other Bandit warnings (pickle, disabled TLS...) | as reported by Bandit (weak hash, B324, and "0.0.0.0", B104, are always Low; `yaml.load`, B506, is Low with a safe or custom loader) |

Repeated hits of the same rule in the same file show up as **one** finding, with the number of
occurrences and their lines; files Semgrep could not fully analyse are listed in one finding per
component. In large files, which rule runs out of time depends on the machine's load. So when Semgrep
does not finish a file and the component has not changed since the previous scan, the previous Semgrep
findings in that file stay in the report, with the note "finding from the previous scan". Without this,
a finding and the chain it formed disappeared in one scan and came back in the next. Only what the same
rules and the same Semgrep version found is kept: when an auditor update changes the rules, a finding they
no longer report (a fixed false positive, for example) leaves the report. If time or memory ran out on the file, a finding that leaves
this way is not listed under "Resolved", because it was not checked; if it still exists, it comes back as
new when Semgrep finishes the file.

**Second attempt on files that ran out of time.** In the normal pass each rule has 30 s per file. On
files where a rule went over that, Semgrep runs again, one file at a time, with 120 s per rule
and always on a copy (some files can only be opened that way). The queue rotates between scans: first the files that
never had the attempt or have changed, then those that had it longest ago. The result of
a file that finishes is stored for up to 90 days (only the rule, the position and the masked error
message, not the code) and reused while the file, the rules and Semgrep stay the same. A file where two rules run
out of time, or that takes over 5 min, gives way to the next one. The second attempt has a total time per
scan (20 min; 10 min with `modo_leve`) and waits for the system to calm down, like the other heavy steps (that wait does not count towards the time set aside). The top of the
report and the export show the modes used and how many files were tried, finished and reused.
The History tab and the export also show how long each scan step took. A file that finishes no longer shows as partially
analysed; one that does not finish, or does not fit in the time, stays, and the finding says which of the
two happened. Files with syntax errors ("PartialParsing", "Syntax error") do not change with more time
and stay as they are. When a partially analysed file is identical to the official release (checked by the
integrity verification), the finding says so: it hides nothing, but it helps tell an author's library
apart from a file changed in your installation.

**Files Semgrep cannot read.** In some cards Semgrep does not understand the syntax of the whole file ("Syntax
error") or runs out of memory, and no rule sees anything. In those cases the finding says "File not analysed by
Semgrep" (instead of "only partially") and the auditor searches for the main signs as text: `eval`/`Function`,
remote code, decode and run, Home Assistant token, suspicious destinations and hard-coded IP. It is less precise
and the finding says so. If the file is also not confirmed as identical to the official release, the level goes up
to Medium. With "PartialParsing" the rules do run and only the part near the error can be missed.

**Code inside packages.** An integration can ship its own code and its libraries inside `.whl`, `.zip` or
`.tar.gz` files. The auditor opens these packages (including a zip with another extension and a package inside
a package), without running or installing anything, and puts the code through the same rules. Common libraries
use `eval`, `subprocess` and so on: that goes into a single Medium finding per component, with the list of
packages. A package with something a normal library does not do (hidden code, download and run, reading HA
secrets or tokens, `.pyc`) gets its own finding. The result for each file is kept for up to 90 days (only rule and line, not
the code). The first analysis of a large package can take more than one scan (up to about 20 min in each; 10
with `modo_leve`); whatever is left, over the limit or password-protected shows as not analysed. Native
libraries (`.so`) are only pointed out, and the versions of bundled libraries are not compared with the
vulnerability database.

**Dependencies.** The `requirements` in `manifest.json` are audited with
[pip-audit](https://pypi.org/project/pip-audit/) against the [OSV](https://osv.dev) database. It
runs in `--no-deps --disable-pip` mode: it only queries the database and never installs or resolves
packages, because resolving could run third-party `setup.py` files. That is why only requirements
with an exact version (`==`) can be audited; the others show up as informational. Dependencies
installed from a URL or git repository show up as Medium. Every requirement name (with or without a
version) is also checked against the OSV catalogue of **malicious packages** (`MAL-…` entries, from
the OpenSSF; only the package name is sent) = Critical, and against a list of popular packages for
**typosquatting** (a name one letter away from, say, `requests` or `aiohttp`) = Medium.

**Obfuscation and compiled code.** Besides the Semgrep rules, the auditor looks in each Python file
for text built with `chr()` in sequence, long runs of `\xNN`, variable names like `O0O0O0`, code lines
over 2000 characters, and compressed data (`zlib`, `lzma`, `bz2`, `gzip`, `marshal`) together with
`exec`/`eval`. It also flags compiled files inside integrations and cards: a `.pyc` outside
`__pycache__` (Python imports it even without the `.py`, and nothing else analyses it), native
libraries and executables (ELF, PE, Mach-O) = High.

**Capabilities and behaviour chains.** From the findings, each component gets a capability profile,
shown as badges in the components table: 🌐 network access, 🖥️ runs commands, 🔑 reads secrets or
tokens, ⚙️ runs dynamic code, 📦 installs packages, 🕶️ has hidden code. Some combinations become a
finding of their own, with the pieces and where each one is:

| Chain | Severity |
|---|---|
| Reads credentials **and** accesses the network | Critical |
| Hidden code **and** a dangerous capability (network, secrets, commands, dynamic code, packages) | Critical |
| Accesses the network **and** runs dynamic code | High |

Ignoring the pieces does not hide the chain; ignore the chain itself if it is expected. Findings in
test files (`tests/` folder, `test_*.py`, `conftest.py`, `*.test.js`) show up on their own but do not
count for the profile or the chains: Home Assistant does not load those files.

**New capability in an update.** The profile is stored per version. When an update brings a capability
the previous version did not have (for example, 1.4.3 starts reading `.storage/auth`), the auditor
creates the High finding "Update added a new capability", which stays until the next update. It is
the typical sign of a repository that changed hands or was hacked. New rules of the auditor itself do
not trigger it: it only compares when the component's version changes. If the previous version was only
partially analysed (for example, obfuscated code that Semgrep could not read in full), the finding is
Medium and says the capability may have existed before and only became visible now.

**GitHub supply-chain signals** (HACS components, read-only, each repository at most once a day):
the installed version's tag now points to another commit = High; the repository changed name or owner
since HACS installed it = Medium; the repository was archived = Info.

**Integrity.** For each integration with an identifiable repository (through HACS, in
`.storage/marketplace.repositories` of Marketplace, formerly HACS, or through the URLs in `manifest.json`), the auditor downloads the
installed version from GitHub and compares it file by file with SHA-256:

- it tries the tag with and without the `v` prefix and the commit recorded by HACS;
- it honours `zip_release`, `content_in_root` and `persistent_directory` from `hacs.json`;
- when HACS does not know the installed version, the reference comes from `manifest.json`, which
  many authors forget to update. If the files differ from that version, the auditor also tries the
  5 most recent releases; if one matches file by file, the High alerts become a single Info finding
  ("Manifest version is out of date") and the component shows as verified against that release;
- when the files differ from the reference version (even the one HACS recorded), the auditor also
  tries the newer releases and the default branch; if one matches file by file, it becomes an Info
  finding ("Files from another version of the official repository", for example a beta install);
- **modified file** or **extra code file** (`.py`, `.js`, binaries) = High, with the diff (or the
  start of the file) in the report; extra file that is not code (YAML, JSON, images) = Low; missing
  file = Low;
- no identifiable repository (manual install) = Low; version not found in the repository = Info.

**HACS cards** (`www/community/<repository>`) are checked too, against the version HACS recorded.
Each installed file is compared with the file of the same name in the release assets (including inside
the `.zip` files, which HACS installs with subfolders such as `chunks/`), in `dist/` or in the
repository root (where HACS takes it from). The `.js.gz` copies HACS creates are unpacked and
compared with their `.js`: Home Assistant serves the `.gz` instead of the original, so a different
`.gz` would swap the code that runs in the browser. Modified or extra JavaScript, or different
`.gz` = High; other modified or extra file (README, image…) = Low. Cards not registered in HACS are
not compared (the row says why).

HACS does not delete the previous version's files when updating. So a file that does not match the
recorded version is looked up in the repository's other releases, by the SHA-256 GitHub gives for
each asset (nothing else is downloaded): if it matches, it becomes **Leftover from an earlier
version** (can be deleted) or **File from another version** (interrupted update), both Info. Only
the folder with the repository's exact name is linked to the HACS record; a folder that only
differs in letter case (an old or manual install) shows as manual.

**Integration folders in `www/`.** Some integrations copy their own panel to `www/<name>` (for
example, `ha_tracker` to `www/ha-tracker`). When the folder name matches the domain or the repository
name of an integration (ignoring letter case, `-` and `_`), its files are analysed as part of that
integration: the findings show up there, count for its capabilities and chains, and the row shows
"also in: www/<name>". Integrity still compares only `custom_components/<name>`. Whatever is left in
`www/` outside `community/` stays in the `www` component.

**Public files under `/local`.** Home Assistant publishes everything in `/config/www` at `/local/…`
**without asking for login**. The auditor looks there, by name and type only (the content is never read
nor put in the report), for files that should not be public:

| Rule | What it looks for | Severity |
|---|---|---|
| `auditor.www.segredos` | `secrets.yaml`, `secrets*.yaml`, `.env` | Critical |
| `auditor.www.chave-privada` | `id_rsa`, `id_ed25519` and the like, `.key`, `.p12`, `.pfx`, `.ppk`, `.pem` (except `cert*.pem` and `*chain*.pem`) | Critical |
| `auditor.www.storage-ha` | `.storage` folder (users, tokens, credentials) | Critical |
| `auditor.www.git` | `.git` folder (its history carries old versions, including deleted secrets) | High |
| `auditor.www.banco` | SQLite databases (`.db`, `.sqlite`, `.db-wal`…) | High |
| `auditor.www.backup` | archives (`.tar`, `.tar.gz`, `.tgz`, `.zip`, `.7z`, `.rar`) | High |
| `auditor.www.config-ha` | `configuration.yaml`, `automations.yaml`, `known_devices.yaml` and other configuration files | High |
| `auditor.www.log` | logs (`.log`, `.log.1`…) | Medium |
| `auditor.www.copia` | forgotten copies (`.bak`, `.old`, `.orig`, `.swp`, `~`) | Medium |
| `auditor.www.yaml` | other YAML files | Low |

The finding goes to the component that owns the folder (card, integration or `www`) and shows the
`/local/…` address. Symbolic links are not followed, and each component produces at most 30 of these
findings. Card files that integrity confirmed identical to an official release (an example `secrets.yaml`
in `dist/`, the release `.zip`) are left out: they belong to the author and are already public on GitHub.

### Home Assistant itself

The findings show up in the component table with the **System** type: "configuracao_ha" for the
configuration and "homeassistant" for the versions. Since they do not depend on an installed
component, only full scans redo these checks; partial scans repeat the last full scan's result.

**Configuration.** The auditor reads `configuration.yaml` and what it includes (`!include`,
`!include_dir_*` and the packages under `homeassistant: packages:`), without leaving `/config` and
without reading `secrets.yaml` (that one is only used for masking). No value goes into the report:
a secret shows up only as file, line and key name.

| Rule | What it indicates | Severity |
|---|---|---|
| `auditor.ha.redes-confiaveis-amplas` | `trusted_networks` provider that lets anyone from any address (`0.0.0.0/0`) or a public range in without a password | Critical (any address) / High |
| `auditor.ha.proxy-confiavel-amplo` | `use_x_forwarded_for` with `trusted_proxies` open to any address or a public range: another IP can be faked | High (any address) / Medium |
| `auditor.ha.senha-api-legada` | `legacy_api_password` provider or `api_password`: a single password, with no user, with administrator access | High |
| `auditor.ha.segredo-no-yaml` | password, token or key written directly in a YAML configuration file, outside `secrets.yaml` (one finding per file, with the keys and lines). Included `.json` files, such as Google Assistant's `SERVICE_ACCOUNT.json`, are credential files by nature and are left out | Medium |
| `auditor.ha.comando-com-template` | `shell_command` or `command_line` with a template in the command: a value from outside can become an extra command | Medium |
| `auditor.ha.cors-qualquer-origem` | `cors_allowed_origins` with `"*"` | Medium |
| `auditor.ha.login-sem-tela` | `trusted_networks` with `allow_bypass_login`: anyone on the local network gets in without a login screen | Medium |
| `auditor.ha.sem-bloqueio-ip` | no `login_attempts_threshold` (HA's default bans nobody) or `ip_ban_enabled: false` | Low with a reverse proxy or own certificate / Info |

Since HA 2026.12, the `http:` options (IP ban, reverse proxy, CORS) are set in the UI and stored in
`.storage/http`; once HA migrates the YAML `http:` there, the YAML one is ignored. When that file
exists, the auditor checks its options (the pending configuration, if there is one and it has not
failed; otherwise, the stable one) instead of the YAML.

Files outside `configuration.yaml` (ESPHome, YAML dashboards) are not read.

**Versions and security advisories.** Through the Supervisor API, the auditor reads the Core, OS and
Supervisor versions, and creates a **Low** finding for each pending update. Then it queries
[OSV](https://osv.dev) for Home Assistant Core security advisories that affect the installed version
(the GitHub advisories of `home-assistant/core`). The query sends only the package name
(`homeassistant`) and the version. Each advisory becomes a finding with the advisory's own severity
and the version that fixes it. Alerts from `alerts.home-assistant.io` are left out: HA already shows
them under Settings → Repairs.

**Users and tokens (`verificar_usuarios` option, off by default).** Reads `.storage/auth` and the
files of the two-factor authentication modules (`auth_module.totp` and `auth_module.notify`). These
are the most sensitive files of the installation, so reading copies only a closed list of fields and
drops the rest right away:

- **users:** name, whether they are the owner, active, an administrator, and have a password login;
- **tokens:** type, client name, creation date and last use;
- **MFA:** only which users have a module set up.

The token, the signing key (`jwt_key`), the last IP used, the login names, the password hash and the
MFA secrets never leave the reading function. With the option off, these files are not even opened.
The findings show up under the "usuarios_ha" component and carry the names of the users and of the
token clients (for example, "Node-RED"), which go along when you export the report.

| Rule | What it indicates | Severity |
|---|---|---|
| `auditor.ha.admin-sem-mfa` | administrators with a password login and no two-factor authentication | Medium |
| `auditor.ha.token-sem-uso` | long-lived token never used (created more than 30 days ago) or unused for more than 90 days | Low |
| `auditor.ha.usuario-inativo` | active user with a password login and no access for more than 6 months | Low |
| `auditor.ha.tokens-longa-duracao` | list of long-lived tokens (client, user, creation and last use), to check you recognise each one | Info |
| `auditor.ha.muitos-admins` | more than 3 administrators | Info |

### Other add-ons (through the Supervisor API)

The Security Auditor itself is left out (permissions, code, image and traffic): it identifies itself
through `/addons/self/info`. Its permissions are explained in
[Requested permissions and why](#requested-permissions-and-why).

**Permissions and state**, read from `/addons/<slug>/info`:

| Situation | Severity |
|---|---|
| `docker_api` | Critical |
| `full_access`, `host_pid`, kernel modules, capabilities such as `SYS_ADMIN`/`SYS_MODULE`/`SYS_PTRACE`, AppArmor disabled, protection mode off, `admin` role in the Supervisor | High |
| `host_network`, host D-Bus, Home Assistant API, `manager` role, security rating ≤ 2 | Medium |
| `auth_api`, `backup`/`homeassistant` roles, other capabilities, rating 3, pending update | Low |
| Device access, generic AppArmor profile, local or third-party add-on | Info |

**Ports and options.** Also from `/addons/<slug>/info`. Options can hold passwords: they are compared
only in memory, and the report shows only the option name.

| Rule | What it indicates | Severity |
|---|---|---|
| `auditor.addon.senha-fraca` | password option with a value from the list of the most common ones (`admin`, `123456`…) on an add-on with an open port | High |
| `auditor.addon.ssh-senha` | SSH add-on with port 22 open and password login | Medium |
| `auditor.addon.samba-redes-amplas` | Samba with `allow_hosts` outside the local network | Medium |
| `auditor.addon.samba-smb1` | Samba with `compatibility_mode` (turns on SMB1) | Medium |
| `auditor.addon.porta-sensivel` | SSH, Telnet, FTP, SMB, MQTT without TLS, database, VNC, RDP, Docker API or Portainer port published on the host | Low |
| `auditor.addon.ssh-compatibilidade`, `auditor.addon.ssh-encaminhamento` | SSH with old algorithms or port forwarding on | Low |
| `auditor.addon.portas-abertas` | other ports published on the host | Info |

**Source code.** The auditor looks for the add-on's code on GitHub (the repository in the `url`
field and the store repository), trying the tag of the installed version and, as a last resort,
`HEAD`. If the analysed code is from another version, the report says so. It evaluates the `map` in
`config.yaml` (`/config` with write access = High, because it allows installing an integration and
running code inside HA Core) and applies the rules below to the Dockerfile and scripts, in addition
to the Python/JS rules:

| Rule | What it looks for | Severity |
|---|---|---|
| `auditor.sh.decodifica-e-executa` | base64 command decoded and executed | Critical |
| `auditor.sh.shell-reverso` | `/dev/tcp`, `nc -e`, `socat exec:` | Critical |
| `auditor.sh.baixa-e-executa` | `curl ... \| sh` | High |
| `auditor.sh.token-supervisor-externo` | `SUPERVISOR_TOKEN` sent to a host other than the Supervisor | High |
| `auditor.sh.acesso-sensivel` | reading `secrets.yaml` or `.storage/auth` | High |
| `auditor.sh.destino-suspeito` | exfiltration services | High |
| `auditor.sh.tls-desativado` | `curl -k`, `wget --no-check-certificate` (not checks on `127.0.0.1`/`localhost`) | Medium |
| `auditor.docker.add-de-url` | `ADD https://...` without hash verification | Low |
| `auditor.sh.permissao-777` | `chmod 777` | Low |

**Images.** [Trivy](https://trivy.dev) scans each add-on's image **directly in the registry**
(ghcr.io, Docker Hub...), without a Docker daemon, looking for CVEs and embedded secrets. CVEs
become one finding per add-on: High if there is a critical CVE with a fix available, Medium if
there is a high CVE with a fix, Low if the critical/high ones have no fix yet. Embedded secrets
become separate High findings. Locally built add-ons have no image in a registry.

**Traffic.** A background collector records CPU, memory and network (rx/tx) of each add-on every
`stats_interval_minutes`. An **upload spike** is recorded when the rate exceeds, at the same time:
the add-on's own average + 4 standard deviations over the last 7 days, 3× the average and 50 KiB/s.
Spikes show up once, on the next scan (Medium; High if ≥ 20× the average and ≥ 1 MiB/s). On the scan
after that they go away without being listed under "Resolved": the time window passed, nothing was fixed.

### Ask the AI (optional)

With `ia_provedor` set to `gemini` or `claude` and `ia_chave_api` filled in, findings whose code
snippet has a URL or an IP get an **Ask the AI about <host>** button, one per host (up to 5). The
auditor asks the chosen model whether the host is known to be malicious, suspicious or probably
safe, and shows the verdict with a short explanation. It is the only feature that sends something
out of the add-on, so it follows strict rules:

- it is **off by default** and only runs when you click the button;
- it sends **only the host** (a domain name or an IP; no counts, components, paths, tokens or
  configuration), and only for hosts that appear in the findings of the latest report. From
  `https://user:pass@api.example.com/v1?token=…` only `api.example.com` is sent; the path, the
  query string (where tokens hide) and the user/password stay out. Local network IPs (192.168.x,
  10.x, 127.x…), local names (`.local`, `localhost`…) and documentation addresses are not offered;
- the connection only accepts the chosen provider's host, and the key never shows in logs.

**Public data sent along.** Before asking, the auditor gathers public data about the host and sends
it to the AI as evidence; it also shows in the dialog, below the answer:

- **DNS**, looked up through the DNS your home already uses (no new destination): IPs, CNAME chain,
  name servers and whether the domain has MX, SPF and DMARC (the TTL is left out: your home's cache
  only shows the time left, which would mislead the AI). The text of TXT records is
  not sent. If your DNS filter (AdGuard, Pi-hole) blocks the domain (`0.0.0.0` or NXDOMAIN), the AI
  is told, so it does not conclude the domain does not exist. The lookup is done in Python
  (`dnspython`), without running `dig`;
- **registration (RDAP)**, the modern "whois": registration date (and how many days ago),
  expiration, registrar and status of the domain; for an IP, the network, the owning organisation
  and the country. The server is the one listed by IANA's official list (`data.iana.org/rdap`,
  kept for a week), and only the registered domain (e.g. `example.co.uk`) or the IP leaves.

A domain registered a few days ago, CNAMEs to tunnel or free hosting services and no
MX/SPF for a domain that claims to be a company are signals the AI takes into account.

The answer is saved and shows as an "AI: …" badge next to the button; clicking again shows the
saved answer at no cost, and **Ask again** queries the provider again. The answer is a language
model's opinion, based on what it learned during training: it can be wrong, it does not know very
new domains, and it does not create findings or decide anything on its own. For loose IPs the answer
is usually "unknown", because IPs change owners often. With `ia_pesquisa_web` on, the AI first
searches the web for the host (the provider's own search: Anthropic's for Claude, Google for
Gemini), which helps with new domains and IPs; the saved answer shows "+ web" next to the model.
Usage is billed by the provider to your account.

## Options

The option names are in Portuguese; the Configuration tab in Home Assistant shows them in your
language.

| Option | Default | Description |
|---|---|---|
| `scan_interval_hours` | `24` | Interval between scheduled scans. `0` turns scheduling off (button only). |
| `scan_on_start` | `true` | Scan as soon as the add-on starts. |
| `modo_execucao` | `prioridade_baixa`, `aguardar_folga` | Overload protections, combinable. See [Overload protection](#overload-protection). |
| `horario_varredura` | `03:30` | Daily time (HH:MM, HA time zone) used with the `horario_fixo` mode. |
| `memoria_minima_mb` | `500` | Minimum free memory for the `aguardar_folga` mode. The image scan needs the full value; the other heavy steps, half of it. |
| `carga_maxima_por_cpu` | `1.5` | 1-minute load average per core above which the `aguardar_folga` mode waits. |
| `log_level` | `info` | `debug`, `info`, `warning` or `error`. |
| `github_token` | empty | GitHub token **with no scopes at all**, only to raise the API limit from 60 to 5000 requests/hour. Recommended with many integrations that use `zip_release`. Never logged. |
| `report_retention` | `10` | How many reports to keep. |
| `addons_scan` | `true` | Audit the other add-ons (permissions, code, images, traffic). |
| `image_scan` | `true` | Scan the images with Trivy. It is the slowest step; it uses bandwidth and space in `/data`. |
| `image_scan_skip` | `[]` | Slugs of add-ons whose images must not be scanned (e.g. `core_mosquitto`). |
| `stats_interval_minutes` | `5` | CPU/memory/network collection interval. `0` turns it off. |
| `limite_arquivo_mb` | `6` | Maximum size (1 to 64 MB) of each file in the code analysis. Larger ones show up as "Large file not analysed". Higher makes the scan slower and use more memory. |
| `lista_comunitaria` | `true` | Download and use the signed [community blocklist](#blocklist). |
| `verificar_usuarios` | `false` | Read `.storage/auth` to check [users and tokens](#home-assistant-itself): administrators' MFA, forgotten tokens and inactive users. |
| `verificar_instalacoes` | `true` | Check installs and updates right away. See [Installs and updates](#installs-and-updates). |
| `intervalo_verificacao_minutos` | `2` | How often (1 to 60 minutes) the auditor looks at what is installed. It is a light check; it only scans when something changed. |
| `aviso_nivel_minimo` | `alta` | Minimum level that creates a notification after an install or an update: `critica`, `alta`, `media`, `baixa` or `desligado` (no notification). |
| `ia_provedor` | `desligado` | AI used by the **Ask the AI** button in the findings: `desligado` (off), `gemini` or `claude`. See [Ask the AI](#ask-the-ai-optional). |
| `ia_chave_api` | | API key from Google AI Studio (Gemini) or the Claude Console (Claude). Usage is billed by the provider to your account. |
| `ia_modelo` | | Model to use; empty = `gemini-3.5-flash-lite` (Gemini) or `claude-opus-5-5` (Claude). |
| `ia_pesquisa_web` | `false` | The AI searches the web for the host before answering (abuse reports, blocklists, who operates it). Better answers for new domains and IPs, but each query costs more. The search is done by the provider, which only receives the host. |
| `allowlist` | `[]` | Exceptions; see below. |

## Overload protection

HA OS does not allow limiting an add-on's CPU or memory, so the auditor restrains itself. In
**`modo_execucao`** you add as many modes as you want; they combine. Empty list = no protection (the
scan is faster, but may weigh on HA).

| Mode | What it does | Cost |
|---|---|---|
| `prioridade_baixa` | The auditor and everything it starts (Semgrep, Bandit, pip-audit, Trivy) run with minimum CPU priority (`nice 19`) and disk priority ("idle" class: it only uses the disk when nothing else does). | Nothing noticeable. |
| `modo_leve` | Semgrep with 1 process and a 768 MB memory cap; Trivy with parallelism 1; a 2 s pause between components. | Much slower scan. Recommended on a Raspberry Pi and machines with little memory. |
| `aguardar_folga` | Before each heavy step (static analysis, add-on code, each image), it checks the **host's** load and free memory. If it exceeds `carga_maxima_por_cpu` or falls below `memoria_minima_mb`, it waits (up to 10 min, checking every 30 s). If it does not calm down, it **postpones** the step and records the informational finding "Step postponed"; it runs on the next scan. | The scan may be incomplete at peak times. |
| `horario_fixo` | The scheduled scan runs **once a day** at `horario_varredura`, in the HA time zone, instead of every `scan_interval_hours` counted from the add-on start. The "Scan now" button still works at any time. | None. |

Useful combinations:

- **Default** (`prioridade_baixa` + `aguardar_folga`): good for most installations.
- **Raspberry Pi**: all four modes, with `horario_varredura` at a quiet hour (night).
- **A roomy machine you want to scan quickly**: only `prioridade_baixa`.

The top of the report shows which protections are active and, with `horario_fixo`, the time of the
next scan.

Limitations:

- Docker puts each container in its own CPU group. Low priority applies inside the container and
  on the disk, but **does not guarantee on its own** that HA Core keeps the CPU when both compete;
  that is why the other modes exist.
- With `scan_on_start` on, the start-up scan ignores `horario_fixo`. Turn `scan_on_start` off so
  that automatic scans only run at the chosen time.
- The host load includes what the auditor itself just did; with the default limit (1.5 per core),
  the auditor's steps alone do not usually trigger the wait.

## Installs and updates

With `verificar_instalacoes` on (default), every `intervalo_verificacao_minutos` (default 2) the
auditor takes a light snapshot of what is installed: the name, size and date of each file in
`custom_components/<name>` and `www/community/<name>` (without reading their contents) and the
version of each add-on (`GET /addons`). When something is **installed, updated or removed**, it
waits until the snapshot stops changing (HACS writes the files little by little, so the scan starts
on the following check) and runs a **scan of only that component**, which takes seconds. The rest of
the report comes from the latest full scan. The scan shows up in the history as "Install/update:
name (new)". If a full scan runs before that (for example the one at start-up, when the auditor
restarts together with other updates), it alerts about what changed all the same. If the component
scan fails, it tries again on the following checks (up to 3 times); after that, the next full scan
analyses and alerts.

Then it **warns you in HA**:

- a **notification** (the bell) when the component has findings from `aviso_nivel_minimo` up
  (default: high and critical) or matches the blocklist, with the main findings and a link to the
  report. Each component has its own notification, replaced on the next update;
- the **`security_auditor_alerta` event**, always, for every component checked, so you can build
  your own automations (for example, a push notification to your phone):

```yaml
automation:
  - alias: Warn about suspicious installs
    triggers:
      - trigger: event
        event_type: security_auditor_alerta
        event_data:
          alerta: true
    actions:
      - action: notify.mobile_app_my_phone
        data:
          title: Security Auditor
          message: >-
            {{ trigger.event.data.componente }} {{ trigger.event.data.versao or '' }}
            ({{ trigger.event.data.mudanca }}): {{ trigger.event.data.achados.critical }} critical,
            {{ trigger.event.data.achados.high }} high
            {{- ', on the blocklist' if trigger.event.data.lista_negra else '' }}.
```

Event data: `tipo` (`integracao`, `frontend`, `addon`), `componente`, `mudanca` (`novo` or
`atualizado`), `versao`, `achados` (count per level: `critical`, `high`, `medium`, `low`, `info`),
`lista_negra`, `alerta` (whether it reached the notification level) and `scan_id`.

What to know:

- The auditor **warns, it does not block**: when it scans, the files are already on disk. If HA is
  restarted in that interval, the integration's code runs before the check. Blocking would require
  writing to `/config` or intercepting HACS, against the principle that the auditor must never
  become the biggest risk in the installation.
- Only the steps that look at the component itself run (blocklist, static analysis, dependencies,
  integrity, add-on permissions, code and image). Traffic spikes stay for the full scan.
- Files in `www/` outside `community/` are not watched (they change often, e.g. camera snapshots);
  the full scan still checks them. A `www/<name>` folder linked to an integration is analysed again
  together with it when the integration is updated.
- A component updated **during** a full scan shows "not verified: updated during the scan" in that scan's
  integrity: comparing new files with the old version in the registry would report "file differs from the
  release" by mistake. The install check compares it again as soon as the scan ends.
- Components ignored with **Ignore…** on their row are not scanned or notified; the ones removed
  with **Remove…** are not either, as long as their files stay the same (see
  [Ignore list](#ignore-list-and-allowlist)).
- If a scan is already running, the check waits for it to finish. Without a previous full report,
  the first check becomes a full scan.

## Ignore list and allowlist

Use them to silence false positives you have already reviewed. The list opens in its own view when
you click the **Ignored** card, next to the level cards. **Ignored findings stay in the report**
(tick "Show suppressed"); they just stop counting in the totals, sensors and risk score. That way
nothing disappears silently. There are two ways to ignore, and both apply together:

**Through the interface (ignore list).** On each finding of the latest report, click **Ignore…**,
choose the scope and write the reason:

| Scope | What stops counting |
|---|---|
| Only this finding | Only that finding (identified by its fingerprint: component, rule, file and snippet). If the code changes, it shows up again. |
| This rule in this file | Every finding of the rule in that file. |
| This rule in the whole component | Every finding of the rule in the component. |
| This rule in every component | The whole rule, in any component. |

To ignore several findings at once, tick their boxes in the component's findings view (**Select
all** ticks the visible ones) and use **Ignore selected (n)…**: they become a single list item, and
each one works like "Only this finding" (identical findings stay hidden; new ones show up).

You can also ignore from the **components table**:

- **Ignore findings…** on a component's row ignores **the component's current findings** at the
  levels you tick (one, several or **All levels**). A finding identical to one of them stays hidden;
  new findings keep showing up, and the component is still scanned. Levels ticked on the cards come
  pre-selected.
  The same option is in the component's findings view, as **Ignore findings by level…** at the top
  of the list.
- **Ignore…** on a component's row takes the component **out of the scan** (see below).
- With one or more levels ticked on the cards, **Ignore these levels…** appears. It ignores **the
  findings that exist right now** at the chosen levels, in every component, as a single item in the
  list ("37 current findings"). A finding identical to one of them stays hidden in later scans, but
  **new findings at those levels keep showing up**. It asks for confirmation. **All levels** is
  accepted too (every current finding). (Level items created before 0.21.0 are rules and also hide future
  findings; remove them and ignore again to switch.)

Items restricted to levels show the levels in the list's **Scope** column.

**Ignoring a component skips the scan.** **Ignore…** on a component's row (it asks for a reason
and shows a warning) means the component **is no longer scanned**: no tool runs on it and it
**leaves the components table**; it only shows in the ignore list, as "the whole component · not
scanned". Use it for your own apps and the ones you consider trustworthy; it is at your own risk.
To scan it again, remove the item from the list: it comes back to the table right away, with a
note, and is scanned on the next scan. The other ways to ignore (a finding, a rule, a file,
levels) never skip the scan; they only stop counting what was ignored.

**Remove…** on a component's row is for components you have already removed from HA whose files
stayed on disk (removing an integration in **Settings → Devices & services** deletes only its
configuration; HACS is what deletes the files). The component leaves the table and the scan
without going into the ignore list, and **comes back on its own** if it is reinstalled or updated
(its files change). If its files disappear, the exclusion is cleared, so a future install is
scanned normally. The auditor never deletes files: `/config` is read-only. Removed components are
listed under the components table, with **Restore**.

In the other cases (only some levels, only one rule, a file or a finding), the same applies: the
component is still analysed and only the ignored findings stop counting. If a finding ignored
with "Only this finding" changes (the code snippet is edited, for example), it becomes another
finding and counts again.

The reason of each interface item can be changed with **Edit** in the list.

You can also add items manually with **Ignore list → Add to the list…** (component, rule, file and
levels, with wildcards) and remove them with **Remove** or with **Stop ignoring** on the finding.
The change applies **immediately** to the latest report and to the sensors, without a new scan, and
also to the next scans. Old reports in the history are not changed. The list is stored in
`/data/auditor.db` and is included in the add-on backup. For safety, component `*` with rule `*`
without a file is not accepted (it would ignore everything).

**Through the configuration (allowlist).** The `allowlist` option still works and shows up in the
ignore list with the source "Configuration"; those entries can only be removed in the add-on's
**Configuration** tab. Each entry has:

- `component`: integration name, add-on slug or `*` (any);
- `rule`: rule id (shown in the report), accepts wildcards such as `bandit.*` or `*`;
- `path` (optional): file wildcard, as shown in the report;
- `reason`: why it is acceptable (shown in the report).

Example (YAML mode of the options):

```yaml
allowlist:
  - component: custom_ping
    rule: auditor.py.execucao-de-comandos
    reason: Calls the system ping, reviewed on 2026-11-12
  - component: my_integration
    rule: auditor.integridade.arquivo-extra
    path: custom_components/my_integration/cache/*
    reason: The integration writes a cache into its own folder
  - component: "*"
    rule: auditor.py.url-fixa
    reason: I do not want to see hard-coded URLs
```

## Blocklist

Components **reported** as malicious, compromised, vulnerable, abandoned or with undisclosed
telemetry get the **Blocklist** badge in the components table and a finding with the reason, the
affected versions and the evidence links. It is a report, not a verdict: check the evidence before
deciding. Everything lives in the **Blocklist** tab.

### Personal list

To flag whatever you want yourself, with no signature or evidence:

1. Open the **Blocklist → Add item…** tab, or, on a component's page, click **Add to blocklist…**
   (pre-filled with the type, GitHub, name and, for add-ons, the image).
2. Choose the level and the category, write the reason and save.
3. Click **Scan now**: badges are computed during the scan.

In the same tab you can **Edit** and **Remove** items. They are stored in the add-on database
(`/data`, included in its backup); there is no need to create folders or files in `/config`.

Form fields:

| Field | What for |
|---|---|
| Type | Integration, Frontend, Add-on or any |
| GitHub repository | `owner/repo`; strong match (prefer this) |
| Name | Integration domain, card folder or add-on slug; accepts `*`. On its own it gives a "possible match" |
| Add-on image | E.g. `ghcr.io/owner/{arch}-addon-x` (`{arch}` matches any architecture); strong match |
| Affected versions | Range in pip format, e.g. `<1.4.2` or `>=1.0,<1.2`; empty = all |
| Level | Critical, High, Medium or Notice |
| Category | Malicious, Compromised, Vulnerable, Abandoned, Telemetry, Removed from store, Incompatible |
| Reason and evidence | What happens and, optionally, `https://` links (one per line) |

You must provide the GitHub repository, the name or the image. To find a component's GitHub
repository or name, look at its row in the components table (`repositorio: owner/repo`).

### Community list

Maintained at [diogocaseca/ha-security-blocklist](https://github.com/diogocaseca/ha-security-blocklist).
Besides community reports, it includes the **HACS removed list** (repositories taken out of the
default list: critical, blacklist, removed, abandoned) and the **Home Assistant blocked list**
(integration versions HA itself refuses to load). The finding shows the source of each item. It is
downloaded on every scan (at most every 6 hours) and added to the personal list; the
`lista_comunitaria` option (on by default) turns it off. The **Blocklist** tab shows how many items
it has, the list date, the last fetch and the signing key.

It is only used if it is **signed** by the maintainer (Ed25519; the public key is embedded in the
add-on). A list with an invalid signature, an unknown key, a wrong format or older than the local
copy is rejected, and the auditor keeps the previous copy. The whole file is downloaded, without
sending anything about the installation. In the log (in Portuguese):

```
INFO  Lista negra comunitária atualizada: 560 item(ns), lista de 2026-11-13, assinatura OK (chave 539f9e99d82adfd9)
WARNING Lista negra comunitária: lista recusada: assinatura inválida (...); mantendo a cópia anterior
```

If the list could never be downloaded, the report shows "Community blocklist unavailable"
(informational); if the local copy gets older than 7 days because updates are failing, "Community
blocklist out of date".

**To suggest an item for everyone**, open a *Relatar um componente* issue or a Pull Request in the
[list repository](https://github.com/diogocaseca/ha-security-blocklist#how-to-add-an-item),
which has the full step by step.

### How matching works

| Match | Badge | Severity |
|---|---|---|
| Same GitHub repository (HACS, manifest or add-on store) or same image | **Blocklist** (red) | the item's |
| Domain of an integration blocked by Home Assistant | **Blocklist** (red) | the item's |
| Name only | **Blocklist?** (yellow), "possible match" | one level lower |
| Same name, but the component has another repository | none (it is another project) | — |
| Installed version outside the version range | none (already fixed) | — |

To see only flagged components, use **Blocklist only** in the components table header (shown when
there is at least one).

Items with errors are ignored and produce the "Blocklist with errors" finding, saying which item and
why; the rest of the list still applies. The list only **adds** warnings: it never allows or hides
anything, and the comparison is entirely local.

## Sensors

After each scan (and every 15 minutes, because states created through the API do not survive a
Core restart), the add-on publishes:

| Entity | Content |
|---|---|
| `sensor.security_auditor_alertas_criticos` | non-suppressed critical findings |
| `sensor.security_auditor_alertas_altos` | high findings |
| `sensor.security_auditor_alertas_medios` | medium findings |
| `sensor.security_auditor_alertas_baixos` | low findings |
| `sensor.security_auditor_novos_achados` | new findings since the previous scan |
| `sensor.security_auditor_ultima_varredura` | date/time of the last scan (`timestamp`) |
| `sensor.security_auditor_status` | `ocioso`, `varrendo`, `concluida`, `cancelada` or `falhou` |

The sensor names shown in HA follow the language chosen in the interface; the entity ids, the state
values and the unit (`achados`) do not change, so automations and statistics keep working.

Automation example:

```yaml
automation:
  - alias: Notify about new security findings
    triggers:
      - trigger: numeric_state
        entity_id: sensor.security_auditor_novos_achados
        above: 0
    actions:
      - action: notify.notify
        data:
          title: Security Auditor
          message: >-
            {{ states('sensor.security_auditor_novos_achados') }} new finding(s).
            High: {{ states('sensor.security_auditor_alertas_altos') }},
            critical: {{ states('sensor.security_auditor_alertas_criticos') }}.
```

## Severities and risk score

| Severity | Meaning |
|---|---|
| **Critical** | Typical malicious code pattern (obfuscation + execution, credential theft, reverse shell) or a permission that gives full control of the host. Review now. |
| **High** | Very unusual in legitimate components, or a file different from the official release. |
| **Medium** | May be legitimate, but greatly widens the damage if the component is compromised. |
| **Low** | Worth knowing; rarely requires action. |
| **Info** | Context (URLs used, steps that could not run). |

Each component's **risk score** (0 to 100) adds 40 per critical, 15 per high, 5 per medium and 1
per low, not counting suppressed ones. It only orders what to review first; **it is not a
probability that the component is malicious**.

## Requested permissions and why

The auditor was designed not to become the biggest risk in your installation. It asks only for what
it needs:

| Permission | Why |
|---|---|
| `map: homeassistant_config` **read-only** at `/config` | Read integrations, `www/`, the Marketplace/HACS registry (`.storage/marketplace.*` or `.storage/hacs.*`) and `secrets.yaml` (the latter only to mask its values; see [Secrets](#secrets)). Writing to `/config` is not possible. |
| `hassio_api: true` with `hassio_role: manager` | List add-ons and read permissions, statistics, store repositories and host IPs. The `default` role only allows endpoints ending in `/info`; listing add-ons (`/addons`), reading store repositories and **other** add-ons' statistics (`/stats`) requires `manager`. **That role would allow changes**, so the read-only guarantee is in the code: the Supervisor client only does `GET`, and only on a fixed list of paths (`/addons`, `/addons/<slug>/info`, `/addons/<slug>/stats`, `/store`, `/store/repositories`, `/info`, `/core/info`, `/os/info`, `/supervisor/info`, `/network/info`). Any other path is refused before leaving the add-on. |
| `homeassistant_api: true` | Publish the sensors and warn about installs. The client only accepts writing `sensor.security_auditor_*` entities, creating notifications whose id starts with `security_auditor_` and firing the `security_auditor_alerta` event; it does not read or control other entities. |
| `ingress: true` | Show the report in the sidebar, with HA's own login. The web server only accepts connections from Ingress (`172.30.32.2`), uses a strict CSP and an anti-CSRF token on every action. No port is opened on the network. |
| `apparmor: true` with its own profile | See below. |
| `init: true` | Docker's tini as the init process, to forward signals and reap the tools' processes. |
| `watchdog` | Health address (`/api/status`) the Supervisor queries when the Watchdog switch is on. It only returns the scheduler state, no installation data. |

What the auditor does **not** ask for: `docker_api`, `full_access`, `host_network`, `privileged`,
`host_pid`, device access or the `admin` role.

**AppArmor profile** (`apparmor.txt`):

- no kernel capabilities: the container's root has no `dac_override`, `sys_admin`, `net_admin`,
  etc.;
- writing only to `/data`, `/tmp` and `/dev/shm`; `/config` read-only (explicit deny);
- **nothing can be executed** from `/data`, `/tmp`, `/dev/shm` or `/config`: downloaded or analysed
  code never runs;
- execution only from the system folders (read-only in the container), always inheriting the same
  profile.

External tools (Semgrep, Bandit, pip-audit, Trivy) run with a minimal environment: the
`SUPERVISOR_TOKEN` and the add-on options are **not** passed to them, `HOME` is an isolated
temporary folder, and each tool's telemetry and version check are turned off.

## Where the auditor connects to

The auditor **never sends data from your installation to external services on its own**. The only
outbound connections are downloads and queries to vulnerability databases, plus the optional
[AI query](#ask-the-ai-optional), which you turn on and trigger yourself:

| Destination | What for | Who connects |
|---|---|---|
| `api.github.com`, `github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `raw.githubusercontent.com` | Download the integrations' and add-ons' code for comparison and analysis | Auditor (Python) |
| `raw.githubusercontent.com` (`diogocaseca/ha-security-blocklist`) | Download the community blocklist and its signature (whole file; nothing is sent) | Auditor (Python) |
| `raw.githubusercontent.com` (`hagezi/dns-blocklists`) | Download the threat list (whole file, every 12 h; nothing is sent) | Auditor (Python) |
| `api.osv.dev` | Query vulnerabilities of the requirements (sends only package name and version) | pip-audit |
| `api.osv.dev` | Check whether a requirement is a catalogued malicious package (sends only the package name) | Auditor (Python) |
| `api.osv.dev` | Home Assistant Core security advisories (sends only `homeassistant` and the installed version) | Auditor (Python) |
| Image registries (`ghcr.io`, Docker Hub and whichever registry each add-on uses) | Download image manifests and layers | Trivy |
| `mirror.gcr.io`, `ghcr.io` | Download Trivy's vulnerability database | Trivy |
| `generativelanguage.googleapis.com` (Gemini) or `api.anthropic.com` (Claude) | Only with `ia_provedor` set and only when you click **Ask the AI**: sends **only the host (domain or IP) name** and its public data (DNS and RDAP) | Auditor (Python) |
| `data.iana.org` and the RDAP servers in IANA's list (e.g. `rdap.verisign.com`, `rdap.registro.br`, `rdap.arin.net`) | Only when you click **Ask the AI**: registration date and owner of the domain or IP (sends only the registered domain or the IP) | Auditor (Python) |

In the Python code, every connection goes through a single client that requires HTTPS and checks
the host of every request **and every redirect** against the list above. The GitHub token is only
sent to GitHub's own hosts, never to the CDNs the API redirects to. HTTP without TLS is never
accepted. The AI query has its own client, which only talks to the chosen provider's host.

AppArmor cannot filter the network by domain, so the filter lives in the code. Trivy's and
pip-audit's connections are limited to what those tools do (registries, vulnerability databases)
and to the flags the auditor calls them with.

## Secrets

Tokens, passwords and the contents of `secrets.yaml` **never** go to the log or the report:

- the values in `secrets.yaml`, the `SUPERVISOR_TOKEN`, the `github_token` and the AI key
  are loaded **only in memory** and replaced by `****` wherever they appear (code
  snippets, diffs, error messages, tracebacks), in both report languages;
- known formats are masked even when they are not in `secrets.yaml`: JWT (including HA long-lived
  tokens), GitHub, AWS, Slack, Telegram and Google tokens, PEM private keys, passwords in URLs
  (`user:password@host`) and assignments such as `password = "..."`;
- the same filter is applied to every log message, from any library;
- with `verificar_usuarios` on, the tokens, keys and secrets in `.storage/auth` and the MFA files are
  dropped while reading and never even reach masking.

Masking tells code apart from values: `token = open(...)` shows normally, so the evidence of a
finding is not hidden.

## Limitations

Read this before concluding that "everything is clean":

- **Static analysis does not see code downloaded at runtime.** If an integration downloads and runs
  code after being installed, the auditor can detect the *pattern* (download + execution, dynamic
  module loading), but not the content that will run nor later changes made by the remote server.
- **Sufficiently creative obfuscation escapes the rules.** The rules cover common techniques; code
  built to fool specific tools may pass. The integrity check helps: code tampered with after
  installation shows up as a modified file.
- **Integrity only proves the file is the same as the release.** If the official release itself is
  malicious (compromised repository), integrity passes; static analysis is the other layer.
  Manually installed integrations, with no GitHub repository, cannot be compared. Cards in
  `www/community/` are compared with the release when they are registered in HACS; manually
  installed ones are not.
- **Add-on source code may not match the image.** Add-on repositories rarely have per-version tags;
  without a tag, the analysed code is `HEAD`. For add-ons with a prebuilt image, the image may have
  been built from different code than what is published; the Trivy image scan only partly covers
  this gap (CVEs and secrets, not behaviour).
- **CVEs are not necessarily exploitable.** Many image CVEs are in packages the add-on does not even
  use. Use the count to identify outdated images.
- **Traffic of add-ons with `host_network` is not measured**: Docker does not separate their
  traffic from the host's. Legitimate spikes (backups, uploads) also trigger alerts.
- **Files that root without capabilities cannot read** (for example, `0600` files of another user
  in `/config`) are left out of the analysis.
- **The add-on log is in Portuguese.**

## Stored data

Everything lives in the add-on's `/data` (included in the add-on backups):

- `auditor.db` (SQLite): scan history, ignore list, personal blocklist, interface preferences
  (language), add-on statistics (30 days), traffic spikes, the AI answers about
  hosts, the components removed from the table and the discovery date of each component and finding;
- `reports/*.json`: the last `report_retention` reports, the same ones the Scan history lists;
- `cache/`: reference code from GitHub (integrity and add-ons), Trivy's database, pip-audit's cache
  and the community blocklist (`lista_comunitaria.json`).

None of this is sent anywhere. Deleting `cache/` only makes the next download take longer.

## Troubleshooting

**The add-on does not start and the log shows `Permission denied`.** It is AppArmor denying
something. Open **Settings → System → Logs → Host** and look for lines with `apparmor="DENIED"` and
`profile="security_auditor"`; they tell which file and permission were missing. Open an issue in
the repository with those lines.

**"Integrity not verified: GitHub rate limit reached".** Create a token in
**GitHub → Settings → Developer settings → Fine-grained tokens** with no permissions (public
repositories only) and put it in `github_token`.

**"Integrity not verified: no matching version".** The installed version does not exist as a tag
in the repository. It is common for integrations installed from a branch. If the version should
exist, be suspicious: the code may not be what it claims to be.

**The image scan takes long or fills the disk.** Turn off `image_scan` or list the heaviest add-ons
in `image_scan_skip`. Trivy's database lives in `/data/cache/trivy`.

**HA gets slow during the scan.** Add `modo_leve` (and `horario_fixo` with a night-time hour) to
`modo_execucao`; see [Overload protection](#overload-protection).

**"Step postponed" shows up every time.** The system is busy at scan time. Use `horario_fixo` for a
quiet time or raise `carga_maxima_por_cpu` / lower `memoria_minima_mb` (carefully: Trivy is the step
that uses the most memory).

**Many false positives from one rule.** Use the [ignore list](#ignore-list-and-allowlist). If the
rule is often wrong for popular integrations, open an issue with the code snippet (no secrets) so
the rule can be adjusted.
