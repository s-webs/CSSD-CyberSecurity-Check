# CSSD-CyberSecurity-Check

**English** · [Русский](README.ru.md)

A local Docker stack that security-checks a web project with one command:

```bash
seccheck ~/projects/my-site
```

| Scanner | What it finds |
|---|---|
| **ClamAV** | malicious files: web shells, trojans, infected documents and archives |
| **Semgrep** | vulnerable code: SQL injection, XSS, hard-coded secrets, insecure settings (OWASP Top 10 rules) |
| **SonarQube** | vulnerabilities, bugs and code smells, with a Quality Gate |
| **Trivy** | dependencies with known vulnerabilities (CVE) from `composer.lock`, `package-lock.json`, `yarn.lock`…; Dockerfile / compose misconfigurations; vulnerable packages in Docker images |
| **Stack report** | what the project runs on: OS, web server, PHP, framework, database, front-end — exact versions, support dates, available updates |
| **DefectDojo** | one place for the findings of all scanners: history, de-duplication, false-positive tracking |

Everything runs in Docker. The only things installed on your machine are two wrapper commands, `seccheck` and `avscan`.
The web UIs listen on **127.0.0.1 only**, so the stack is not reachable from the network.

Supported platforms: **Linux** and **Windows 10/11 via WSL2**.

---

## Contents

- [Requirements](#requirements)
- [Installation on Linux](#installation-on-linux)
- [Installation on Windows (WSL2)](#installation-on-windows-wsl2)
- [Adding the commands to PATH](#adding-the-commands-to-path)
- [Usage](#usage)
- [Where to see the results](#where-to-see-the-results)
- [What is excluded from analysis](#what-is-excluded-from-analysis)
- [Configuration](#configuration)
- [Security](#security)
- [How it works](#how-it-works)
- [Maintenance and uninstall](#maintenance-and-uninstall)
- [Troubleshooting](#troubleshooting)
- [Third-party software and licenses](#third-party-software-and-licenses)

## Requirements

| | |
|---|---|
| OS | Linux (x86-64), or Windows 10/11 with WSL2 |
| Docker | Docker Engine with the `docker compose` v2 plugin, or Docker Desktop |
| Memory for Docker | **8 GB minimum**, 12 GB recommended for large projects (measured: ~5 GB idle, ~7.2 GB peak during a check — see [Memory usage](#memory-usage)) |
| Disk | ~5 GB for images, ~1 GB for the ClamAV signature database |
| Tools | `git`, `curl`, `openssl`, `python3` (preinstalled on most distributions) |
| Kernel setting | `vm.max_map_count ≥ 262144` (required by SonarQube's Elasticsearch) |

## Installation on Linux

**1. Install Docker** (skip if `docker compose version` already works).
Follow the official guide for your distribution: <https://docs.docker.com/engine/install/>. Then let your user run Docker without `sudo`:

```bash
sudo usermod -aG docker $USER     # log out and back in afterwards
```

**2. Set `vm.max_map_count`** for SonarQube (not needed with Docker Desktop, which already sets it):

```bash
sudo sysctl -w vm.max_map_count=524288
echo 'vm.max_map_count=524288' | sudo tee /etc/sysctl.d/99-sonarqube.conf   # keep it after reboot
```

**3. Clone and install:**

```bash
git clone https://github.com/s-webs/CSSD-CyberSecurity-Check.git ~/CSSD-CyberSecurity-Check
cd ~/CSSD-CyberSecurity-Check
./install.sh --add-to-path --up
```

The installer checks the requirements, links `seccheck` and `avscan` into `~/.local/bin`, generates `.env` with random
passwords and keys (unique to your machine, never committed), adds `~/.local/bin` to your `PATH` and starts the stack.
The first start downloads ~4 GB of images and initialises the databases: allow 5–10 minutes.

**4. Get the logins:**

```bash
seccheck creds
```

| UI | URL | Login |
|---|---|---|
| DefectDojo | <http://127.0.0.1:8081> | `admin` |
| SonarQube | <http://127.0.0.1:9000> | `admin` |

## Installation on Windows (WSL2)

The stack runs inside WSL2 (a real Linux environment built into Windows). You use it from the Ubuntu terminal;
the web UIs open in your normal Windows browser.

**1. Install WSL2 with Ubuntu.** In **PowerShell as Administrator**:

```powershell
wsl --install -d Ubuntu
```

Reboot when asked, open **Ubuntu** from the Start menu and create a Linux user.

**2. Install Docker Desktop for Windows**: <https://www.docker.com/products/docker-desktop/>

- *Settings → General*: **Use the WSL 2 based engine** is on.
- *Settings → Resources → WSL integration*: turn on **Ubuntu**.
- Check in the Ubuntu terminal: `docker compose version`.

**3. Give WSL2 enough memory.** By default WSL2 (and Docker Desktop with it) gets half of your RAM. To set it
explicitly, create `C:\Users\<you>\.wslconfig`:

```ini
[wsl2]
memory=8GB      # minimum; 12GB for large projects
# only if install.sh warns about vm.max_map_count:
kernelCommandLine = "sysctl.vm.max_map_count=524288"
```

then restart WSL in PowerShell: `wsl --shutdown`, and start Docker Desktop again.

**4. Install the stack in the Ubuntu terminal** — clone it into the Linux home folder, not into `/mnt/c/…`
(Windows drives are much slower from WSL):

```bash
sudo apt update && sudo apt install -y git curl openssl python3
git clone https://github.com/s-webs/CSSD-CyberSecurity-Check.git ~/CSSD-CyberSecurity-Check
cd ~/CSSD-CyberSecurity-Check
./install.sh --add-to-path --up
seccheck creds
```

**5. Your projects.** Keep the projects you check inside WSL (e.g. `~/projects`): it is faster, and ClamAV only sees
the folder set in `SCAN_ROOT` (your Linux home by default). To check projects that live on the Windows drive,
point `SCAN_ROOT` at it in `~/CSSD-CyberSecurity-Check/.env`:

```bash
SCAN_ROOT=/mnt/c/Users/<you>/projects
```

then run `avscan stop` once so the ClamAV container is recreated with the new folder. Semgrep and SonarQube can
check any folder, `SCAN_ROOT` only limits ClamAV.

`seccheck open` opens the UI in the Windows browser (via `wslview` if installed, otherwise `explorer.exe`).

## Adding the commands to PATH

`install.sh` puts `seccheck` and `avscan` in **`~/.local/bin`** (as links to the scripts in the cloned folder).
Most distributions already have this folder in `PATH`. If `seccheck` is "command not found":

- run `./install.sh --add-to-path`, which appends the line below to `~/.bashrc` (or `~/.zshrc` for zsh); or
- add it yourself to `~/.bashrc` / `~/.zshrc`:

  ```bash
  export PATH="$HOME/.local/bin:$PATH"
  ```

Then open a new terminal or run `source ~/.bashrc`. Check with `which seccheck`.

Without touching `PATH` you can always run the scripts directly: `~/CSSD-CyberSecurity-Check/bin/seccheck`.

## Usage

```bash
seccheck [options] [folder]      # check a folder (default: current dir) with all scanners
  --quick                        # ClamAV skips node_modules, vendor, .git, .cache, .direnv
  --only stack,av,semgrep,sonar,trivy  # run only the selected steps
  --no-dojo                      # do not upload results to DefectDojo

seccheck stack [folder]          # technology stack only (versions, support dates, updates)
seccheck image [--all] [--project NAME] <image>   # check a Docker image for vulnerable packages
seccheck up | down               # start / stop the whole stack
seccheck status                  # containers and latest reports
seccheck open [sonar]            # open DefectDojo (or SonarQube) in the browser
seccheck creds                   # logins and passwords

avscan [--quick] [path]          # antivirus scan only
avscan start | stop | update     # control the ClamAV daemon, update signatures
avscan status | logs
```

Example:

```bash
cd ~/projects/my-site
seccheck --quick
```

```
================ SUMMARY ================
ClamAV:   clean
Semgrep:  1 findings (MEDIUM: 1) → semgrep.txt / semgrep.sarif
Sonar:    Quality Gate passed; vulnerabilities 5, hotspots 0, bugs 10, code smells 4, …
          http://127.0.0.1:9000/dashboard?id=my-site
DefectDojo/av: active 0 (new 0, closed 0, reopened 0)
DefectDojo/semgrep: active 1 (new 1, closed 0, reopened 0)
DefectDojo/sonar: active 19 (new 19, closed 0, reopened 0)
          http://127.0.0.1:8081/product/1
```

**Technology stack** (`seccheck stack`, also the first step of every check) — for update reports and audits.
It reads `Dockerfile`, compose files, `composer.lock`, `package-lock.json`, `.nvmrc` and the *driver names* from
`.env` (`DB_CONNECTION`, `CACHE_STORE`…; no other values are read). If the project's Docker image is built, the
exact versions are taken from inside it (PHP, Apache/Nginx, OS, PHP extensions), started without network.
Support dates come from [endoflife.date](https://endoflife.date), latest versions from endoflife.date, Packagist
and npm — only product and package names are sent. The result is written to `stack.md` / `stack.json` and shown
in DefectDojo on the project page — ready for a screenshot:

- **Description** — the table: component, version, latest version, support until, status (✅ / ⚠️ / ❌);
- **Technologies** — each component with its version;
- **Custom Fields** — OS, PHP extensions, drivers, date of the check (fields starting with `Stack` are managed by seccheck).

**Docker images:** `seccheck image my-app:latest` (a local image, or one pulled from a registry). By default only
vulnerabilities **with an available fix** are reported — usually solved by rebuilding the image with updated
packages. Base images (Debian, Alpine…) have hundreds of CVEs without a fix yet; `--all` lists them too.
An image built by Docker Compose is matched to its project by the compose label (compose turns `my.site` into
`my-site`), and its results are added to that project's DefectDojo product as a test `Trivy image <service>:<tag>`.
Pass `--project NAME` to choose the product yourself; other images get a product `image_<name>`.

**Exit code:** `0` no findings, `1` findings or a failed Quality Gate, `2` error — so `seccheck` works in scripts and CI.

The project name (used in SonarQube and DefectDojo) is the folder name. For generic folder names such as
`source_code`, `src`, `app`, `httpdocs` the parent folder name is used. Override it with `SECCHECK_NAME=my-site`.

## Where to see the results

- **DefectDojo** — the main view. Each project becomes a *product*, each scanner a *test* inside it.
  A repeated check updates the same tests: new findings are added, fixed ones are closed automatically.
  Mark false positives with **False Positive**, and they will not come back.
- **SonarQube** — code-level details with highlighted lines.
- **Report files:** `~/.local/share/seccheck/reports/<project>/<date-time>/`
  (`summary.txt`, `stack.md`, `clamav.log`, `semgrep.json`, `semgrep.sarif`, `sonar-scanner.log`, `trivy.txt`, `trivy.json`).

## What is excluded from analysis

So that findings are about *your* code rather than dependencies and build output, Semgrep and SonarQube skip:

- dependencies and caches: `vendor`, `node_modules`, `.git`, `.cache`, `.direnv`, `storage`, `bootstrap/cache`, `dist`, `build`, `public/build`, `coverage`;
- IDE and AI-assistant folders: `.idea`, `.vscode`, `.claude`, `.cursor`, `.skills`;
- minified files `*.min.js`, `*.min.mjs`, `*.min.css`, `*.map`;
- build bundles: any `.js` / `.mjs` / `.css` over 1 MB, and files listed in `public/mix-manifest.json` (Laravel Mix);
- placeholder `index.html` files under 200 bytes without scripts or links (stubs against directory listing in upload folders).

Add your own exclusions in a **`.seccheckignore`** file in the project root:

```
# third-party libraries committed into the project
public/pdfjs-viewer
public/vendor-js/*.js
```

or for one run: `SECCHECK_EXCLUDE="public/pdfjs-viewer,legacy/**" seccheck`.

ClamAV checks **everything** (except what `--quick` skips): malware can hide anywhere.

Trivy reads the **lock files** (dev dependencies included: front-end libraries often end up in the bundle), so
`vendor` and `node_modules` are skipped — commit your lock files. To accept a known finding, put its ID
(e.g. `CVE-2026-12345` or `DS-0026`) into a `.trivyignore` file in the project root, or mark it in DefectDojo.

## Configuration

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `SECCHECK_THREADS` | `10` | threads for ClamAV and Semgrep |
| `SECCHECK_NAME` | folder name | project name in SonarQube / DefectDojo |
| `SECCHECK_EXCLUDE` | — | extra exclusions, comma-separated |
| `SECCHECK_SEMGREP_CONFIGS` | `p/default p/secrets p/owasp-top-ten` | Semgrep rule sets |
| `SECCHECK_SONAR_TYPES` | `BUG,VULNERABILITY,CODE_SMELL` | which SonarQube issues go to DefectDojo |
| `SECCHECK_TRIVY_IMAGE` | pinned `aquasec/trivy:0.76.2@sha256:…` | Trivy image (change only to another verified digest) |
| `SECCHECK_DEFECTDOJO` | `1` | `0` = do not upload to DefectDojo |
| `AVSCAN_THREADS` | `10` | threads for a standalone `avscan` run |

In `.env` (generated by `install.sh`): `SCAN_ROOT` — the only folder ClamAV can see (default: your home);
`DD_VERSION` — the pinned DefectDojo version; plus generated secrets.

## Security

- **Projects are mounted read-only**; the scanners never modify them.
- **ClamAV has no network** (`network_mode: none`) and runs as your user. Only the one-off `freshclam` container
  that downloads signatures has network access.
- **All ports are bound to 127.0.0.1.**
- **Secrets** (database passwords, DefectDojo keys, admin passwords) are generated at install time and stored in
  `.env` (mode `600`) and `~/.config/seccheck/`. The well-known default keys from DefectDojo's example compose are not used.
- **DefectDojo images are pulled from Docker Hub** (`DD_IMAGE_REGISTRY=docker.io`), not from
  `registry.defectdojo.com`, which logs the IP address of every pull.
- **Trivy is pinned by digest**, and its signature was verified with cosign against the `aquasecurity/trivy`
  release workflow. In March 2026 attackers published malicious Trivy releases (0.69.4–0.69.6,
  [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)),
  so a moving tag like `latest` is never used. Trivy telemetry and version checks are disabled; it downloads its
  vulnerability database from `mirror.gcr.io` / `ghcr.io`.
- Semgrep runs with `--metrics=off`; SonarQube telemetry is disabled. Semgrep downloads its rules from semgrep.dev;
  your code is not uploaded anywhere.

## How it works

```
CSSD-CyberSecurity-Check/
├── compose.yaml        all services of the stack
├── install.sh          installer
├── bin/
│   ├── seccheck        full check + upload to DefectDojo
│   ├── avscan          ClamAV with parallel scan streams
│   ├── lib.sh          shared shell helpers, .env generation
│   └── lib.py          file-system helpers (scan splitting, bundle detection)
├── clamav/clamd.conf   generated by avscan
└── .env                secrets, generated, git-ignored
```

| Service | Image | Role |
|---|---|---|
| `clamav` | `clamav/clamav:stable` | clamd daemon with signatures kept in memory |
| `freshclam` | `clamav/clamav:stable` | signature updates, runs on `avscan update` |
| `sonarqube` + `db` | `sonarqube:community`, `postgres:17` | SonarQube |
| `dd-*` | `defectdojo/defectdojo-django`, `defectdojo-nginx`, `postgres:18`, `valkey` | DefectDojo |
| *one-off* | `semgrep/semgrep`, `sonarsource/sonar-scanner-cli`, `aquasec/trivy` | run only during a check |

Docker objects are named with the `web-cybersecurity` prefix (compose project, network, containers, volumes).

**Why ClamAV splits the work:** `clamdscan` with a file list scans files strictly one by one, even with `--multiscan`,
so a single core does all the work. `avscan` splits the files into `AVSCAN_THREADS` lists of roughly equal size and
runs that many `clamdscan` processes in parallel, which spreads the load over the cores.

Containers **do not start on boot** (`restart: "no"`). The first `seccheck` / `avscan` or `seccheck up` starts them,
so the stack uses no memory while you do not need it.

## Memory usage

Measured on a full check of a ~5k-line Laravel project (1,168 files, 10 threads):

| Component | Peak | When |
|---|---|---|
| SonarQube server | 3.0 GB | always, while the stack is up |
| sonar-scanner | 2.0 GB | only during the Sonar step (~1 min) |
| ClamAV daemon | 1.0 GB | always: signatures are kept in memory |
| Semgrep | 0.7 GB | only during the Semgrep step |
| Trivy | ~0.2 GB | only during the Trivy step |
| DefectDojo (6 containers) | 1.2 GB | always, while the stack is up |
| **Idle stack** | **~5.1 GB** | |
| **Peak during a check** | **~7.2 GB** | scanners run one after another |

Less memory: `--no-dojo` with the `dd-*` containers stopped saves ~1.2 GB; `--only av,semgrep` needs only ~2 GB
(no SonarQube).

## Maintenance and uninstall

```bash
avscan update                                   # update signatures (also automatic when older than a day)
cd ~/CSSD-CyberSecurity-Check && git pull       # update the scripts
docker compose pull && seccheck down && seccheck up   # update the images (run in the stack folder)
```

The DefectDojo version is pinned in `.env` (`DD_VERSION`); read their release notes before changing it.

**Uninstall with all data:**

```bash
cd ~/CSSD-CyberSecurity-Check
docker compose --profile tools down -v
docker volume rm web-cybersecurity-scanner-cache web-cybersecurity-trivy-cache
rm -f ~/.local/bin/seccheck ~/.local/bin/avscan
rm -rf ~/.config/seccheck ~/.local/share/seccheck ~/.local/share/avscan
```

## Troubleshooting

| Problem | Fix |
|---|---|
| `seccheck: command not found` | see [Adding the commands to PATH](#adding-the-commands-to-path) |
| `permission denied … docker.sock` | add your user to the `docker` group (Linux) or enable WSL integration in Docker Desktop (Windows), then log in again |
| SonarQube does not start | `docker logs web-cybersecurity-sonarqube`; usually too little Docker memory or `vm.max_map_count` |
| DefectDojo login says "CSRF verification failed" | reload the login page without cache (Ctrl+Shift+R) or open <http://localhost:8081>: another app on 127.0.0.1 may have left a stale cookie |
| `avscan: path must be inside SCAN_ROOT` | ClamAV only sees `SCAN_ROOT`; change it in `.env` and run `avscan stop` |
| You changed the SonarQube admin password in the UI | write the new one into `~/.config/seccheck/sonar-admin.pass` |
| Slow checks on Windows | keep projects and the stack inside WSL (`~/…`), not on `/mnt/c` |

## Third-party software and licenses

This repository contains only the wrapper scripts, the compose file and the documentation; they are released under
the [MIT License](LICENSE). The scanners are **not** included: their official images are pulled from their publishers
when you start the stack, and each is covered by its own license:

| Software | License |
|---|---|
| [ClamAV](https://www.clamav.net/) | GPL-2.0 |
| [Semgrep Community Edition](https://github.com/semgrep/semgrep) | LGPL-2.1; registry rules: [Semgrep Rules License](https://semgrep.dev/legal/rules-license) |
| [SonarQube Community Build](https://www.sonarsource.com/open-source-editions/) | LGPL-3.0 |
| [SonarScanner CLI](https://github.com/SonarSource/sonar-scanner-cli) | LGPL-3.0 |
| [Trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | BSD-3-Clause |
| [PostgreSQL](https://www.postgresql.org/) | PostgreSQL License |
| [Valkey](https://valkey.io/) | BSD-3-Clause |

All product names and trademarks belong to their owners. This project is not affiliated with any of them.
