"""Technology stack of a web project: what it runs on, which versions, support status (seccheck stack).

  python3 -I stack.py TARGET NAME OUTDIR [--offline]         detect, write OUTDIR/stack.{json,md}, print a table
  python3 -I stack.py --sync OUTDIR URL TOKEN_FILE PRODUCT_ID  put an OUTDIR result into a DefectDojo product

Sources (read-only): Dockerfile*, compose files, composer.json/.lock, package.json/package-lock.json,
.nvmrc, .env.example/.env (only driver names such as DB_CONNECTION, never secrets) and, if the project's
Docker image is built, the versions inside it (php, web server, OS) — run with --network none.
Support dates come from endoflife.date, latest versions from endoflife.date / Packagist / npm
(only product and package names are sent). Writes OUTDIR/stack.json and OUTDIR/stack.md and, with
--dojo, puts the table into the DefectDojo product: description, Technologies and Custom Fields.
"""
import glob
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

UA = {"User-Agent": "cssd-cybersecurity-check-stack"}
CACHE = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "seccheck", "http")
SKIP_DIRS = {"vendor", "node_modules", ".git", ".cache", ".direnv", "storage"}
TODAY = datetime.now(timezone.utc).date().isoformat()  # DefectDojo compares in UTC

# component -> (endoflife.date product, how many version parts form a release cycle, website)
KNOWN = {
    "PHP": ("php", 2, "https://www.php.net"),
    "Laravel": ("laravel", 1, "https://laravel.com"),
    "Symfony": ("symfony", 2, "https://symfony.com"),
    "Livewire": (None, 0, "https://livewire.laravel.com"),
    "Filament": (None, 0, "https://filamentphp.com"),
    "MariaDB": ("mariadb", 2, "https://mariadb.org"),
    "MySQL": ("mysql", 2, "https://www.mysql.com"),
    "PostgreSQL": ("postgresql", 1, "https://www.postgresql.org"),
    "Redis": ("redis", 2, "https://redis.io"),
    "Valkey": ("valkey", 2, "https://valkey.io"),
    "Memcached": (None, 0, "https://memcached.org"),
    "Nginx": ("nginx", 2, "https://nginx.org"),
    "Apache HTTP Server": ("apache-http-server", 2, "https://httpd.apache.org"),
    "Node.js": ("nodejs", 1, "https://nodejs.org"),
    "Debian": ("debian", 1, "https://www.debian.org"),
    "Ubuntu": ("ubuntu", 2, "https://ubuntu.com"),
    "Alpine Linux": ("alpine-linux", 2, "https://alpinelinux.org"),
    "Tailwind CSS": ("tailwind-css", 2, "https://tailwindcss.com"),
    "Vue": ("vue", 1, "https://vuejs.org"),
    "React": ("react", 1, "https://react.dev"),
    "Angular": ("angular", 1, "https://angular.dev"),
    "jQuery": ("jquery", 1, "https://jquery.com"),
    "Bootstrap": ("bootstrap", 1, "https://getbootstrap.com"),
    "Vite": (None, 0, "https://vite.dev"),
    "Alpine.js": (None, 0, "https://alpinejs.dev"),
}
# package -> component name shown in the report
COMPOSER_NAMES = {"laravel/framework": "Laravel", "symfony/framework-bundle": "Symfony", "livewire/livewire": "Livewire",
                  "filament/filament": "Filament"}
NPM_NAMES = {"tailwindcss": "Tailwind CSS", "vue": "Vue", "react": "React", "@angular/core": "Angular", "jquery": "jQuery",
             "bootstrap": "Bootstrap", "vite": "Vite", "alpinejs": "Alpine.js", "@alpinejs/csp": "Alpine.js"}
SERVICE_IMAGES = {"mariadb": "MariaDB", "mysql": "MySQL", "postgres": "PostgreSQL", "redis": "Redis", "valkey/valkey": "Valkey",
                  "valkey": "Valkey", "memcached": "Memcached", "nginx": "Nginx", "httpd": "Apache HTTP Server", "node": "Node.js"}
ENV_KEYS = ["DB_CONNECTION", "CACHE_STORE", "CACHE_DRIVER", "QUEUE_CONNECTION", "SESSION_DRIVER", "BROADCAST_CONNECTION",
            "FILESYSTEM_DISK", "MAIL_MAILER"]


# ---------------------------------------------------------------- helpers
def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def load_json(path):
    try:
        return json.loads(read(path) or "null")
    except ValueError:
        return None


def files(target, patterns, depth=3):
    out = []
    for root, dirs, names in os.walk(target):
        rel = os.path.relpath(root, target)
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and (rel == "." or rel.count(os.sep) < depth - 1)]
        for n in names:
            if any(re.fullmatch(p, n) for p in patterns):
                out.append(os.path.join(root, n))
    return sorted(out)


def vclean(v):
    return (v or "").lstrip("vV").split("+")[0].strip()


def norm(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def http_json(url, offline):
    """GET JSON with a one-day file cache; None on any error."""
    os.makedirs(CACHE, exist_ok=True)
    f = os.path.join(CACHE, re.sub(r"[^A-Za-z0-9._-]+", "_", url)[-180:])
    if os.path.exists(f) and (offline or time.time() - os.path.getmtime(f) < 86400):
        return load_json(f)
    if offline:
        return None
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=15) as r:
            data = r.read()
        with open(f, "wb") as fh:
            fh.write(data)
        return json.loads(data)
    except Exception:
        return None


def run(cmd, timeout=60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


# ---------------------------------------------------------------- detection
class Stack:
    def __init__(self):
        self.items = {}      # component -> dict
        self.fields = {}     # custom fields

    def add(self, comp, version, source, category, exact=False, package=None):
        version = vclean(version)
        if not version and comp in self.items:
            return
        cur = self.items.get(comp)
        # exact versions (lock file, running image) beat constraints and image tags
        if cur and cur["exact"] and not exact:
            if source not in cur["sources"]:
                cur["sources"].append(source)
            return
        self.items[comp] = {"component": comp, "version": version, "exact": exact, "category": category,
                            "sources": ([source] + [s for s in (cur or {}).get("sources", []) if s != source]),
                            "package": package or (cur or {}).get("package")}


def from_image_ref(st, ref, source):
    """php:8.4-apache, nginx:1.27-alpine, mariadb:11.8 -> components."""
    ref = ref.split("@")[0]
    name, _, tag = ref.rpartition(":") if ":" in ref.split("/")[-1] else (ref, "", "")
    base = name.split("/")[-1] if not name.startswith("valkey/") else "valkey/valkey"
    ver = re.match(r"\d+(\.\d+)*", tag or "")
    ver = ver.group(0) if ver else ""
    if base == "php":
        st.add("PHP", ver, source, "Runtime")
        if "apache" in tag:
            st.add("Apache HTTP Server", "", source, "Web server")
        if "fpm" in tag:
            st.fields.setdefault("PHP SAPI", "PHP-FPM")
        if "alpine" in tag:
            st.add("Alpine Linux", (re.search(r"alpine(\d+\.\d+)", tag) or [None, ""])[1], source, "OS")
        for deb in ("bookworm", "trixie", "bullseye"):
            if deb in tag:
                st.add("Debian", {"bullseye": "11", "bookworm": "12", "trixie": "13"}[deb], source, "OS")
    elif base in SERVICE_IMAGES:
        comp = SERVICE_IMAGES[base]
        cat = {"Nginx": "Web server", "Apache HTTP Server": "Web server", "Node.js": "Runtime"}.get(comp, "Database / cache")
        st.add(comp, ver, source, cat)


GENERIC = {"source_code", "source", "src", "code", "app", "www", "httpdocs", "public_html", "project", "repo"}


def infra_roots(target):
    """Folders that may hold the project's Docker files: the target and, for project/source_code layouts, the parent."""
    roots = [target]
    parent = os.path.dirname(target)
    if os.path.basename(target) in GENERIC and parent != target:
        if any(os.path.exists(os.path.join(parent, n)) for n in
               ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "Dockerfile", "docker")):
            roots.append(parent)
    return roots


def infra_files(target, patterns):
    out = []
    for root in infra_roots(target):
        for f in files(root, patterns):
            if root != target and os.path.commonpath([f, target]) == target:
                continue   # the parent walk must not re-read the code folder
            out.append(f)
    return out


def detect_files(st, target):
    rel = lambda p: os.path.relpath(p, target)
    for df in infra_files(target, [r"Dockerfile(\..*)?", r".*\.Dockerfile"]):
        for m in re.finditer(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", read(df)):
            from_image_ref(st, m.group(1), rel(df))
    for cf in infra_files(target, [r"(docker-)?compose(\.[\w-]+)?\.ya?ml"]):
        for m in re.finditer(r"(?m)^\s+image:\s*['\"]?([^'\"\s#]+)", read(cf)):
            if "${" not in m.group(1):
                from_image_ref(st, m.group(1), rel(cf))

    cj = load_json(os.path.join(target, "composer.json")) or {}
    lock = load_json(os.path.join(target, "composer.lock")) or {}
    locked = {p["name"]: p.get("version", "") for p in lock.get("packages", []) + lock.get("packages-dev", [])}
    req = cj.get("require", {}) or {}
    if "php" in req:
        m = re.search(r"\d+(\.\d+)?", req["php"])
        st.add("PHP", m.group(0) if m else "", "composer.json (requirement)", "Runtime")
        st.fields["PHP requirement"] = req["php"]
    ext = sorted(k[4:] for k in req if k.startswith("ext-"))
    if ext:
        st.fields["PHP extensions required"] = ", ".join(ext)
    for pkg in list(req) + list((cj.get("require-dev") or {})):
        if pkg in COMPOSER_NAMES:
            st.add(COMPOSER_NAMES[pkg], locked.get(pkg, ""), "composer.lock" if pkg in locked else "composer.json",
                   "Framework", exact=pkg in locked, package=("composer", pkg))
    st.composer = [(p, locked.get(p, req.get(p) or (cj.get("require-dev") or {}).get(p, "")), p in locked,
                    p in (cj.get("require-dev") or {}))
                   for p in list(req) + list(cj.get("require-dev") or {}) if "/" in p and p not in COMPOSER_NAMES]

    pj = load_json(os.path.join(target, "package.json")) or {}
    pl = load_json(os.path.join(target, "package-lock.json")) or {}
    plv = {k[len("node_modules/"):]: v.get("version", "") for k, v in (pl.get("packages") or {}).items()
           if k.startswith("node_modules/") and "node_modules/" not in k[len("node_modules/"):]}
    deps = dict(pj.get("devDependencies") or {}); deps.update(pj.get("dependencies") or {})
    for pkg in deps:
        if pkg in NPM_NAMES:
            st.add(NPM_NAMES[pkg], plv.get(pkg, ""), "package-lock.json" if pkg in plv else "package.json",
                   "Front-end", exact=pkg in plv, package=("npm", pkg))
    st.npm = [(p, plv.get(p, deps[p]), p in plv, p in (pj.get("devDependencies") or {}))
              for p in deps if p not in NPM_NAMES]
    node = read(os.path.join(target, ".nvmrc")).strip() or (pj.get("engines") or {}).get("node", "")
    if node:
        st.add("Node.js", re.sub(r"[^\d.]", "", node.split("||")[0]), ".nvmrc" if os.path.exists(os.path.join(target, ".nvmrc")) else "package.json", "Runtime")
    if os.path.exists(os.path.join(target, "flake.nix")):
        php = sorted(set(re.findall(r"\bphp(\d)(\d)\b", read(os.path.join(target, "flake.nix")))))
        if php:
            st.fields["Nix dev shell"] = ", ".join("PHP %s.%s" % p for p in php)

    # driver names only (never values of other keys): .env wins over .env.example
    drivers = {}
    for envf in (".env.example", ".env"):
        for line in read(os.path.join(target, envf)).splitlines():
            k, _, v = line.partition("=")
            if k.strip() in ENV_KEYS and v.strip():
                drivers[k.strip()] = v.strip().strip("'\"")
    if drivers:
        st.fields["Drivers"] = ", ".join("%s=%s" % (k, drivers[k]) for k in ENV_KEYS if k in drivers)
        db = drivers.get("DB_CONNECTION", "")
        dbmap = {"mysql": "MySQL", "mariadb": "MariaDB", "pgsql": "PostgreSQL", "sqlite": "SQLite"}
        if db in dbmap and dbmap[db] not in st.items and not ({"MySQL", "MariaDB", "PostgreSQL"} & set(st.items)):
            st.add(dbmap[db], "", "DB_CONNECTION", "Database / cache")


def detect_image(st, name):
    """Versions inside the project's built Docker image (compose label match), run without network."""
    imgs = run(["docker", "images", "--filter", "label=com.docker.compose.project", "--format", "{{.Repository}}:{{.Tag}}"])
    for img in imgs.split():
        proj = run(["docker", "image", "inspect", "-f", '{{index .Config.Labels "com.docker.compose.project"}}', img]).strip()
        if norm(proj) != norm(name):
            continue
        probe = r"""
php -r 'echo "php=".PHP_VERSION."\n";' 2>/dev/null
php -m 2>/dev/null | grep -v '^\[' | grep . | tr '\n' ',' | sed 's/^/phpmods=/;s/,$/\n/'
(apache2 -v || httpd -v) 2>/dev/null | sed -n 's/.*Apache\/\([0-9.]*\).*/apache=\1/p'
nginx -v 2>&1 | sed -n 's/.*nginx\/\([0-9.]*\).*/nginx=\1/p'
node -v 2>/dev/null | sed 's/^v/node=/'
composer --version 2>/dev/null | sed -n 's/^Composer version \([0-9.]*\).*/composer=\1/p'
. /etc/os-release 2>/dev/null && echo "os=$ID $VERSION_ID" && echo "osname=$PRETTY_NAME"
"""
        out = run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", img, "-c", probe], timeout=120)
        kv = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
        src = "image " + img
        if kv.get("php"):
            st.add("PHP", kv["php"], src, "Runtime", exact=True)
        if kv.get("apache"):
            st.add("Apache HTTP Server", kv["apache"], src, "Web server", exact=True)
        if kv.get("nginx"):
            st.add("Nginx", kv["nginx"], src, "Web server", exact=True)
        if kv.get("node"):
            st.add("Node.js", kv["node"], src, "Runtime", exact=True)
        if kv.get("composer"):
            st.fields["Composer"] = kv["composer"]
        if kv.get("os"):
            osid, _, osver = kv["os"].partition(" ")
            comp = {"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine Linux"}.get(osid)
            if comp:
                if osid == "debian":
                    dv = run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "cat", img, "/etc/debian_version"]).strip()
                    osver = dv if re.match(r"\d+\.\d+", dv) else osver
                st.add(comp, osver, src, "OS", exact=True)
            st.fields["OS (image)"] = kv.get("osname", kv["os"])
        if kv.get("phpmods"):
            mods = list(dict.fromkeys(m.strip() for m in kv["phpmods"].split(",") if m.strip()))
            st.fields["PHP extensions (image)"] = ", ".join(sorted(mods, key=str.lower))
        st.fields["Docker image"] = img
        return img
    return None


def detect_services(st, target):
    """Exact versions of database/cache images from compose files, only if the image is already local."""
    cmds = {"MariaDB": "mariadb --version || mysqld --version", "MySQL": "mysqld --version", "PostgreSQL": "postgres --version",
            "Redis": "redis-server --version", "Valkey": "valkey-server --version", "Nginx": "nginx -v 2>&1",
            "Memcached": "memcached -V"}
    for cf in infra_files(target, [r"(docker-)?compose(\.[\w-]+)?\.ya?ml"]):
        for m in re.finditer(r"(?m)^\s+image:\s*['\"]?([^'\"\s#]+)", read(cf)):
            ref = m.group(1)
            base = ref.split("@")[0].rsplit(":", 1)[0]
            comp = SERVICE_IMAGES.get(base.split("/")[-1] if not base.startswith("valkey/") else "valkey/valkey")
            if comp not in cmds or comp not in st.items or st.items[comp]["exact"]:
                continue
            if not run(["docker", "image", "inspect", "-f", "ok", ref]).strip():
                continue
            out = run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", ref, "-c", cmds[comp] + " 2>&1"])
            v = re.search(r"(\d+\.\d+(?:\.\d+)?)", out.replace(comp.lower() + "-", ""))
            if v:
                st.add(comp, v.group(1), "image " + ref, st.items[comp]["category"], exact=True)


# ---------------------------------------------------------------- support / latest versions
def eol_info(comp, version, offline):
    prod, parts, _ = KNOWN.get(comp, (None, 0, None))
    if not prod or not version:
        return {}
    allrel = http_json("https://endoflife.date/api/v1/products/%s" % prod, offline)
    rels = ((allrel or {}).get("result") or {}).get("releases") or []
    if not rels:
        return {}
    v = version.split(".")
    rel = None
    for n in (parts, 2, 1):
        cyc = ".".join(v[:n])
        rel = next((r for r in rels if r.get("name") == cyc), None)
        if rel:
            break
    if not rel:
        return {"newest": (rels[0].get("latest") or {}).get("name")}
    eol = rel.get("eolFrom")
    eoas = rel.get("eoasFrom")
    if rel.get("isEol"):
        status = "EOL"
    elif eoas and eoas <= TODAY:
        status = "security fixes only"
    else:
        status = "supported"
    return {"cycle": rel.get("name"), "eol": eol, "eoas": eoas, "status": status,
            "latest_in_cycle": (rel.get("latest") or {}).get("name"),
            "newest": (rels[0].get("latest") or {}).get("name")}


def latest_package(kind, pkg, offline):
    if kind == "composer":
        d = http_json("https://repo.packagist.org/p2/%s.json" % pkg, offline)
        vs = ((d or {}).get("packages") or {}).get(pkg) or []
        stable = [x["version"] for x in vs if re.fullmatch(r"v?\d+(\.\d+)*", x.get("version", ""))]
        return vclean(stable[0]) if stable else None
    d = http_json("https://registry.npmjs.org/%s/latest" % urllib.parse.quote(pkg, safe="@"), offline)
    return (d or {}).get("version")


def vkey(v):
    return [int(x) for x in re.findall(r"\d+", v or "")[:4]]


# ---------------------------------------------------------------- output
ORDER = ["OS", "Web server", "Runtime", "Framework", "Database / cache", "Front-end"]
ICON = {"supported": "✅", "up to date": "✅", "security fixes only": "⚠️", "update available": "⬆️", "EOL": "❌"}


def build(target, name, offline):
    st = Stack()
    st.composer, st.npm = [], []
    detect_files(st, target)
    img = detect_image(st, name)
    detect_services(st, target)
    rows = []
    for it in sorted(st.items.values(), key=lambda x: (ORDER.index(x["category"]) if x["category"] in ORDER else 9, x["component"])):
        info = eol_info(it["component"], it["version"], offline)
        latest = info.get("latest_in_cycle")
        if it.get("package"):
            latest = latest or latest_package(it["package"][0], it["package"][1], offline)
        newest = info.get("newest") or (latest_package(*it["package"], offline) if it.get("package") else None)
        upd = ""
        if it["version"] and it["exact"] and latest and vkey(latest) > vkey(it["version"]):
            upd = latest
        status = info.get("status") or ""
        if not status and it["version"]:
            status = "update available" if upd else ("" if not it["exact"] else "up to date")
        rows.append(dict(it, support_until=info.get("eol"), active_until=info.get("eoas"), status=status,
                         update_to=upd, newest=newest if newest and vkey(newest) > vkey(it["version"] or "0") else "",
                         website=KNOWN.get(it["component"], (0, 0, None))[2]))
    pkgs = []
    for kind, lst in (("composer", st.composer), ("npm", st.npm)):
        for pkg, ver, exact, dev in lst:
            if pkg.startswith("ext-"):
                continue
            lat = latest_package(kind, pkg, offline)
            pkgs.append({"manager": kind, "package": pkg, "version": vclean(ver), "locked": exact, "dev": dev,
                         "latest": lat or "", "outdated": bool(exact and lat and vkey(lat) > vkey(ver))})
    st.fields["Stack checked"] = TODAY
    return {"project": name, "path": target, "date": TODAY, "image": img, "components": rows, "packages": pkgs,
            "fields": st.fields}


def markdown(d):
    L = ["**Technology stack** — checked %s by seccheck" % d["date"], "",
         "| Component | Version | Latest | Support until | Status | Source |", "|---|---|---|---|---|---|"]
    for r in d["components"]:
        ver = r["version"] or "—"
        if r["version"] and not r["exact"]:
            ver += " *"
        latest = r["update_to"] or ("" if not r["newest"] else "")
        if r["newest"] and r["newest"] != r["update_to"]:
            latest = (latest + " · " if latest else "") + "newest " + r["newest"]
        st = (ICON.get(r["status"], "") + " " + r["status"]).strip()
        until = r["support_until"] or ("—" if r["status"] else "")
        L.append("| %s | %s | %s | %s | %s | %s |" % (r["component"], ver, latest or "—", until, st or "—", ", ".join(r["sources"][:2])))
    L += ["", "\\* version from an image tag or a constraint, not an exact build"]
    if d["packages"]:
        L += ["", "**Direct dependencies**", "", "| Package | Version | Latest | |", "|---|---|---|---|"]
        for p in d["packages"]:
            flag = "update available" if p["outdated"] else ""
            L.append("| %s%s | %s | %s | %s |" % (p["package"], " (dev)" if p["dev"] else "", p["version"] or "—", p["latest"] or "—", flag))
    if d["fields"]:
        L += ["", "**Details**", ""] + ["- **%s:** %s" % (k, v) for k, v in d["fields"].items()]
    return "\n".join(L) + "\n"


MARK = {"supported": "✓", "up to date": "✓", "security fixes only": "!", "update available": "↑", "EOL": "✗"}


def text_table(headers, rows):
    """Monospace table (DefectDojo strips table styling, but renders code blocks well)."""
    w = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    line = lambda r: "  ".join(str(x).ljust(w[i]) for i, x in enumerate(r)).rstrip()
    return [line(headers), "  ".join("─" * n for n in w)] + [line(r) for r in rows]


DOJO_LIMIT = 3900


def dojo_description(d):
    rows = []
    for r in d["components"]:
        ver = (r["version"] or "—") + ("*" if r["version"] and not r["exact"] else "")
        latest = r["update_to"] or ""
        if r["newest"] and r["newest"] != r["update_to"]:
            latest = (latest + ", " if latest else "") + "newest " + r["newest"]
        st = ("%s %s" % (MARK.get(r["status"], ""), r["status"])).strip()
        rows.append((r["component"], ver, latest or "—", r["support_until"] or "—", st or "—", r["sources"][0] if r["sources"] else "—"))
    L = ["**Technology stack** — checked %s by seccheck" % d["date"], ""]
    L += ["    " + x for x in text_table(("Component", "Version", "Latest", "Support until", "Status", "Source"), rows)]
    L += ["", "\\* version from an image tag or a constraint, not an exact build. "
          "✓ supported · ! security fixes only · ✗ end of life · ↑ update available"]
    tail = []
    if d["fields"]:
        tail = ["", "**Details**", ""] + ["- **%s:** %s" % (k, v) for k, v in d["fields"].items()]

    def build(pkgs, note=""):
        out = list(L)
        if pkgs:
            prow = [(p["package"] + (" (dev)" if p["dev"] else ""), p["manager"], p["version"] or "—", p["latest"] or "—",
                     "↑ update available" if p["outdated"] else "✓") for p in pkgs]
            out += ["", "**Direct dependencies**" + note, ""]
            out += ["    " + x for x in text_table(("Package", "Manager", "Version", "Latest", ""), prow)]
        return "\n".join(out + tail) + "\n"

    # DefectDojo limits a product description to 4000 characters: on overflow keep only the outdated packages
    text = build(d["packages"])
    if len(text) > DOJO_LIMIT:
        text = build([p for p in d["packages"] if p["outdated"]], " (only those with updates; full list in stack.md)")
    if len(text) > DOJO_LIMIT:
        text = text[:DOJO_LIMIT - 20].rsplit("\n", 1)[0] + "\n…(truncated)\n"
    return text


def terminal(d):
    w = "%-20s %-12s %-24s %-12s %s"
    print(w % ("COMPONENT", "VERSION", "LATEST", "SUPPORT", "STATUS"))
    for r in d["components"]:
        lat = r["update_to"] or (("newest " + r["newest"]) if r["newest"] else "")
        print(w % (r["component"], (r["version"] or "-") + ("" if r["exact"] or not r["version"] else "*"), lat or "-",
                   r["support_until"] or "-", r["status"] or "-"))
    out = [p for p in d["packages"] if p["outdated"]]
    print("\ndirect dependencies: %d, with updates: %d" % (len(d["packages"]), len(out)))


# ---------------------------------------------------------------- DefectDojo
def dojo(d, md, url, token, pid):
    H = {"Authorization": "Token " + token, "User-Agent": UA["User-Agent"]}

    def req(method, path, data=None):
        body = json.dumps(data).encode() if data is not None else None
        h = dict(H, **({"Content-Type": "application/json"} if body else {}))
        with urllib.request.urlopen(urllib.request.Request(url + "/api/v2/" + path, data=body, headers=h, method=method), timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw else None

    req("PATCH", "products/%s/" % pid, {"description": dojo_description(d)})
    user = req("GET", "users/?username=admin")["results"][0]["id"]
    for t in req("GET", "technologies/?product=%s&limit=1000" % pid)["results"]:
        req("DELETE", "technologies/%s/" % t["id"])
    for r in d["components"]:
        if not r["version"] and not r["status"]:
            continue
        v = r["version"] or "unknown"
        if r["support_until"]:
            v += " (support until %s)" % r["support_until"]
        body = {"product": int(pid), "name": r["component"], "version": v[:200], "user": user, "confidence": 100}
        if r.get("website"):
            body["website"] = r["website"]
        req("POST", "technologies/", body)
    # every direct dependency (composer, npm, …): the description is limited to ~4000 characters, Technologies are not
    for pk in d.get("packages", []):
        v = pk["version"] or "unknown"
        if pk.get("outdated") and pk.get("latest"):
            v += " → %s available" % pk["latest"]
        v += " (%s%s)" % (pk["manager"], ", dev" if pk["dev"] else "")
        req("POST", "technologies/", {"product": int(pid), "name": pk["package"][:200], "version": v[:200],
                                      "user": user, "confidence": 100})
    # our Custom Fields start with "Stack" so they can be replaced without touching yours
    for m in req("GET", "metadata/?product=%s&limit=1000" % pid)["results"]:
        if m["name"].startswith("Stack") or m["name"] == "PHP support until":
            req("DELETE", "metadata/%s/" % m["id"])
    for k, v in d["fields"].items():
        name = k if k.startswith("Stack") else "Stack: " + k
        req("POST", "metadata/", {"product": int(pid), "name": name[:120], "value": str(v)[:300]})
    return len(d["components"]) + len(d.get("packages", []))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["--sync"] and len(a) == 5:
        out = a[1]
        d = load_json(os.path.join(out, "stack.json"))
        if not d:
            sys.exit("no stack.json in " + out)
        n = dojo(d, read(os.path.join(out, "stack.md")), a[2], read(a[3]).strip(), a[4])
        print("description, %d technologies (components and dependencies), custom fields updated" % n)
        sys.exit(0)
    if len(a) < 3:
        sys.exit(__doc__)
    target, name, out = a[0], a[1], a[2]
    offline = "--offline" in a
    d = build(target, name, offline)
    md = markdown(d)
    with open(os.path.join(out, "stack.json"), "w") as fh:
        json.dump(d, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(out, "stack.md"), "w") as fh:
        fh.write(md)
    terminal(d)
