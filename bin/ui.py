#!/usr/bin/env python3
"""seccheck ui — local web UI: pick project folders, run checks one after another (queue),
see progress and download the PDF reports.

Standard library only. Listens on 127.0.0.1 only. Started by `seccheck ui`.
State: ~/.local/share/seccheck/ui/{queue.json,logs/<id>.log}
"""
import json, os, re, signal, subprocess, sys, threading, time, uuid
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
SECCHECK = HERE / "seccheck"
DATA = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "seccheck"
REPORTS = DATA / "reports"
UI_DIR = DATA / "ui"
LOGS = UI_DIR / "logs"
QUEUE_FILE = UI_DIR / "queue.json"
ROOT = Path(os.environ.get("SECCHECK_UI_ROOT", Path.home())).resolve()   # folders outside are not offered
UI_NAME = os.environ.get("SECCHECK_UI_NAME") or "seccheck.local"
LOCAL_NAMES = ("127.0.0.1", "localhost", "::1", UI_NAME)   # names the UI answers to
PORT = int(os.environ.get("SECCHECK_UI_PORT", "8765"))

STEPS = {1: "stack", 2: "av", 3: "semgrep", 4: "sonar", 5: "trivy", 6: "images", 7: "dojo"}
LABELS = {"stack": "Technology stack", "av": "ClamAV", "semgrep": "Semgrep", "sonar": "SonarQube",
          "trivy": "Trivy", "images": "Docker images", "dojo": "DefectDojo upload", "report": "PDF report"}
ALL_STEPS = ["stack", "av", "semgrep", "sonar", "trivy", "images"]
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
STEP_RE = re.compile(r"^>> \[(\d)/7\]")
PROJECT_MARKS = (".git", "composer.json", "package.json", "pyproject.toml", "requirements.txt", "go.mod",
                 "pom.xml", "Gemfile", "Dockerfile", "docker-compose.yml", "compose.yaml", "source_code")

DD_URL = os.environ.get("SECCHECK_DD_URL", "http://127.0.0.1:8081")
DD_TOKEN = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "seccheck" / "defectdojo.token"
SEVS = ("Critical", "High", "Medium", "Low", "Info")
_sev_cache = {"t": 0, "data": {}}

lock = threading.RLock()
jobs: list[dict] = []
procs: dict[str, subprocess.Popen] = {}
wake = threading.Event()


# ---------- state ----------
def save():
    UI_DIR.mkdir(parents=True, exist_ok=True)
    tmp = QUEUE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(jobs, ensure_ascii=False, indent=1))
    tmp.replace(QUEUE_FILE)


def load():
    if QUEUE_FILE.exists():
        try:
            jobs.extend(json.loads(QUEUE_FILE.read_text()))
        except (OSError, ValueError):
            pass
    for j in jobs:   # the UI was stopped while a job ran
        if j["status"] in ("running", "report"):
            j["status"] = "error"; j["note"] = "interrupted: the UI was restarted"; j["finished"] = time.time()
    save()


def active_steps(j):
    return [s for s in ALL_STEPS if s in j["only"]] + ["dojo", "report"]


def progress(j):
    if j["status"] == "done":
        return 100
    steps = active_steps(j)
    cur = j.get("step")
    if cur not in steps:
        return 0 if j["status"] == "queued" else 2
    return round(100 * steps.index(cur) / len(steps))


# ---------- worker ----------
def run_job(j):
    LOGS.mkdir(parents=True, exist_ok=True)
    logf = LOGS / (j["id"] + ".log")
    only = ",".join(s for s in ALL_STEPS if s in j["only"])
    cmd = [str(SECCHECK), "--only", only] + (["--quick"] if j["quick"] else []) + [j["path"]]
    env = dict(os.environ, TERM="dumb", NO_COLOR="1")
    j["rc"] = None
    out_dir = None
    with open(logf, "w", errors="replace") as log:
        def run(args):
            p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                 text=True, errors="replace", env=env, start_new_session=True)
            with lock:
                procs[j["id"]] = p
            for raw in p.stdout:
                line = ANSI.sub("", raw.rstrip("\r\n"))
                log.write(line + "\n"); log.flush()
                yield line
            p.wait()
            with lock:
                procs.pop(j["id"], None)
            j["_rc"] = p.returncode

        log.write("$ " + " ".join(cmd) + "\n")
        for line in run(cmd):
            m = STEP_RE.match(line)
            with lock:
                if m:
                    j["step"] = STEPS.get(int(m.group(1)))
                    save()
                elif line.startswith("reports: "):
                    out_dir = line[9:].strip(); j["out"] = out_dir
        rc = j.pop("_rc", 2)
        with lock:
            cancelled = j["status"] == "cancelling"
        if cancelled:
            return finish(j, "cancelled", rc)
        if rc not in (0, 1):
            return finish(j, "error", rc, "scan failed, see the log")
        # PDF report (needs DefectDojo with the uploaded results)
        if "dojo" in active_steps(j):
            with lock:
                j["status"] = "report"; j["step"] = "report"; save()
            log.write("\n$ seccheck report\n")
            for line in run([str(SECCHECK), "report", j["path"]]):
                s = line.strip()
                if s.startswith("report:") or s.endswith(".pdf"):
                    p = s.split("report:")[-1].strip()
                    with lock:
                        if p.endswith(".pdf"):
                            j["pdf"] = p
                        elif p.endswith(".html"):
                            j["html"] = p
            with lock:
                if j["status"] == "cancelling":
                    return finish(j, "cancelled", rc)
            if j.pop("_rc", 2) != 0 or not j.get("pdf"):
                j["note"] = "scan finished, but the PDF report was not created (see the log)"
        finish(j, "done", rc)


def finish(j, status, rc, note=None):
    with lock:
        j["status"] = status; j["rc"] = rc; j["finished"] = time.time(); j["step"] = None if status != "done" else "done"
        if note:
            j["note"] = note
        if j.get("out"):
            try:
                j["summary"] = (Path(j["out"]) / "summary.txt").read_text(errors="replace")
            except OSError:
                pass
        save()


def worker():
    while True:
        wake.wait(2); wake.clear()
        while True:
            with lock:
                j = next((x for x in jobs if x["status"] == "queued"), None)
                if not j:
                    break
                j["status"] = "running"; j["started"] = time.time(); j["step"] = None; save()
            try:
                run_job(j)
            except Exception as e:   # never let the worker die
                finish(j, "error", 2, f"internal error: {e}")


# ---------- helpers ----------
def inside(p: Path, base: Path) -> bool:
    try:
        p.resolve().relative_to(base.resolve()); return True
    except (ValueError, OSError):
        return False


def project_name(p: Path) -> str:
    n = p.name
    return p.parent.name if n in ("source_code", "source", "src", "code", "app", "www", "httpdocs",
                                  "public_html", "project", "repo") else n


def public(j):
    d = {k: v for k, v in j.items() if not k.startswith("_")}
    d["progress"] = progress(j)
    d["steps"] = [{"id": s, "label": LABELS[s]} for s in active_steps(j)]
    d["label"] = LABELS.get(j.get("step"), "")
    return d


def tail(job_id, n=200):
    try:
        return "\n".join((LOGS / (job_id + ".log")).read_text(errors="replace").splitlines()[-n:])
    except OSError:
        return ""


def dd_get(path):
    req = urllib.request.Request(DD_URL + "/api/v2/" + path, headers={"Authorization": "Token " + DD_TOKEN.read_text().strip()})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def severities():
    """Active findings per severity for every DefectDojo product: {report folder name: {severity: count}}.
    Same numbers as in the DefectDojo report; empty if DefectDojo is not reachable. Cached for 30 s."""
    if time.time() - _sev_cache["t"] < 30:
        return _sev_cache["data"]
    data = {}
    try:
        for p in dd_get("products/?limit=1000")["results"]:
            key = re.sub(r"[^A-Za-z0-9._-]", "_", p["name"])   # same as the report folder name in seccheck
            data[key] = {sv: dd_get(f"findings/?limit=1&active=true&duplicate=false&false_p=false&out_of_scope=false"
                                    f"&severity={sv}&test__engagement__product={p['id']}")["count"] for sv in SEVS}
    except (OSError, ValueError, KeyError):
        data = {}
    _sev_cache.update(t=time.time(), data=data)
    return data


def history():
    """One entry per project: its latest PDF report, also from checks run in the terminal."""
    res = []
    for pdir in REPORTS.glob("*"):
        if not pdir.is_dir():
            continue
        for run in sorted((r for r in pdir.iterdir() if r.is_dir()), key=lambda r: r.name, reverse=True):
            pdf = next(iter(sorted(run.glob("*security-report*.pdf"))), None)
            if pdf:
                res.append({"project": pdir.name, "run": run.name, "pdf": str(pdf), "mtime": pdf.stat().st_mtime})
                break
    sev = severities()
    for r in res:
        r["sev"] = sev.get(r["project"])
    return sorted(res, key=lambda r: r["mtime"], reverse=True)


def listdir(path: str):
    p = Path(path or ROOT).expanduser().resolve()
    if not inside(p, ROOT) or not p.is_dir():
        raise ValueError("folder is outside of " + str(ROOT))
    items = []
    try:
        entries = sorted(p.iterdir(), key=lambda e: e.name.lower())
    except OSError as e:
        raise ValueError(str(e))
    for e in entries:
        if e.name.startswith(".") or not e.is_dir():
            continue
        try:
            mark = any((e / m).exists() for m in PROJECT_MARKS)
        except OSError:
            mark = False
        items.append({"name": e.name, "path": str(e), "project": mark})
    return {"path": str(p), "parent": str(p.parent) if p != ROOT else None, "root": str(ROOT), "dirs": items}


def enqueue(paths, quick, only):
    only = [s for s in ALL_STEPS if s in (only or ALL_STEPS)] or ALL_STEPS
    added, skipped = [], []
    with lock:
        busy = {j["path"] for j in jobs if j["status"] in ("queued", "running", "report", "cancelling")}
        for raw in paths:
            p = Path(str(raw)).expanduser().resolve()
            if not p.is_dir() or not inside(p, ROOT):
                skipped.append({"path": str(raw), "why": "not a folder inside " + str(ROOT)}); continue
            if str(p) in busy:
                skipped.append({"path": str(p), "why": "already in the queue"}); continue
            j = {"id": uuid.uuid4().hex[:10], "path": str(p), "name": project_name(p), "quick": bool(quick),
                 "only": only, "status": "queued", "step": None, "added": time.time()}
            jobs.append(j); busy.add(str(p)); added.append(j["id"])
        save()
    wake.set()
    return added, skipped


def cancel(job_id):
    with lock:
        j = next((x for x in jobs if x["id"] == job_id), None)
        if not j:
            return False
        if j["status"] == "queued":
            j["status"] = "cancelled"; j["finished"] = time.time()
        elif j["status"] in ("running", "report"):
            j["status"] = "cancelling"
            p = procs.get(job_id)
            if p:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass
        save()
    return True


def remove(job_id):
    with lock:
        j = next((x for x in jobs if x["id"] == job_id), None)
        if j and j["status"] in ("done", "error", "cancelled"):
            jobs.remove(j); save(); return True
    return False


# ---------- http ----------
class H(BaseHTTPRequestHandler):
    server_version = "seccheck-ui"

    def log_message(self, *a):
        pass

    def _host_ok(self):   # protection against DNS rebinding: only localhost names
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in LOCAL_NAMES

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, "forbidden", "text/plain")
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path == "/":
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if u.path == "/api/state":
            with lock:
                return self._json({"jobs": [public(j) for j in jobs], "root": str(ROOT)})
        if u.path == "/api/ls":
            try:
                return self._json(listdir((q.get("path") or [""])[0]))
            except ValueError as e:
                return self._json({"error": str(e)}, 400)
        if u.path == "/api/log":
            return self._json({"log": tail((q.get("id") or [""])[0])})
        if u.path == "/api/history":
            return self._json(history())
        if u.path == "/file":
            f = Path((q.get("path") or [""])[0]).resolve()
            if not inside(f, REPORTS) or not f.is_file() or f.suffix not in (".pdf", ".html", ".txt", ".md"):
                return self._send(404, "not found", "text/plain")
            ctype = {".pdf": "application/pdf", ".html": "text/html; charset=utf-8"}.get(f.suffix, "text/plain; charset=utf-8")
            extra = {"Content-Disposition": f'inline; filename="{f.name}"'}
            if f.suffix == ".html":   # reports are generated by DefectDojo: no scripts, no network
                extra["Content-Security-Policy"] = "default-src 'none'; img-src data:; style-src 'unsafe-inline'"
            return self._send(200, f.read_bytes(), ctype, extra)
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        # CSRF: only our own page (same Origin, JSON content type) may change anything
        origin = self.headers.get("Origin")
        if not self._host_ok() or self.headers.get("Content-Type", "").split(";")[0] != "application/json" or \
           (origin and urlparse(origin).hostname not in LOCAL_NAMES):
            return self._send(403, "forbidden", "text/plain")
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20)) or b"{}")
        except ValueError:
            return self._json({"error": "bad json"}, 400)
        path = urlparse(self.path).path
        if path == "/api/add":
            paths = body.get("paths") or []
            if not isinstance(paths, list):
                return self._json({"error": "paths must be a list"}, 400)
            added, skipped = enqueue(paths, body.get("quick"), body.get("only"))
            return self._json({"added": added, "skipped": skipped})
        if path == "/api/cancel":
            return self._json({"ok": cancel(str(body.get("id")))})
        if path == "/api/remove":
            return self._json({"ok": remove(str(body.get("id")))})
        if path == "/api/clear":
            with lock:
                jobs[:] = [j for j in jobs if j["status"] not in ("done", "error", "cancelled")]; save()
            return self._json({"ok": True})
        self._send(404, "not found", "text/plain")


PAGE = r"""<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>seccheck</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0f1318;--card:#171d25;--line:#273140;--fg:#dde4ee;--mut:#8b98aa;--acc:#4c9aff;--ok:#3fb27f;--err:#e5534b;--warn:#d9a441}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}
header{padding:12px 24px;border-bottom:1px solid var(--line);display:flex;gap:14px;align-items:center}
header h1{font-size:17px;margin:0}header .sub{color:var(--mut);flex:1}
button{background:#232c38;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 12px;cursor:pointer;font:inherit}
button:hover{border-color:var(--acc)}button.pri{background:var(--acc);border-color:var(--acc);color:#04101f;font-weight:600}
button:disabled{opacity:.45;cursor:default}
.tabs{display:flex;gap:4px;padding:0 24px;border-bottom:1px solid var(--line)}
.tab{background:none;border:0;border-bottom:2px solid transparent;border-radius:0;padding:11px 16px;color:var(--mut);font-size:14px}
.tab:hover{color:var(--fg)}.tab.on{color:var(--fg);border-bottom-color:var(--acc)}
.tab .n{background:var(--acc);color:#04101f;border-radius:9px;font-size:11px;font-weight:700;padding:0 7px;margin-left:6px}
main{max-width:1100px;margin:0 auto;padding:20px 24px}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.07em;color:var(--mut);margin:22px 0 10px}h2:first-child{margin-top:0}
.mut{color:var(--mut)}.empty{padding:34px;text-align:center;color:var(--mut);border:1px dashed var(--line);border-radius:8px}
.job{border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:10px;background:var(--card)}
.job .top{display:flex;gap:10px;align-items:center}.job .name{font-weight:600;font-size:15px}
.job .path{color:var(--mut);font:12px ui-monospace,monospace;word-break:break-all;margin-top:2px}
.times{color:var(--mut);font-size:12px;margin-top:6px;display:flex;gap:16px;flex-wrap:wrap}
.badge{font-size:11px;border-radius:9px;padding:1px 8px;border:1px solid var(--line);color:var(--mut)}
.s-running,.s-report{color:var(--acc);border-color:var(--acc)}.s-done{color:var(--ok);border-color:var(--ok)}
.s-error{color:var(--err);border-color:var(--err)}.s-cancelling,.s-cancelled{color:var(--warn);border-color:var(--warn)}
.bar{height:9px;background:#0b0f14;border-radius:5px;overflow:hidden;margin:10px 0 6px}
.bar i{display:block;height:100%;background:var(--acc);transition:width .6s}
.job.done .bar i{background:var(--ok)}.job.error .bar i{background:var(--err)}.job.cancelled .bar i{background:var(--warn)}
.bar.live i{background-image:linear-gradient(45deg,rgba(255,255,255,.18) 25%,transparent 25%,transparent 50%,rgba(255,255,255,.18) 50%,rgba(255,255,255,.18) 75%,transparent 75%);background-size:18px 18px;animation:mv 1s linear infinite}
@keyframes mv{to{background-position:18px 0}}
.chips{display:flex;gap:5px;flex-wrap:wrap}.chip{font-size:11px;padding:1px 7px;border-radius:4px;background:#1d2530;color:var(--mut)}
.chip.on{background:#16365e;color:#9cc7ff}.chip.ok{background:#173a2c;color:#7ed7ae}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px}
pre{background:#0b0f14;border:1px solid var(--line);border-radius:6px;padding:8px;max-height:300px;overflow:auto;font-size:12px;margin:10px 0 0;white-space:pre-wrap}
a.btn{color:var(--fg);text-decoration:none;border:1px solid var(--line);border-radius:6px;padding:5px 11px;background:#232c38;display:inline-block}
a.btn:hover{border-color:var(--acc)}a.btn.pdf{background:#2a1d1d;border-color:#7a3b37}
.err{color:var(--err);margin-top:8px;white-space:pre-line}
input[type=text]{width:100%;background:#0f141a;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:8px 10px;font:inherit}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
td,th{padding:10px 14px;border-bottom:1px solid #1d2530;text-align:left}th{font-size:12px;color:var(--mut);font-weight:500}
tr:last-child td{border:0}td.act{text-align:right;white-space:nowrap}td.act a{margin-left:6px}
/* modal */
.ov{position:fixed;inset:0;background:rgba(5,8,12,.7);display:none;align-items:center;justify-content:center;z-index:10;padding:20px}
.ov.on{display:flex}
.modal{background:var(--card);border:1px solid var(--line);border-radius:10px;width:min(680px,100%);max-height:100%;display:flex;flex-direction:column}
.modal .hd{display:flex;align-items:center;padding:14px 18px;border-bottom:1px solid var(--line)}.modal .hd b{flex:1;font-size:16px}
.modal .bd{padding:14px 18px;overflow:auto}.modal .ft{padding:12px 18px;border-top:1px solid var(--line);display:flex;gap:10px;justify-content:flex-end;align-items:center}
.x{background:none;border:0;font-size:20px;color:var(--mut);padding:0 6px}
.crumb{font:12px ui-monospace,monospace;color:var(--mut);word-break:break-all;margin:0 0 8px}
.dirs{height:300px;overflow:auto;border:1px solid var(--line);border-radius:6px}
.dir{display:flex;gap:8px;align-items:center;padding:5px 10px;border-bottom:1px solid #1d2530}.dir:last-child{border:0}
.dir:hover{background:#1c2430}.dir a{flex:1;cursor:pointer}.dir a:hover{color:var(--acc)}
.tag{font-size:11px;color:var(--ok);border:1px solid #2b5a47;border-radius:9px;padding:0 6px}
.sel{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}.sel span{background:#16365e;color:#9cc7ff;border-radius:5px;padding:2px 4px 2px 9px;font-size:12px}
.sel span b{cursor:pointer;padding:0 5px;color:#9cc7ff}
.opts{display:flex;gap:6px 14px;flex-wrap:wrap;margin-top:12px}.opts label{white-space:nowrap}
.sv{display:inline-flex;gap:5px}.sv span{min-width:34px;text-align:center;border-radius:5px;padding:1px 6px;font-size:12px;font-weight:600;border:1px solid transparent}
.sv .z{color:#5d6a7c;background:#171d25;border-color:#222c39;font-weight:400}
.sv .Critical{background:#5a1a1a;color:#ffb4ae}.sv .High{background:#573015;color:#ffc58a}.sv .Medium{background:#4f4614;color:#f1dc7a}
.sv .Low{background:#16365e;color:#9cc7ff}.sv .Info{background:#2a313c;color:#b4bfcf}
.sect{font-size:12px;color:var(--mut);margin:14px 0 6px}
</style></head><body>
<header><h1>seccheck</h1><span class="sub">проверки безопасности</span><button class="pri" id="newBtn">+ Проверить проекты</button></header>
<div class="tabs"><button class="tab on" data-tab="q">Очередь и активные<span class="n" id="qn" hidden></span></button><button class="tab" data-tab="r">Готовые отчёты</button></div>
<main>
  <div id="tq"></div>
  <div id="tr" hidden></div>
</main>

<div class="ov" id="ov"><div class="modal">
  <div class="hd"><b>Проверить проекты</b><button class="x" id="close">×</button></div>
  <div class="bd">
    <div class="crumb" id="crumb"></div>
    <div class="row" style="margin:0 0 8px"><button id="up">↑ наверх</button><button id="selAll">выбрать все</button><button id="selProj">только проекты</button></div>
    <div class="dirs" id="dirs"></div>
    <div class="sel" id="sel"></div>
    <div class="sect">Или укажите путь вручную</div>
    <div class="row" style="margin:0"><input type="text" id="manual" placeholder="/home/nikita/Services/..." style="flex:1;width:auto"><button id="addManual">Добавить</button></div>
    <div class="sect">Что проверять</div>
    <div class="opts" id="stepsBox"></div>
    <div class="opts"><label><input type="checkbox" id="quick"> быстрый режим (ClamAV пропускает node_modules, vendor)</label></div>
    <div class="err" id="msg"></div>
  </div>
  <div class="ft"><span class="mut" id="selInfo" style="flex:1"></span><button id="cancelM">Отмена</button><button class="pri" id="run" disabled>Запустить проверку</button></div>
</div></div>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ALL=[["stack","Stack"],["av","ClamAV"],["semgrep","Semgrep"],["sonar","SonarQube"],["trivy","Trivy"],["images","Docker images"]];
$("stepsBox").innerHTML=ALL.map(([k,l])=>`<label><input type="checkbox" data-s="${k}" checked> ${l}</label>`).join("");
async function api(p,body){const r=await fetch(p,body?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{});return r.json()}
/* ---- tabs ---- */
document.querySelectorAll(".tab").forEach(b=>b.onclick=()=>tab(b.dataset.tab));
function tab(t){document.querySelectorAll(".tab").forEach(b=>b.classList.toggle("on",b.dataset.tab===t));$("tq").hidden=t!=="q";$("tr").hidden=t!=="r";if(t==="r")hist();localStorage.tab=t}
/* ---- modal ---- */
let cur="",parent=null,dirs=[],sel=new Set();
async function ls(p){const d=await api("/api/ls?path="+encodeURIComponent(p||""));if(d.error){$("msg").textContent=d.error;if(p)ls("");return}
  $("msg").textContent="";cur=d.path;parent=d.parent;dirs=d.dirs;localStorage.last=cur;$("crumb").textContent=cur;$("up").disabled=!parent;renderDirs()}
function renderDirs(){$("dirs").innerHTML=dirs.length?dirs.map((d,i)=>`<div class="dir"><input type="checkbox" data-i="${i}" ${sel.has(d.path)?"checked":""}><a data-go="${i}">📁 ${esc(d.name)}</a>${d.project?'<span class="tag">проект</span>':""}</div>`).join(""):'<div class="dir mut">нет подпапок</div>';renderSel()}
function renderSel(){$("sel").innerHTML=[...sel].map(p=>`<span>${esc(p.split("/").pop())}<b data-del="${esc(p)}">×</b></span>`).join("");
  $("selInfo").textContent=sel.size?`Выбрано: ${sel.size}`:"Ничего не выбрано";$("run").disabled=!sel.size;$("run").textContent=sel.size?`Запустить проверку (${sel.size})`:"Запустить проверку"}
$("dirs").onclick=e=>{const g=e.target.dataset.go;if(g!==undefined)ls(dirs[g].path)};
$("dirs").onchange=e=>{const i=e.target.dataset.i;if(i===undefined)return;const p=dirs[i].path;e.target.checked?sel.add(p):sel.delete(p);renderSel()};
$("sel").onclick=e=>{if(e.target.dataset.del){sel.delete(e.target.dataset.del);renderDirs()}};
$("up").onclick=()=>parent&&ls(parent);
$("selAll").onclick=()=>{dirs.forEach(d=>sel.add(d.path));renderDirs()};
$("selProj").onclick=()=>{dirs.filter(d=>d.project).forEach(d=>sel.add(d.path));renderDirs()};
$("addManual").onclick=()=>{const v=$("manual").value.trim();if(v){sel.add(v.replace(/\/+$/,""));$("manual").value="";renderSel()}};
$("manual").onkeydown=e=>{if(e.key==="Enter")$("addManual").click()};
function openM(){$("ov").classList.add("on");$("msg").textContent="";renderSel();ls(localStorage.last||"")}
function closeM(){$("ov").classList.remove("on")}
$("newBtn").onclick=openM;$("close").onclick=closeM;$("cancelM").onclick=closeM;
$("ov").onmousedown=e=>{if(e.target===$("ov"))closeM()};document.onkeydown=e=>{if(e.key==="Escape")closeM()};
$("run").onclick=async()=>{const only=[...document.querySelectorAll("[data-s]")].filter(x=>x.checked).map(x=>x.dataset.s);
  if(!only.length){$("msg").textContent="Выберите хотя бы один шаг";return}
  const r=await api("/api/add",{paths:[...sel],quick:$("quick").checked,only});
  if(r.skipped&&r.skipped.length){$("msg").textContent=r.skipped.map(s=>s.path+": "+s.why).join("\n");sel=new Set(r.skipped.map(s=>s.path));renderSel()}
  else{sel.clear();closeM()}
  tab("q");poll()};
/* ---- queue ---- */
const fmt=s=>{s=Math.round(s);const m=Math.floor(s/60);return m?m+" мин "+s%60+" с":s+" с"};
const dt=t=>t?new Date(t*1000).toLocaleString("ru",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"}):"";
const ST={queued:"в очереди",running:"идёт",report:"делаю PDF",done:"готово",error:"ошибка",cancelling:"останавливаю…",cancelled:"отменено"};
const openL=new Set(),logs={};
function jobHtml(j){const live=j.status==="running"||j.status==="report",pos=j.steps.findIndex(s=>s.id===j.step);
  const chips=j.steps.map((s,i)=>`<span class="chip ${j.status==="done"?"ok":i===pos?"on":i<pos?"ok":""}">${s.label}</span>`).join("");
  const rc=j.status==="done"?(j.rc===1?" · есть находки":" · чисто"):"";
  const times=`<span>добавлено ${dt(j.added)}</span>${j.started?`<span>старт ${dt(j.started)}</span>`:""}${j.finished?`<span>завершено ${dt(j.finished)}</span>`:""}${j.started?`<span>${fmt((j.finished||Date.now()/1000)-j.started)}</span>`:""}`;
  const pdf=j.pdf?`<a class="btn pdf" target="_blank" href="/file?path=${encodeURIComponent(j.pdf)}">PDF отчёт</a>`:"";
  const act=(live||j.status==="queued")?`<button data-cancel="${j.id}">отменить</button>`:(j.status==="cancelling"?"":`<button data-rm="${j.id}">убрать</button>`);
  return `<div class="job ${j.status}"><div class="top"><span class="name">${esc(j.name)}</span><span class="badge s-${j.status}">${ST[j.status]||j.status}${rc}</span><span style="flex:1"></span><span class="mut">${j.label?esc(j.label)+" · ":""}${j.progress}%</span></div>
  <div class="path">${esc(j.path)}${j.quick?" · quick":""}</div><div class="times">${times}</div>
  <div class="bar ${live?"live":""}"><i style="width:${j.progress}%"></i></div><div class="chips">${chips}</div>
  ${j.note?`<div class="err">${esc(j.note)}</div>`:""}
  <div class="row">${pdf}<button data-log="${j.id}">${openL.has(j.id)?"скрыть лог":"лог"}</button>${j.summary?`<button data-sum="${j.id}">${openL.has("s"+j.id)?"скрыть итоги":"итоги"}</button>`:""}${act}</div>
  ${openL.has(j.id)?`<pre id="log${j.id}">${esc(logs[j.id]||"…")}</pre>`:""}${openL.has("s"+j.id)?`<pre>${esc(j.summary)}</pre>`:""}</div>`}
function renderJobs(js){
  const act=js.filter(j=>["queued","running","report","cancelling"].includes(j.status)).sort((a,b)=>(a.status==="queued")-(b.status==="queued")||a.added-b.added);
  const fin=js.filter(j=>!act.includes(j)).sort((a,b)=>(b.finished||0)-(a.finished||0));
  $("qn").hidden=!act.length;$("qn").textContent=act.length;
  $("tq").innerHTML=(act.length?`<h2>Активные и в очереди</h2>`+act.map(jobHtml).join(""):"")+
    (fin.length?`<div class="row" style="margin:22px 0 10px"><h2 style="margin:0;flex:1">Завершённые</h2><button id="clear">очистить</button></div>`+fin.map(jobHtml).join(""):"")+
    (!js.length?'<div class="empty">Очередь пуста.<br>Нажмите «Проверить проекты», чтобы выбрать папки и запустить проверку.</div>':"")}
$("tq").onclick=async e=>{const t=e.target.dataset;
  if(e.target.id==="clear"){await api("/api/clear",{});poll.k=null;return poll()}
  if(t.cancel)await api("/api/cancel",{id:t.cancel});if(t.rm)await api("/api/remove",{id:t.rm});
  if(t.log)openL.has(t.log)?openL.delete(t.log):openL.add(t.log);
  if(t.sum){const k="s"+t.sum;openL.has(k)?openL.delete(k):openL.add(k)}
  if(t.cancel||t.rm||t.log||t.sum){poll.k=null;poll()}};
async function poll(){try{const s=await api("/api/state");
  for(const j of s.jobs)if(openL.has(j.id)){const l=await api("/api/log?id="+j.id);const el=$("log"+j.id);const stick=!el||el.scrollTop+el.clientHeight>=el.scrollHeight-20;logs[j.id]=l.log;if(el){el.textContent=l.log;if(stick)el.scrollTop=el.scrollHeight}}
  const key=JSON.stringify(s.jobs)+[...openL];if(key!==poll.k){poll.k=key;renderJobs(s.jobs);for(const id of openL){const el=$("log"+id);if(el)el.scrollTop=el.scrollHeight}}
  if(poll.fin!==s.jobs.filter(j=>j.status==="done").length){poll.fin=s.jobs.filter(j=>j.status==="done").length;if(!$("tr").hidden)hist()}
  }catch(e){}}
/* ---- reports: one row per project, latest report only ---- */
const SEVN={Critical:"Critical",High:"High",Medium:"Medium",Low:"Low",Info:"Info"};
function sevHtml(v){if(!v)return'<span class="mut">нет данных</span>';
  return`<span class="sv">${Object.keys(SEVN).map(k=>`<span class="${v[k]?k:"z"}" title="${k}">${v[k]}</span>`).join("")}</span>`}
async function hist(){const h=await api("/api/history");
  $("tr").innerHTML=h.length?`<input type="text" id="flt" placeholder="Поиск проекта…" style="margin-bottom:12px"><table><tr><th>Проект</th><th>Последняя проверка</th><th title="Активные находки в DefectDojo">Критично / Высокая / Средняя / Низкая / Инфо</th><th></th></tr>${h.map(f=>`<tr data-n="${esc(f.project.toLowerCase())}"><td><b>${esc(f.project)}</b></td><td>${dt(f.mtime)}</td><td>${sevHtml(f.sev)}</td><td class="act">${f.pdf?`<a class="btn pdf" target="_blank" href="/file?path=${encodeURIComponent(f.pdf)}">PDF</a>`:""}</td></tr>`).join("")}</table>`:'<div class="empty">Отчётов пока нет.</div>';
  const f=$("flt");if(f)f.oninput=()=>document.querySelectorAll("#tr tr[data-n]").forEach(r=>r.hidden=!r.dataset.n.includes(f.value.toLowerCase()))}
tab(localStorage.tab||"q");poll();setInterval(poll,1500);
</script></body></html>"""


def main():
    UI_DIR.mkdir(parents=True, exist_ok=True)
    load()
    threading.Thread(target=worker, daemon=True).start()
    wake.set()
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))   # "seccheck down"
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"seccheck ui: http://{UI_NAME} or http://127.0.0.1:{PORT}  (folders under {ROOT}; Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        with lock:   # stop the running check together with the UI
            for p in procs.values():
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass


if __name__ == "__main__":
    main()
