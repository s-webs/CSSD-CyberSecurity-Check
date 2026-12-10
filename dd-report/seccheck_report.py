"""Template tags for the seccheck product report (dd-report/product_pdf_report.html).

Mounted read-only into the DefectDojo container as dojo/templatetags/seccheck_report.py.
Everything the report needs is computed here from DefectDojo's own data:
statistics, scan runs (from the import history), per-finding history and the
technology stack. Logos are inlined as data URIs so a saved report is self-contained.
"""
import base64
import json
import mimetypes
import os
from collections import Counter, OrderedDict, defaultdict
from datetime import timedelta

from django import template
from django.utils import timezone
from django.utils.safestring import mark_safe

register = template.Library()

ASSETS = os.environ.get("SECCHECK_REPORT_ASSETS", "/app/dojo/seccheck_report_assets")
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_RU = {"Critical": "Критический", "High": "Высокий", "Medium": "Средний", "Low": "Низкий", "Info": "Инфо"}
RUN_GAP = timedelta(minutes=3)  # imports closer than this belong to one seccheck run


def _load_tools():
    try:
        with open(os.path.join(ASSETS, "tools.json"), encoding="utf-8") as fh:
            return json.load(fh)
    except OSError:
        return {"tools": [], "scan_types": {}}


@register.simple_tag
def seccheck_logo(name):
    """data: URI of assets/<name>.svg|png, or an empty string."""
    for ext in ("svg", "png"):
        path = os.path.join(ASSETS, "%s.%s" % (name, ext))
        if os.path.exists(path):
            mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
            with open(path, "rb") as fh:
                return "data:%s;base64,%s" % (mime, base64.b64encode(fh.read()).decode())
    return ""


def _status(f):
    if f.false_p:
        return "fp", "Ложное срабатывание"
    if f.risk_accepted:
        return "accepted", "Риск принят"
    if f.is_mitigated or not f.active:
        return "closed", "Устранено"
    return "open", "Открыто"


def _chart(runs):
    """Small inline SVG: open findings after every scan run."""
    if not runs:
        return ""
    w, h, pl, pr, pt, pb = 640, 190, 44, 12, 14, 38
    top = max(max(r["open_after"] for r in runs), 1)
    step = 10 ** max(len(str(top)) - 1, 0)
    top = ((top + step - 1) // step) * step
    n = len(runs)
    bw = (w - pl - pr) / n
    out = ['<svg viewBox="0 0 %d %d" class="chart" role="img" aria-label="Открытые находки после каждого запуска">' % (w, h)]
    for i in range(5):
        v = top * i / 4
        y = pt + (h - pt - pb) * (1 - i / 4)
        out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" class="grid"/>' % (pl, w - pr, y, y))
        out.append('<text x="%d" y="%.1f" class="ax" text-anchor="end">%d</text>' % (pl - 6, y + 3, v))
    for i, r in enumerate(runs):
        x = pl + i * bw
        bh = (h - pt - pb) * r["open_after"] / top
        y = h - pb - bh
        cls = "bar-zero" if r["open_after"] == 0 else "bar"
        if r["open_after"] == 0:
            out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="2" class="%s"/>' % (x + bw * .18, h - pb - 2, bw * .64, cls))
        else:
            out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2" class="%s"/>' % (x + bw * .18, y, bw * .64, bh, cls))
            out.append('<text x="%.1f" y="%.1f" class="val" text-anchor="middle">%d</text>' % (x + bw / 2, y - 4, r["open_after"]))
        out.append('<text x="%.1f" y="%d" class="ax" text-anchor="middle">%s</text>' % (x + bw / 2, h - pb + 14, r["start"].strftime("%d.%m")))
        out.append('<text x="%.1f" y="%d" class="ax" text-anchor="middle">%s</text>' % (x + bw / 2, h - pb + 26, r["start"].strftime("%H:%M")))
    out.append("</svg>")
    return mark_safe("".join(out))


@register.simple_tag
def seccheck_report(product, findings):
    from dojo import __version__ as dojo_version
    from dojo.models import Test_Import, Test_Import_Finding_Action

    cfg = _load_tools()
    scan_types = cfg.get("scan_types", {})
    findings = list(findings)
    ids = [f.id for f in findings]

    # --- scan runs from the import history of the whole product -------------
    imports = list(Test_Import.objects.filter(test__engagement__product=product)
                   .select_related("test__test_type").order_by("created"))
    counts = defaultdict(Counter)
    for ti_id, action in Test_Import_Finding_Action.objects.filter(
            test_import__in=imports).values_list("test_import_id", "action"):
        counts[ti_id][action] += 1
    runs, open_now = [], 0
    for ti in imports:
        c = counts[ti.id]
        tool = scan_types.get(ti.test.test_type.name, {}).get("tool", ti.test.test_type.name)
        if not runs or ti.created - runs[-1]["end"] > RUN_GAP:
            runs.append({"start": timezone.localtime(ti.created), "end": ti.created, "tools": [],
                         "new": 0, "closed": 0, "reopened": 0, "open_after": 0})
        r = runs[-1]
        r["end"] = ti.created
        if tool not in r["tools"]:
            r["tools"].append(tool)
        r["new"] += c["N"]
        r["closed"] += c["C"]
        r["reopened"] += c["R"]
        open_now += c["N"] + c["R"] - c["C"]
        r["open_after"] = max(open_now, 0)

    # --- per-finding history ---------------------------------------------------
    words = {"N": ("found", "выявлена"), "C": ("closed", "устранена"), "R": ("reopened", "выявлена повторно")}
    history = defaultdict(list)
    for fid, action, created in (Test_Import_Finding_Action.objects
                                 .filter(finding_id__in=ids, action__in=words.keys())
                                 .values_list("finding_id", "action", "created").order_by("created")):
        cls, text = words[action]
        history[fid].append({"cls": cls, "text": text, "when": timezone.localtime(created)})

    # --- findings grouped by tool ----------------------------------------------
    groups = OrderedDict()
    order = [t["scan_type"] for t in cfg.get("tools", []) if t.get("scan_type")]
    by_sev = Counter()
    status_count = Counter()
    for f in sorted(findings, key=lambda f: (order.index(f.test.test_type.name) if f.test.test_type.name in order else 99,
                                             SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9,
                                             f.title)):
        st = scan_types.get(f.test.test_type.name, {})
        key = st.get("tool", f.test.test_type.name)
        g = groups.setdefault(key, {"tool": key, "section": st.get("section", key), "logo": st.get("logo", ""),
                                    "items": [], "sev": Counter(), "open": 0})
        status_cls, status_text = _status(f)
        status_count[status_cls] += 1
        by_sev[f.severity] += 1
        g["sev"][f.severity] += 1
        if status_cls == "open":
            g["open"] += 1
        where = f.file_path or ""
        for prefix in (product.name + ":", str(getattr(f.test.engagement.product, "name", "")) + ":"):
            if where.startswith(prefix):  # SonarQube prefixes paths with its project key
                where = where[len(prefix):]
        if where and f.line:
            where = "%s:%s" % (where, f.line)
        if f.component_name:
            where = ("%s %s" % (f.component_name, f.component_version or "")).strip() + ((" · " + where) if where else "")
        g["items"].append({
            "f": f, "sev_ru": SEVERITY_RU.get(f.severity, f.severity), "where": where,
            "status_cls": status_cls, "status": status_text,
            "found": f.date, "closed": timezone.localtime(f.mitigated) if f.mitigated else None,
            "history": history.get(f.id, []),
        })
    ran = {ti.test.test_type.name for ti in imports}
    for name in order:
        st = scan_types.get(name)
        if name in ran and st and st.get("tool") not in groups:
            groups[st["tool"]] = {"tool": st["tool"], "section": st.get("section", st["tool"]), "logo": st.get("logo", ""),
                                  "items": [], "sev": Counter(), "open": 0}
    groups = OrderedDict(sorted(groups.items(), key=lambda kv: next(
        (i for i, n in enumerate(order) if scan_types.get(n, {}).get("tool") == kv[0]), 99)))
    for g in groups.values():
        g["sev_list"] = [(s, SEVERITY_RU[s], g["sev"][s]) for s in SEVERITIES]
        g["total"] = len(g["items"])

    dates = [r["start"] for r in runs]
    return {
        "dojo_version": dojo_version,
        "tools": cfg.get("tools", []),
        "runs": runs,
        "chart": _chart(runs),
        "groups": list(groups.values()),
        "total": len(findings),
        "closed": status_count["closed"],
        "open": status_count["open"],
        "accepted": status_count["accepted"] + status_count["fp"],
        "by_sev": [(s, SEVERITY_RU[s], by_sev[s]) for s in SEVERITIES],
        "first_scan": dates[0] if dates else None,
        "last_scan": dates[-1] if dates else None,
        "stack": list(product.app_analysis_set.all().order_by("id")),
        "meta": [(m.name.replace("Stack: ", ""), _ru_date(m.value)) for m in product.product_meta.all().order_by("name")],
        "now": timezone.localtime(),
    }


def _ru_date(value):
    """'2026-12-05' -> '05.12.2026'; anything else unchanged."""
    v = (value or "").strip()
    if len(v) == 10 and v[4] == v[7] == "-" and v.replace("-", "").isdigit():
        return "%s.%s.%s" % (v[8:], v[5:7], v[:4])
    return value


@register.filter
def seccheck_split_version(value):
    """'8.4.28 (support until 2028-12-31)' -> ('8.4.28', '31.12.2028')."""
    value = value or ""
    if "(support until " in value:
        ver, _, rest = value.partition(" (support until ")
        y, m, d = rest.rstrip(")").split("-")
        return ver, "%s.%s.%s" % (d, m, y)
    return value, ""


@register.filter
def seccheck_index(seq, i):
    return seq[i]
