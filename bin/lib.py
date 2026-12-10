"""File-system helpers for avscan/seccheck (portable: Linux, macOS, WSL).

  python3 -I lib.py chunk   TARGET THREADS WORKDIR QUICK(0|1)  -> writes WORKDIR/chunk.N, prints file count
  python3 -I lib.py bundles TARGET                             -> prints build outputs and placeholder index.html stubs to exclude
"""
import heapq
import json
import os
import sys

QUICK_SKIP = {"node_modules", "vendor", ".git", ".cache", ".direnv"}


def chunk(target, threads, work, quick):
    """Split files into `threads` lists of roughly equal total size (largest first)."""
    files = []
    if os.path.isfile(target):
        files.append((os.path.getsize(target), target))
    else:
        for root, dirs, names in os.walk(target):
            if quick:
                dirs[:] = [d for d in dirs if d not in QUICK_SKIP]
            for name in names:
                path = os.path.join(root, name)
                try:
                    if os.path.isfile(path) and not os.path.islink(path):
                        files.append((os.path.getsize(path), path))
                except OSError:
                    pass
    files.sort(reverse=True)
    k = min(max(1, threads), len(files))
    heap = [(0, i) for i in range(k)]
    outs = [open(os.path.join(work, "chunk.%d" % i), "w") for i in range(k)]
    for size, path in files:
        load, i = heapq.heappop(heap)
        outs[i].write(path + "\n")
        heapq.heappush(heap, (load + size, i))
    for out in outs:
        out.close()
    print(len(files))


def bundles(target):
    """Built/minified output that is not source code: Laravel Mix manifest entries and big .js/.mjs/.css."""
    manifest = os.path.join(target, "public", "mix-manifest.json")
    if os.path.isfile(manifest):
        try:
            with open(manifest) as fh:
                for key in json.load(fh):
                    print("public/" + key.split("?")[0].lstrip("/"))
        except (OSError, ValueError):
            pass
    skip = {"node_modules", "vendor", ".git", ".cache"}
    for root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in skip]
        for name in names:
            if name in ("index.html", "index.htm"):
                path = os.path.join(root, name)
                try:
                    if os.path.getsize(path) < 200:
                        with open(path, errors="replace") as fh:
                            body = fh.read().lower()
                        if "<script" not in body and "<a " not in body:
                            print(os.path.relpath(path, target))   # stub against directory listing
                except OSError:
                    pass
                continue
            if name.endswith((".js", ".mjs", ".css")):
                path = os.path.join(root, name)
                try:
                    if os.path.getsize(path) > 1024 * 1024:
                        print(os.path.relpath(path, target))
                except OSError:
                    pass


def prodimages(target):
    """Production images of a project, from its production compose file (SECCHECK_PROD_COMPOSE or the usual
    names). Prints tab-separated lines: build<TAB>image<TAB>context<TAB>dockerfile<TAB>target for images the
    project builds, pull<TAB>image for the others. ${VAR:-default} takes the default; the file is read as YAML
    and never interpolated, so secrets from .env.production are not needed. Exit 3: no production compose file."""
    import re
    try:
        import yaml
    except ImportError:
        sys.exit("PyYAML is not installed")
    names = [os.environ["SECCHECK_PROD_COMPOSE"]] if os.environ.get("SECCHECK_PROD_COMPOSE") else [
        "docker-compose.prod.yml", "docker-compose.prod.yaml", "docker-compose.production.yml",
        "compose.prod.yml", "compose.prod.yaml", "compose.production.yml"]
    path = next((os.path.join(target, n) for n in names if os.path.isfile(os.path.join(target, n))), None)
    if not path:
        sys.exit(3)
    with open(path) as fh:
        doc = yaml.safe_load(fh) or {}

    def sub(v):
        v = re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}", r"\1", str(v))
        return None if "$" in v else v
    seen = set()
    for svc in (doc.get("services") or {}).values():
        img = sub(svc["image"]) if svc.get("image") else None
        b = svc.get("build")
        if b is not None:
            b = {"context": b} if isinstance(b, str) else b
            ctx = os.path.normpath(os.path.join(target, b.get("context", ".")))
            line = ("build", img or "", ctx, os.path.join(ctx, b.get("dockerfile", "Dockerfile")), b.get("target", ""))
        elif img:
            line = ("pull", img)
        else:
            continue
        if line not in seen:
            seen.add(line)
            print("\t".join(line))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "prodimages":
        prodimages(sys.argv[2])
    elif cmd == "chunk":
        chunk(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5] == "1")
    elif cmd == "bundles":
        bundles(sys.argv[2])
    else:
        sys.exit(__doc__)
