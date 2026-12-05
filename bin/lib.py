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


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "chunk":
        chunk(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5] == "1")
    elif cmd == "bundles":
        bundles(sys.argv[2])
    else:
        sys.exit(__doc__)
