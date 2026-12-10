#!/usr/bin/env python3
"""Native folder dialog of the desktop (used by bin/ui.py). Prints a JSON list of chosen folders.

Order: xdg-desktop-portal FileChooser (KDE, GNOME, Flatpak desktops; needs python-gobject), then kdialog, then zenity.
Usage: pickdir.py [start-folder]   Exit code 3: no way to show a dialog, 4: cancelled.
"""
import json, os, shutil, subprocess, sys
from urllib.parse import unquote, urlparse

start = sys.argv[1] if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]) else os.path.expanduser("~")


def portal():
    import gi
    gi.require_version("Gio", "2.0")
    from gi.repository import Gio, GLib
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    token = "seccheck%d" % os.getpid()
    sender = bus.get_unique_name().lstrip(":").replace(".", "_")
    req = f"/org/freedesktop/portal/desktop/request/{sender}/{token}"
    loop, out = GLib.MainLoop(), {}

    def on_response(_c, _s, _p, _i, _sig, params):
        out["code"], out["res"] = params[0], params[1]
        loop.quit()

    bus.signal_subscribe("org.freedesktop.portal.Desktop", "org.freedesktop.portal.Request", "Response", req,
                         None, Gio.DBusSignalFlags.NONE, on_response)
    opts = {"handle_token": GLib.Variant("s", token), "directory": GLib.Variant("b", True),
            "multiple": GLib.Variant("b", True), "current_folder": GLib.Variant("ay", start.encode() + b"\0")}
    bus.call_sync("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                  "org.freedesktop.portal.FileChooser", "OpenFile",
                  GLib.Variant("(ssa{sv})", ("", "Выберите папки проектов", opts)), None, Gio.DBusCallFlags.NONE, -1)
    GLib.timeout_add_seconds(900, loop.quit)
    loop.run()
    if out.get("code") != 0:
        return []
    return [unquote(urlparse(u).path) for u in out["res"].get("uris", [])]


def cli():
    if shutil.which("kdialog"):
        r = subprocess.run(["kdialog", "--getexistingdirectory", start], capture_output=True, text=True)
        return [r.stdout.strip()] if r.returncode == 0 and r.stdout.strip() else []
    if shutil.which("zenity"):
        r = subprocess.run(["zenity", "--file-selection", "--directory", "--multiple", "--separator=\n",
                            "--filename=" + start + "/"], capture_output=True, text=True)
        return [p for p in r.stdout.splitlines() if p] if r.returncode == 0 else []
    raise RuntimeError("no dialog available")


try:
    try:
        paths = portal()
    except Exception as e:   # no portal / no python-gobject: try the command-line dialogs
        print("portal: %s" % e, file=sys.stderr)
        paths = cli()
except Exception as e:
    print(e, file=sys.stderr); sys.exit(3)
if not paths:
    sys.exit(4)
print(json.dumps(paths, ensure_ascii=False))
