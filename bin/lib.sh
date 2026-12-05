# shellcheck shell=bash
# Shared helpers for seccheck and avscan. Source it after setting STACK_DIR:
#   . "$STACK_DIR/bin/lib.sh"
# Works on Linux, macOS and Windows (WSL2). Uses python3 instead of GNU-only tools.

# absolute path with symlinks resolved (portable replacement for `readlink -f`)
abspath() { python3 -I -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"; }

is_wsl() { grep -qi microsoft /proc/version 2>/dev/null; }

# open a URL in the default browser
open_url() {
  if is_wsl; then
    if command -v wslview >/dev/null; then wslview "$1"; else explorer.exe "$1"; fi
  elif [ "$(uname -s)" = Darwin ]; then open "$1"
  elif command -v xdg-open >/dev/null; then xdg-open "$1"
  else echo "Open in your browser: $1"; return 0
  fi >/dev/null 2>&1 &
}

# create / complete the stack's .env. Secrets are generated once and never change.
ensure_env() {
  local env="$STACK_DIR/.env" old_home
  touch "$env"; chmod 600 "$env"
  _env_add() { grep -q "^$1=" "$env" || echo "$1=$2" >> "$env"; }
  # folder that ClamAV can see (read-only). Older installs called it HOST_HOME.
  old_home="$(grep -m1 '^HOST_HOME=' "$env" | cut -d= -f2-)"
  _env_add SCAN_ROOT "${old_home:-$HOME}"
  _env_add HOST_UID "$(id -u)"
  _env_add HOST_GID "$(id -g)"
  _env_add SONAR_DB_PASSWORD "$(openssl rand -hex 24)"
  # DefectDojo: pulled straight from Docker Hub, not registry.defectdojo.com (it logs client IPs)
  _env_add DD_IMAGE_REGISTRY "docker.io"
  _env_add DD_VERSION "3.5.400"
  _env_add DD_SECRET_KEY "$(openssl rand -hex 32)"
  _env_add DD_CREDENTIAL_AES_256_KEY "$(openssl rand -hex 16)"
  _env_add DD_DATABASE_PASSWORD "$(openssl rand -hex 24)"
  _env_add DD_ADMIN_PASSWORD "Dd-$(openssl rand -hex 12)-A1!"
  unset -f _env_add
}

# read a value from .env
env_get() { grep -m1 "^$1=" "$STACK_DIR/.env" 2>/dev/null | cut -d= -f2-; }
