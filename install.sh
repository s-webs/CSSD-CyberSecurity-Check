#!/usr/bin/env bash
# CSSD-CyberSecurity-Check installer (Linux and Windows WSL2).
# Checks requirements, links the seccheck/avscan commands into ~/.local/bin and generates .env with secrets.
#
#   ./install.sh                 install
#   ./install.sh --add-to-path   also add ~/.local/bin to PATH in your shell profile, if it is missing
#   ./install.sh --up            install and start the whole stack (options can be combined)
set -euo pipefail

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BIN_DIR="$HOME/.local/bin"
ADD_PATH=0; UP=0
for a in "$@"; do
  case "$a" in
    --add-to-path) ADD_PATH=1 ;;
    --up) UP=1 ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $a (see ./install.sh --help)"; exit 2 ;;
  esac
done

ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✗\033[0m %s\n' "$*"; FAILED=1; }
FAILED=0

echo "Checking requirements:"
if [ "$(uname -s)" != Linux ]; then
  fail "only Linux and Windows (WSL2) are supported, this is $(uname -s)"
elif grep -qi microsoft /proc/version 2>/dev/null; then
  ok "Windows WSL2 ($(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}"))"
  case "$STACK_DIR" in /mnt/*) warn "the stack is on a Windows drive ($STACK_DIR); clone it into the WSL home (~/) for speed";; esac
else
  ok "Linux ($(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}"))"
fi
for c in docker curl openssl python3; do
  command -v "$c" >/dev/null && ok "$c" || fail "$c not found"
done
if command -v docker >/dev/null; then
  if docker compose version >/dev/null 2>&1; then ok "docker compose $(docker compose version --short)"
  else fail "docker compose v2 is required"; fi
  if docker info >/dev/null 2>&1; then
    mem=$(docker info --format '{{.MemTotal}}'); mib=$((mem / 1024 / 1024)); gb=$(( (mib + 512) / 1024 ))
    if [ "$mib" -ge 7500 ]; then ok "Docker memory: ${gb} GB (8 GB minimum, 12 GB recommended)"
    else warn "Docker has ${gb} GB of memory, at least 8 GB is needed (SonarQube + DefectDojo + ClamAV)"; fi
    mmc=$(docker run --rm alpine sysctl -n vm.max_map_count 2>/dev/null || echo 0)
    if [ "$mmc" -ge 262144 ]; then ok "vm.max_map_count=$mmc"
    else warn "vm.max_map_count=$mmc, SonarQube needs ≥ 262144 (see README → Requirements)"; fi
  else
    fail "Docker is not running (or your user cannot access it: see README)"
  fi
fi
[ "$FAILED" = 0 ] || { echo; echo "Fix the problems above and run ./install.sh again."; exit 1; }

echo; echo "Installing:"
mkdir -p "$BIN_DIR" "$STACK_DIR/clamav"
chmod +x "$STACK_DIR/bin/seccheck" "$STACK_DIR/bin/avscan"
for c in seccheck avscan; do
  if [ -e "$BIN_DIR/$c" ] && [ ! -L "$BIN_DIR/$c" ]; then
    warn "$BIN_DIR/$c exists and is not a link, skipped"
  else
    ln -sfn "$STACK_DIR/bin/$c" "$BIN_DIR/$c"; ok "$BIN_DIR/$c → $STACK_DIR/bin/$c"
  fi
done
STACK_DIR="$STACK_DIR" bash -c '. "$STACK_DIR/bin/lib.sh"; ensure_env'
ok ".env created (secrets generated locally; it is git-ignored)"

case ":$PATH:" in
  *":$BIN_DIR:"*) ok "$BIN_DIR is in PATH" ;;
  *)
    case "${SHELL:-}" in */zsh) rc="$HOME/.zshrc" ;; */fish) rc="" ;; *) rc="$HOME/.bashrc" ;; esac
    line='export PATH="$HOME/.local/bin:$PATH"'
    if [ "$ADD_PATH" = 1 ] && [ -n "$rc" ]; then
      grep -qsF "$line" "$rc" || printf '\n# CSSD-CyberSecurity-Check\n%s\n' "$line" >> "$rc"
      ok "added $BIN_DIR to PATH in $rc — open a new terminal or run: source $rc"
    else
      warn "$BIN_DIR is not in PATH. Run ./install.sh --add-to-path, or add this line to ${rc:-your shell profile}:"
      echo "      $line"
    fi ;;
esac

if [ "$UP" = 1 ]; then
  echo; "$STACK_DIR/bin/seccheck" up
  echo; "$STACK_DIR/bin/seccheck" creds
else
  echo; echo "Done. Next: seccheck up (the first start downloads ~4 GB of images), then seccheck creds."
fi
