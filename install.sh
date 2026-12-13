#!/usr/bin/env bash
set -euo pipefail

REPO="${MOLAB_COMPLIANCE_REPO:-PEEXR/molab-compliance}"
REF="${MOLAB_COMPLIANCE_REF:-main}"
INSTALL_HOME="${MOLAB_COMPLIANCE_HOME:-$HOME/.molab-compliance}"
PLUGIN="molab-compliance"

mode=copy
with_plugin=1
with_deps=1
no_claude=0
targets=()

say() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  cat <<EOF
Install the molab-compliance skill and Claude Code plugin.

usage: install.sh [options]
  --no-plugin     skip the Claude Code plugin (skill copies only)
  --no-deps       never install missing dependencies, just report them
  --no-claude     do not copy the skill into ~/.claude/skills
  --link          symlink skill copies instead of copying
  --target DIR    install the skill into DIR (repeatable; replaces defaults)
  --ref REF       branch, tag or commit to download (default: main)

environment: MOLAB_COMPLIANCE_REPO, MOLAB_COMPLIANCE_REF, MOLAB_COMPLIANCE_HOME
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-plugin) with_plugin=0 ;;
    --no-deps) with_deps=0 ;;
    --no-claude) no_claude=1 ;;
    --link) mode=link ;;
    --target) [ $# -ge 2 ] || die "--target needs a directory"; targets+=("$2"); shift ;;
    --ref) [ $# -ge 2 ] || die "--ref needs a value"; REF="$2"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
  shift
done

os_kind() {
  case "$(uname -s)" in
    Darwin) echo mac ;;
    Linux) echo linux ;;
    MINGW*|MSYS*|CYGWIN*) echo windows ;;
    *) echo other ;;
  esac
}

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif have sudo; then
    sudo "$@"
  else
    die "root privileges needed to run: $*"
  fi
}

find_python() {
  local c
  for c in python3 python py python3.13 python3.12 python3.11 python3.10; do
    if have "$c" && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 10))' </dev/null >/dev/null 2>&1; then
      echo "$c"
      return 0
    fi
  done
  return 1
}

install_packages() {
  local want_py="$1" want_git="$2" os pkgs=()
  os="$(os_kind)"
  say "Installing missing dependencies:$([ "$want_py" = 1 ] && echo ' python>=3.10')$([ "$want_git" = 1 ] && echo ' git')"
  case "$os" in
    mac)
      have brew || die "Homebrew is required to install dependencies on macOS: https://brew.sh"
      [ "$want_py" = 1 ] && pkgs+=(python@3.12)
      [ "$want_git" = 1 ] && pkgs+=(git)
      brew install "${pkgs[@]}"
      ;;
    linux)
      [ "$want_py" = 1 ] && pkgs+=(python3)
      [ "$want_git" = 1 ] && pkgs+=(git)
      if have apt-get; then
        as_root apt-get update -y
        as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
      elif have dnf; then
        as_root dnf install -y "${pkgs[@]}"
      elif have yum; then
        as_root yum install -y "${pkgs[@]}"
      elif have pacman; then
        [ "$want_py" = 1 ] && pkgs=("${pkgs[@]/python3/python}")
        as_root pacman -Sy --noconfirm "${pkgs[@]}"
      elif have zypper; then
        as_root zypper --non-interactive install "${pkgs[@]}"
      elif have apk; then
        as_root apk add --no-cache "${pkgs[@]}"
      else
        die "no supported package manager found; install ${pkgs[*]} manually"
      fi
      ;;
    windows)
      if have winget; then
        if [ "$want_py" = 1 ]; then
          winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements || true
        fi
        if [ "$want_git" = 1 ]; then
          winget install -e --id Git.Git --silent --accept-package-agreements --accept-source-agreements || true
        fi
      elif have scoop; then
        [ "$want_py" = 1 ] && pkgs+=(python)
        [ "$want_git" = 1 ] && pkgs+=(git)
        scoop install "${pkgs[@]}"
      else
        die "winget or scoop is required; or run install.ps1 from PowerShell"
      fi
      ;;
    *)
      die "unsupported OS $(uname -s); install Python 3.10+ manually"
      ;;
  esac
}

ensure_deps() {
  local need_git="$1" want_py=0 want_git=0
  PY="$(find_python || true)"
  [ -n "$PY" ] || want_py=1
  if [ "$need_git" = 1 ] && ! have git; then want_git=1; fi
  if [ "$want_py" = 0 ] && [ "$want_git" = 0 ]; then
    say "Dependencies OK (python: $PY)"
    return
  fi
  if [ "$with_deps" = 0 ]; then
    [ "$want_py" = 1 ] && die "Python 3.10+ not found (re-run without --no-deps to install it)"
    warn "git not found; the Claude Code plugin needs it to fetch from GitHub"
    return
  fi
  install_packages "$want_py" "$want_git"
  hash -r
  PY="$(find_python || true)"
  [ -n "$PY" ] || die "Python 3.10+ still not found on PATH; open a new terminal and re-run (or install it from https://www.python.org/downloads/)"
  if [ "$want_git" = 1 ] && ! have git; then
    warn "git installed but not on PATH yet; open a new terminal before using the plugin"
  fi
  say "Dependencies OK (python: $PY)"
}

download() {
  if have curl; then
    curl -fsSL "$1" -o "$2"
  elif have wget; then
    wget -qO "$2" "$1"
  else
    die "curl or wget is required to download $1"
  fi
}

fetch_source() {
  local tmp extracted
  if [ -e "$INSTALL_HOME" ] && [ ! -f "$INSTALL_HOME/skills/$PLUGIN/SKILL.md" ]; then
    die "$INSTALL_HOME exists and is not a molab-compliance install; set MOLAB_COMPLIANCE_HOME elsewhere"
  fi
  say "Downloading $REPO@$REF"
  tmp="$(mktemp -d)"
  download "https://codeload.github.com/$REPO/tar.gz/$REF" "$tmp/src.tar.gz"
  tar -xzf "$tmp/src.tar.gz" -C "$tmp"
  extracted="$(find "$tmp" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  [ -f "$extracted/skills/$PLUGIN/SKILL.md" ] || die "downloaded archive does not contain skills/$PLUGIN"
  rm -rf "$INSTALL_HOME"
  mkdir -p "$(dirname "$INSTALL_HOME")"
  mv "$extracted" "$INSTALL_HOME"
  rm -rf "$tmp"
  SRC_ROOT="$INSTALL_HOME"
}

install_plugin() {
  local source="$REPO"
  [ "$LOCAL_CHECKOUT" = 1 ] && source="$SRC_ROOT"
  say "Installing Claude Code plugin from $source"
  if claude plugin install "$PLUGIN" --marketplace "$source" -y; then
    claude plugin update "$PLUGIN@$PLUGIN" >/dev/null 2>&1 || true
    PLUGIN_OK=1
  else
    warn "one-step install failed; trying marketplace add + install"
    claude plugin marketplace add "$source" || true
    if claude plugin install "$PLUGIN@$PLUGIN"; then
      PLUGIN_OK=1
    else
      warn "plugin install failed; inside Claude Code run: /plugin marketplace add $REPO then /plugin install $PLUGIN@$PLUGIN"
    fi
  fi
}

copy_skill() {
  local dir="$1" dest="$1/$PLUGIN" src_real dest_real
  mkdir -p "$dir"
  # Never delete the source: --target pointing at the checkout's own skills/ folder, or at the folder above a
  # checkout named molab-compliance, would make $dest the source itself or one of its parents.
  if [ -d "$dest" ] && [ ! -L "$dest" ]; then
    src_real="$(cd "$SKILL_SRC" && pwd -P)"
    dest_real="$(cd "$dest" && pwd -P)"
    case "$src_real/" in
      "$dest_real/"*)
        say "Skill already in place: $dest (the install source); skipping"
        return
        ;;
    esac
  fi
  rm -rf "$dest"
  if [ "$mode" = link ]; then
    ln -s "$SKILL_SRC" "$dest"
  else
    cp -R "$SKILL_SRC" "$dest"
  fi
  say "Skill installed ($mode): $dest"
}

self_check() {
  local scripts="$SKILL_SRC/scripts" crlf_payload code=0
  "$PY" "$scripts/audit_project.py" "$scripts" >/dev/null || die "self-check failed: audit_project.py did not run cleanly"
  printf '%s' '{"tool_name":"Bash","tool_input":{"command":"git status"}}' | "$PY" "$scripts/pre_exec_guard.py" \
    || die "self-check failed: guard blocked a benign command"
  crlf_payload='{"tool_name":"Write","tool_input":{"file_path":"x.sh","content":"a\r\nb"}}'
  printf '%s' "$crlf_payload" | "$PY" "$scripts/pre_exec_guard.py" 2>/dev/null || code=$?
  [ "$code" -eq 2 ] || die "self-check failed: guard did not block a CRLF shell write"
  say "Self-check passed"
}

PY=""
SRC_ROOT=""
LOCAL_CHECKOUT=0
PLUGIN_OK=0

script_path="${BASH_SOURCE[0]:-}"
if [ -n "$script_path" ] && [ -f "$script_path" ]; then
  script_dir="$(cd "$(dirname "$script_path")" && pwd)"
  if [ -f "$script_dir/skills/$PLUGIN/SKILL.md" ]; then
    SRC_ROOT="$script_dir"
    LOCAL_CHECKOUT=1
  fi
fi

claude_present=0
have claude && claude_present=1
need_git=0
if [ "$with_plugin" = 1 ] && [ "$claude_present" = 1 ] && [ "$LOCAL_CHECKOUT" = 0 ]; then need_git=1; fi

ensure_deps "$need_git"
[ "$LOCAL_CHECKOUT" = 1 ] || fetch_source
SKILL_SRC="$SRC_ROOT/skills/$PLUGIN"

if [ "$with_plugin" = 1 ]; then
  if [ "$claude_present" = 1 ]; then
    install_plugin
  else
    warn "Claude Code CLI not found; skipping the plugin (install Claude Code, then re-run)"
  fi
fi

if [ ${#targets[@]} -eq 0 ]; then
  targets=("$HOME/.agents/skills")
  if [ "$PLUGIN_OK" = 0 ] && [ "$no_claude" = 0 ] && [ -d "$HOME/.claude" ]; then
    targets+=("$HOME/.claude/skills")
  fi
fi
for dir in "${targets[@]}"; do
  copy_skill "$dir"
done

self_check

echo
say "Done."
if [ "$PLUGIN_OK" = 1 ]; then
  echo "    Claude Code: plugin '$PLUGIN' installed (skill + pre-execution guard). Restart Claude Code to load it."
fi
echo "    Audit a project: $PY \"$SKILL_SRC/scripts/audit_project.py\" <path> --strict"
