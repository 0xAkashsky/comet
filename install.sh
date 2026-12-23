#!/bin/sh
# Installs Comet on Linux, macOS or WSL: Python 3.11+, a project .venv, the
# Comet package with the Cursor SDK, and ~/.config/comet2/credentials.env.
#   sh ./install.sh
# On Windows run install.ps1 in PowerShell instead (it installs inside WSL).
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VENV_DIR="$SCRIPT_DIR/.venv"

say() { printf '%s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  -h|--help) sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  '') ;;
  *) fail "Unknown option: $1 (try --help)" ;;
esac

KERNEL=$(uname -s 2>/dev/null || echo unknown)
case "$KERNEL" in
  MINGW*|MSYS*|CYGWIN*)
    if command -v powershell.exe >/dev/null 2>&1; then
      ps_script="$SCRIPT_DIR/install.ps1"
      if command -v cygpath >/dev/null 2>&1; then ps_script=$(cygpath -w "$ps_script"); fi
      exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$ps_script"
    fi
    fail "Windows detected. Run .\\install.ps1 from PowerShell."
    ;;
  Darwin)
    PLATFORM="macOS"
    ;;
  Linux)
    if [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; then
      PLATFORM="WSL"
    else
      PLATFORM="Linux"
    fi
    ;;
  *)
    fail "Unsupported operating system: $KERNEL. Comet supports Linux, macOS and WSL."
    ;;
esac

version_ok() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

python_path() {
  case "$1" in
    */*) if [ -x "$1" ]; then printf '%s\n' "$1"; fi ;;
    *) command -v "$1" 2>/dev/null || true ;;
  esac
}

find_python() {
  for candidate in python3.13 python3.12 python3.11 python3.14 python3 python \
    /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 \
    /usr/local/bin/python3.13 /usr/local/bin/python3.12 /usr/local/bin/python3.11 \
    /Library/Frameworks/Python.framework/Versions/3.13/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/3.11/bin/python3; do
    resolved=$(python_path "$candidate")
    if [ -n "$resolved" ] && version_ok "$resolved"; then
      printf '%s\n' "$resolved"
      return 0
    fi
  done
  return 1
}

run_root() {
  if [ "$(id -u)" = 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    fail "Root privileges are needed to install Python. Run as root or install Python 3.11+ manually."
  fi
}

apt_install() {
  run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

install_python() {
  case "$PLATFORM" in
    WSL|Linux)
      distro_id=""
      if [ -r /etc/os-release ]; then
        distro_id=$(. /etc/os-release; printf '%s' "${ID:-}")
      fi
      if command -v apt-get >/dev/null 2>&1; then
        run_root env DEBIAN_FRONTEND=noninteractive apt-get update -y
        apt_install python3 python3-venv python3-pip
        if command -v python3 >/dev/null 2>&1 && version_ok "$(command -v python3)"; then return 0; fi
        if [ "$distro_id" = "ubuntu" ]; then
          apt_install software-properties-common
          run_root add-apt-repository -y ppa:deadsnakes/ppa
          run_root env DEBIAN_FRONTEND=noninteractive apt-get update -y
          apt_install python3.11 python3.11-venv python3.11-distutils
        else
          apt_install python3.12 python3.12-venv || true
        fi
      elif command -v dnf >/dev/null 2>&1; then
        if run_root dnf list -q python3.11 >/dev/null 2>&1; then
          run_root dnf install -y python3.11 python3.11-pip
        else
          run_root dnf install -y python3 python3-pip
        fi
      elif command -v yum >/dev/null 2>&1; then
        run_root yum install -y python3 python3-pip
      elif command -v pacman >/dev/null 2>&1; then
        run_root pacman -Sy --noconfirm python python-pip
      elif command -v zypper >/dev/null 2>&1; then
        run_root zypper --non-interactive install python311 python311-pip ||
          run_root zypper --non-interactive install python3 python3-pip
      elif command -v apk >/dev/null 2>&1; then
        run_root apk add --no-cache python3 py3-pip
      else
        fail "No supported package manager found (apt, dnf, yum, pacman, zypper, apk). Install Python 3.11+ and rerun."
      fi
      ;;
    macOS)
      brew=""
      if command -v brew >/dev/null 2>&1; then
        brew=$(command -v brew)
      elif [ -x /opt/homebrew/bin/brew ]; then
        brew=/opt/homebrew/bin/brew
      elif [ -x /usr/local/bin/brew ]; then
        brew=/usr/local/bin/brew
      fi
      if [ -z "$brew" ]; then
        fail "Python 3.11+ is missing and Homebrew was not found. Install Homebrew (https://brew.sh), run 'brew install python@3.12', then rerun."
      fi
      "$brew" install python@3.12
      ;;
  esac
}

ensure_venv_module() {
  py=$1
  ver=$("$py" -c 'import sys; print("%d.%d" % sys.version_info[:2])')
  if command -v apt-get >/dev/null 2>&1; then
    apt_install "python${ver}-venv" || true
  elif command -v dnf >/dev/null 2>&1; then
    run_root dnf install -y "python${ver}" "python${ver}-pip" || true
  elif command -v yum >/dev/null 2>&1; then
    run_root yum install -y "python${ver}-pip" || true
  elif command -v zypper >/dev/null 2>&1; then
    run_root zypper --non-interactive install "python${ver}-venv" || true
  fi
}

VENV_PY=""
if [ -x "$VENV_DIR/bin/python" ] && version_ok "$VENV_DIR/bin/python"; then
  VENV_PY="$VENV_DIR/bin/python"
  say "Using existing virtual environment: $VENV_DIR"
else
  PYTHON=$(find_python || true)
  if [ -z "$PYTHON" ]; then
    say "Python 3.11+ not found. Installing it for $PLATFORM..."
    install_python
    PYTHON=$(find_python || true)
  fi
  [ -n "$PYTHON" ] || fail "Python 3.11+ is still unavailable. Install it manually and rerun this script."
  PY_VERSION=$("$PYTHON" -c 'import platform; print(platform.python_version())')
  say "Detected $PLATFORM with Python $PY_VERSION ($PYTHON)"
  if [ -e "$VENV_DIR" ]; then
    if [ -f "$VENV_DIR/pyvenv.cfg" ]; then
      say "Replacing incompatible virtual environment: $VENV_DIR"
      rm -rf "$VENV_DIR"
    else
      fail "$VENV_DIR exists but is not a Python virtual environment. Move it aside and rerun."
    fi
  fi
  say "Creating virtual environment: $VENV_DIR"
  if ! "$PYTHON" -m venv "$VENV_DIR"; then
    say "Installing the Python venv package and retrying..."
    ensure_venv_module "$PYTHON"
    "$PYTHON" -m venv "$VENV_DIR" || fail "Could not create the virtual environment. Install the matching python3-venv package and rerun."
  fi
  VENV_PY="$VENV_DIR/bin/python"
fi

PY_VERSION=$("$VENV_PY" -c 'import platform; print(platform.python_version())')
say "Installing Comet and the Cursor SDK (cursor-sdk) into $VENV_DIR ..."
"$VENV_PY" -m pip install --upgrade pip
"$VENV_PY" -m pip install "$SCRIPT_DIR"
"$VENV_PY" -c 'import comet, cursor_sdk' || fail "Comet was installed but its modules do not import."

SDK_VERSION=$("$VENV_PY" -c 'import importlib.metadata as m; print(m.version("cursor-sdk"))' 2>/dev/null || printf 'unknown')

if [ -f "$SCRIPT_DIR/launch.sh" ]; then
  chmod +x "$SCRIPT_DIR/launch.sh" 2>/dev/null || true
fi

[ -n "${HOME:-}" ] || fail "HOME is not set; cannot create the credentials file."
CRED_FILE="${COMET_CREDENTIALS_FILE:-${HOME}/.config/comet2/credentials.env}"
CRED_DIR=$(dirname "$CRED_FILE")
mkdir -p "$CRED_DIR"
chmod 700 "$CRED_DIR" 2>/dev/null || true

CRED_STATUS="already exists, left unchanged"
if [ ! -f "$CRED_FILE" ]; then
  (
    umask 077
    cat > "$CRED_FILE" <<'EOF'
# Comet credentials and provider settings. Keep this file private; never commit it.
# Uncomment one provider's lines and paste your key.

# Cursor (default provider, model composer-2.5):
# CURSOR_API_KEY=

# OpenAI:
# OPENAI_API_KEY=

# Anthropic:
# ANTHROPIC_API_KEY=

# OpenAI-compatible endpoint (OpenRouter, LiteLLM, vLLM, Ollama, ...):
# OPENAI_COMPATIBLE_BASE_URL=https://openrouter.ai/api/v1
# OPENAI_COMPATIBLE_API_KEY=

# Anthropic-compatible endpoint:
# ANTHROPIC_COMPATIBLE_BASE_URL=
# ANTHROPIC_COMPATIBLE_API_KEY=
EOF
  )
  CRED_STATUS="created"
fi
chmod 600 "$CRED_FILE" 2>/dev/null || true

EDITOR_CMD="${EDITOR:-}"
if [ -z "$EDITOR_CMD" ]; then
  for candidate in nano vim vi; do
    if command -v "$candidate" >/dev/null 2>&1; then EDITOR_CMD="$candidate"; break; fi
  done
fi
[ -n "$EDITOR_CMD" ] || EDITOR_CMD="nano"

printf '\n'
say "Comet is installed."
say "  OS:      $PLATFORM${WSL_DISTRO_NAME:+ (${WSL_DISTRO_NAME})}"
say "  Python:  $VENV_PY (Python $PY_VERSION)"
say "  SDK:     cursor-sdk $SDK_VERSION"
say ""
say "Credentials file ($CRED_STATUS):"
say "  $CRED_FILE"
say ""
say "Next steps:"
say "  1. Add an API key: uncomment CURSOR_API_KEY= (or OPENAI_API_KEY / ANTHROPIC_API_KEY) and fill it in."
say "       $EDITOR_CMD \"$CRED_FILE\""
say "  2. Verify the installation (runs no model):"
say "       \"$VENV_PY\" -m comet doctor"
say "  3. Launch the Comet console:"
say "       cd \"$SCRIPT_DIR\" && ./launch.sh"
say "     Then open http://localhost:8770"

if [ "$PLATFORM" = "WSL" ]; then
  wsl_name="${WSL_DISTRO_NAME:-Ubuntu}"
  win_cred=""
  if command -v wslpath >/dev/null 2>&1; then
    win_cred=$(wslpath -w "$CRED_FILE" 2>/dev/null || true)
  fi
  say ""
  say "From Windows PowerShell:"
  if [ -n "$win_cred" ]; then
    say "  Credentials path:   $win_cred"
  fi
  say "  Edit credentials:   wsl -d $wsl_name $EDITOR_CMD \"$CRED_FILE\""
  say "  Verify:             wsl -d $wsl_name --cd \"$SCRIPT_DIR\" .venv/bin/python -m comet doctor"
  say "  Launch:             .\\launch-wsl.ps1 -Distribution $wsl_name"
fi
