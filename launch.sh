#!/bin/sh
# Starts the Comet web console on Linux, macOS or inside WSL.
#   ./launch.sh                 normal use: every configured provider and model
#   ./launch.sh --test-mode     development: only composer-2.5 can run (COMET_TEST_ONLY_COMPOSER=1)
#   ./launch.sh --port 9000     another port (default 8770)
#   COMET_PYTHON=/path/to/python ./launch.sh   use a specific Comet environment
# Nothing is installed automatically; see README "Install and run".
set -eu

cd "$(dirname "$0")"

port=8770
test_mode=0
while [ $# -gt 0 ]; do
  case "$1" in
    --test-mode) test_mode=1 ;;
    --port) [ $# -ge 2 ] || { echo "--port needs a value" >&2; exit 2; }; port=$2; shift ;;
    --port=*) port=${1#--port=} ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done
case "$port" in ''|*[!0-9]*) echo "Port must be a number: $port" >&2; exit 2 ;; esac

python=${COMET_PYTHON:-}
if [ -z "$python" ]; then
  if [ -x .venv/bin/python ]; then python=.venv/bin/python
  elif [ -x "$HOME/.local/share/comet2/venv/bin/python" ]; then python=$HOME/.local/share/comet2/venv/bin/python
  else
    echo "No Comet environment found. Install first:" >&2
    echo "  python3 -m venv .venv && .venv/bin/python -m pip install ." >&2
    exit 1
  fi
fi

if [ "$test_mode" = 1 ]; then
  exec env COMET_TEST_ONLY_COMPOSER=1 "$python" -m comet web --port "$port"
fi
exec "$python" -m comet web --port "$port"
