#!/usr/bin/env bash
root="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
guard="$root/skills/molab-compliance/scripts/pre_exec_guard.py"
# Git Bash: hand Windows Python a C:/ path; /c/... is not converted when MSYS_NO_PATHCONV=1 is set.
if command -v cygpath >/dev/null 2>&1; then
  guard="$(cygpath -m "$guard")"
fi
if [ ! -f "$guard" ]; then
  echo "molab-compliance: guard script not found at $guard; guard skipped (re-run the installer)" >&2
  exit 0
fi
for interp in python3 python py python3.13 python3.12 python3.11 python3.10; do
  if command -v "$interp" >/dev/null 2>&1 \
    && "$interp" -c 'import sys; sys.exit(sys.version_info < (3, 10))' </dev/null >/dev/null 2>&1; then
    exec "$interp" "$guard"
  fi
done
echo "molab-compliance: Python 3.10+ not found; guard skipped (re-run the installer)" >&2
exit 0
