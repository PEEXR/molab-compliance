import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_project import (
    CODE_EXTS,
    KERNEL_RESTART_RE,
    PATHCONV_FIX,
    PATHCONV_RE,
    SECRET_PATTERNS,
    SHELL_EXTS,
    TUNNEL_WORDS,
    is_notebook,
    scan_source,
)

CMD = r"(?:^|[;&|`(]|\$\()\s*(?:(?:sudo|exec|env|npx|command|nice|time|nohu[p]|setsi[d])\s+|\w+=\S*\s+)*"
SCRATCHPAD_RE = re.compile(r"marimo\s+pair\s+execute|execute-code")
NOTEBOOK_TOS_RULES = {"TOS-TUNNEL", "TOS-ALT-UI", "TOS-DETACH", "TOS-KEEPALIVE"}


def _cmd(body):
    return re.compile(CMD + body, re.M)


BASH_RULES = (
    ("TOS-TUNNEL", _cmd(r"(?:%s)\b" % "|".join(TUNNEL_WORDS)), "Tunnels expose molab compute to outside traffic and are bannable."),
    ("TOS-TUNNEL", _cmd(r"ssh\s[^;&|\n]*(?<!\S)-[A-Za-z]*R"), "Reverse SSH forwarding exposes compute and is bannable."),
    ("TOS-DETACH", _cmd(r"(?:nohu[p]|cronta[b]|setsi[d]|diso[w]n)\b"), "Detached or scheduled processes violate the foreground-only rule."),
    ("KERNEL-RESTART", KERNEL_RESTART_RE, "Never restart or interrupt a molab kernel yourself; ask the user to do it."),
    ("PROC-PKILL-SELF", _cmd(r"pkill\s+(?:-\S+\s+)*-[A-Za-z]*f\b"), "Pattern kill (pkill with -f) can kill its own shell; kill exact PIDs instead."),
)


def check_shell(command):
    reasons = [(rule, message) for rule, pattern, message in BASH_RULES if pattern.search(command)]
    if PATHCONV_RE.search(command) and PATHCONV_FIX not in command:
        reasons.append(("WIN-PATHCONV", "Git Bash will rewrite the marimo container path; prefix with MSYS_NO_PATHCONV=1."))
    if SCRATCHPAD_RE.search(command) and any(p.search(command) for p in SECRET_PATTERNS):
        reasons.append(("TOS-SECRET", "Inline secret in a scratchpad call; load it from molab Secrets (.env) or os.environ."))
    return reasons


def _new_text(tool_name, tool_input):
    if tool_name == "MultiEdit":
        return "\n".join(str(e.get("new_string") or "") for e in tool_input.get("edits") or [] if isinstance(e, dict))
    key = "content" if tool_name == "Write" else "new_string"
    return str(tool_input.get(key) or "")


def _existing_notebook(path):
    try:
        return is_notebook(Path(path).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return False


def _describe(findings):
    return [(f["rule"], f"{f['message']} (line {f['line']} of new text)") for f in findings]


def check_write(tool_name, tool_input):
    path = str(tool_input.get("file_path") or "")
    text = _new_text(tool_name, tool_input)
    ext = Path(path).suffix.lower()
    reasons = []
    if ext in SHELL_EXTS and "\r\n" in text:
        reasons.append(("WIN-CRLF", "CRLF line endings in a shell script; write LF only."))
    if ext in CODE_EXTS:
        reasons += _describe(scan_source(path, text, only={"TOS-SECRET"}))
    if ext == ".py" and (is_notebook(text) or _existing_notebook(path)):
        reasons += _describe(scan_source(path, text, only=NOTEBOOK_TOS_RULES, notebook=True))
    return reasons


def main():
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    try:
        payload = json.loads(raw)
    except ValueError:
        return 0
    if not isinstance(payload, dict):
        return 0
    tool = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    if tool in ("Bash", "PowerShell"):
        reasons = check_shell(str(tool_input.get("command") or ""))
    elif tool in ("Write", "Edit", "MultiEdit"):
        reasons = check_write(tool, tool_input)
    else:
        return 0
    if not reasons:
        return 0
    lines = [f"molab-compliance blocked this {tool} call:"]
    lines += [f"- [{rule}] {message}" for rule, message in reasons]
    lines.append("Fix the underlying issue (see the molab-compliance skill references); do not work around this guard.")
    sys.stderr.buffer.write(("\n".join(lines) + "\n").encode("ascii", "replace"))
    sys.stderr.flush()
    return 2


if __name__ == "__main__":
    sys.exit(main())
