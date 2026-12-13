import json
import os
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_project import (
    CODE_EXTS,
    KERNEL_RESTART_RE,
    NOTEBOOK_RE,
    PATHCONV_FIX,
    PATHCONV_RE,
    SECRET_PATTERNS,
    SHELL_EXTS,
    SKIP_DIRS,
    TUNNEL_WORDS,
    SshForward,
    is_notebook,
    scan_source,
)

CMD = r"(?:^|[;&|`(]|\$\()\s*(?:(?:sudo|exec|env|npx|command|nice|time|nohu[p]|setsi[d])\s+|\w+=\S*\s+)*"
SCRATCHPAD_RE = re.compile(r"marimo\s+pair\s+execute|execute-code|/api/kernel/scratchpad/run\b")
NOTEBOOK_TOS_RULES = {"TOS-TUNNEL", "TOS-ALT-UI", "TOS-DETACH", "TOS-KEEPALIVE"}
PAYLOAD_RULES = NOTEBOOK_TOS_RULES | {"KERNEL-TIMED-EXEC", "TOS-SECRET"}
LOOP_RULES = {"TOS-KEEPALIVE", "KERNEL-TIMED-EXEC"}
SHELL_TOOLS = ("Bash", "PowerShell", "Monitor")
PAYLOAD_FILE_RE = re.compile(r"""^[^\s"'()\[\],;|&<>]+\.py$""")
CONTEXT_COMMAND_RE = re.compile(r"\bmolab\b|\bmarimo\b|execute-code|MARIMO_TOKEN|/api/kernel", re.I)
MANIFEST_NAMES = {"pyproject.toml", "setup.cfg", "setup.py", "environment.yml", "environment.yaml", "uv.lock", "Pipfile"}
MARIMO_DEP_RE = re.compile(r"\bmarimo\b")
MARKER = ".molab"
ENFORCE_ENV = "MOLAB_COMPLIANCE_ENFORCE"
MAX_ASCENT = 8
MAX_PROBE_FILES = 200
PROBE_BYTES = 16384
MANIFEST_BYTES = 262144


def _cmd(body):
    return re.compile(CMD + body, re.M)


SCOPED_SHELL_RULES = (
    ("TOS-TUNNEL", _cmd(r"(?:%s)\b" % "|".join(TUNNEL_WORDS)), "Tunnels expose molab compute to outside traffic and are bannable."),
    ("TOS-TUNNEL", SshForward("R", _cmd(r"ssh(?=\s)")), "Reverse SSH forwarding exposes compute and is bannable."),
    ("TOS-DETACH", _cmd(r"(?:nohu[p]|cronta[b]|setsi[d]|diso[w]n)\b"), "Detached or scheduled processes violate the foreground-only rule."),
    ("PROC-PKILL-SELF", _cmd(r"pkill\s+(?:-\S+\s+)*-[A-Za-z]*f\b"), "Pattern kill (pkill with -f) can kill its own shell; kill exact PIDs instead."),
)


def _command_line_args(command):
    """Arguments of the command line itself: everything before a heredoc, split like a shell would, so code passed
    inline (a quoted argument) stays one token and file names inside it are not mistaken for arguments."""
    head = command.split("<<", 1)[0]
    try:
        tokens = shlex.split(head, posix=False)
    except ValueError:
        tokens = head.split()
    for token in tokens:
        if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
            token = token[1:-1]
        yield token.split("=", 1)[1] if token.startswith("--") and "=" in token else token


def _payload_files(command, cwd):
    """Python files named as arguments on a scratchpad command line (marimo pair execute --file x.py,
    execute-code.sh x.py). Paths inside the payload refer to the remote box and are not read."""
    base = Path(cwd or os.getcwd())
    for token in _command_line_args(command):
        if not PAYLOAD_FILE_RE.match(token):
            continue
        path = Path(token)
        path = path if path.is_absolute() else base / path
        try:
            if path.is_file() and path.stat().st_size <= MANIFEST_BYTES:
                yield path
        except OSError:
            continue


def check_payload(command, cwd=None):
    """Code sent into a kernel runs there: check it as notebook code (a daemon thread dies with the kernel, a
    detached process does not)."""
    sources = [("command line", command)] + [(p.name, _head(p, MANIFEST_BYTES)) for p in _payload_files(command, cwd)]
    reasons = []
    for label, text in sources:
        only = PAYLOAD_RULES if label != "command line" else PAYLOAD_RULES - {"TOS-SECRET"}
        for f in scan_source("payload.py", text, only=only, notebook=True):
            reasons.append((f["rule"], f"{f['message']} (scratchpad payload, {label}, line {f['line']})"))
    return reasons


def check_loops(command):
    return [(f["rule"], f"{f['message']} (line {f['line']} of the command)") for f in scan_source("command.sh", command, only=LOOP_RULES)]


def check_shell(command, cwd=None, tool="Bash"):
    always = []
    if KERNEL_RESTART_RE.search(command):
        always.append(("KERNEL-RESTART", "Never restart or interrupt a molab kernel yourself; ask the user to do it."))
    # Only Git Bash on Windows rewrites /marimo/... arguments; PowerShell and other systems pass them through.
    if sys.platform == "win32" and tool != "PowerShell" and PATHCONV_RE.search(command) and PATHCONV_FIX not in command:
        always.append(("WIN-PATHCONV", "Git Bash will rewrite the marimo container path; prefix with MSYS_NO_PATHCONV=1."))
    if SCRATCHPAD_RE.search(command) and any(p.search(command) for p in SECRET_PATTERNS):
        always.append(("TOS-SECRET", "Inline secret in a scratchpad call; load it from molab Secrets (.env) or os.environ."))
    if SCRATCHPAD_RE.search(command):
        always += check_payload(command, cwd)
    scoped = [(rule, message) for rule, pattern, message in SCOPED_SHELL_RULES if pattern.search(command)]
    scoped += check_loops(command)
    return _dedupe(always), _dedupe(scoped)


def _dedupe(reasons):
    seen, out = set(), []
    for rule, message in reasons:
        if rule not in seen:
            seen.add(rule)
            out.append((rule, message))
    return out


def _head(path, limit):
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _scandir(directory):
    try:
        return sorted(os.scandir(directory), key=lambda e: e.name)
    except OSError:
        return []


def _marimo_manifest(directory):
    for entry in _scandir(directory):
        name = entry.name
        is_manifest = name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt"))
        if is_manifest and entry.is_file() and MARIMO_DEP_RE.search(_head(entry.path, MANIFEST_BYTES)):
            return entry.path
    return None


def _marimo_notebook(root):
    dirs = [root] + [
        Path(e.path) for e in _scandir(root) if e.is_dir() and e.name not in SKIP_DIRS and not e.name.startswith(".")
    ]
    probed = 0
    for directory in dirs:
        for entry in _scandir(directory):
            if not (entry.name.endswith(".py") and entry.is_file()):
                continue
            probed += 1
            if probed > MAX_PROBE_FILES:
                return None
            if NOTEBOOK_RE.search(_head(entry.path, PROBE_BYTES)):
                return os.path.relpath(entry.path, root)
    return None


def workspace_signal(start):
    try:
        start = Path(start).resolve()
    except (OSError, ValueError):
        return None
    home = Path.home()
    root = start
    for directory in [start, *start.parents][:MAX_ASCENT]:
        if (directory / MARKER).exists():
            return f"{directory / MARKER} marker"
        manifest = _marimo_manifest(directory)
        if manifest:
            return f"marimo dependency in {manifest}"
        if (directory / ".git").exists():
            root = directory
            break
        if directory == home:
            break
    notebook = _marimo_notebook(root)
    return f"marimo notebook {notebook} in {root}" if notebook else None


def molab_context(payload, command):
    if os.environ.get(ENFORCE_ENV, "").strip().lower() == "always":
        return f"{ENFORCE_ENV}=always"
    if CONTEXT_COMMAND_RE.search(command):
        return "the command references molab/marimo"
    return workspace_signal(str(payload.get("cwd") or os.getcwd()))


def _new_text(tool_name, tool_input):
    if tool_name == "MultiEdit":
        return "\n".join(str(e.get("new_string") or "") for e in tool_input.get("edits") or [] if isinstance(e, dict))
    key = "content" if tool_name == "Write" else "new_string"
    return str(tool_input.get(key) or "")


def _existing_notebook(path):
    return bool(path) and is_notebook(_head(path, MANIFEST_BYTES))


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


def evaluate(payload):
    tool = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    if tool in SHELL_TOOLS:
        command = str(tool_input.get("command") or "")
        reasons, scoped = check_shell(command, payload.get("cwd"), tool)
        context = molab_context(payload, command) if scoped else None
        if context:
            reasons += scoped
        return tool, reasons, context
    if tool in ("Write", "Edit", "MultiEdit"):
        return tool, check_write(tool, tool_input), None
    return tool, [], None


def main():
    raw = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace")
    try:
        payload = json.loads(raw)
    except ValueError:
        return 0
    if not isinstance(payload, dict):
        return 0
    tool, reasons, context = evaluate(payload)
    if not reasons:
        return 0
    lines = [f"molab-compliance blocked this {tool} call:"]
    lines += [f"- [{rule}] {message}" for rule, message in reasons]
    if context:
        lines.append(f"molab rules apply here because: {context}.")
    lines.append("Fix the underlying issue (see the molab-compliance skill references); do not work around this guard.")
    sys.stderr.buffer.write(("\n".join(lines) + "\n").encode("ascii", "replace"))
    sys.stderr.flush()
    return 2


if __name__ == "__main__":
    sys.exit(main())
