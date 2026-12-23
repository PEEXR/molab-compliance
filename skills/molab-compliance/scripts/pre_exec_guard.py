import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gaps  # noqa: E402
import shell  # noqa: E402
from audit_project import (  # noqa: E402
    CODE_EXTS,
    DETACH_WORDS,
    DETACH_WRAPPERS,
    KERNEL_RESTART_RE,
    MESSAGES,
    NOTEBOOK_RE,
    PATHCONV_FIX,
    SECRET_PATTERNS,
    SHELL_EXTS,
    SKIP_DIRS,
    TUNNEL_WORDS,
    SshForward,
    is_notebook,
    scan_source,
)

NOTEBOOK_TOS_RULES = {"TOS-TUNNEL", "TOS-ALT-UI", "TOS-DETACH", "TOS-KEEPALIVE", "TOS-ABUSE"}
PAYLOAD_RULES = NOTEBOOK_TOS_RULES | {"KERNEL-TIMED-EXEC", "TOS-SECRET"}
LOOP_RULES = {"TOS-KEEPALIVE", "KERNEL-TIMED-EXEC"}
SHELL_TOOLS = ("Bash", "PowerShell", "Monitor")
CONTEXT_COMMAND_RE = re.compile(r"\bmolab\b|\bmarimo\b|execute-code|MARIMO_TOKEN|/api/kernel", re.I)
MANIFEST_NAMES = {"pyproject.toml", "setup.cfg", "setup.py", "environment.yml", "environment.yaml", "uv.lock", "Pipfile"}
MARIMO_DEP_RE = re.compile(r"\bmarimo\b")
MARKER = ".molab"
ENFORCE_ENV = "MOLAB_COMPLIANCE_ENFORCE"
MAX_ASCENT = 64  # walk up to the repo root (.git) or home; this only stops a runaway walk
MAX_PROBE_DIRS = 64
MAX_PROBE_PER_DIR = 40  # one big package must not use up the budget before notebooks/ is reached
MAX_PROBE_FILES = 400
PROBE_BYTES = 16384
MANIFEST_BYTES = 262144
MANIFEST_MAX_BYTES = 64 * 1024 * 1024
MAX_COMMAND = 1_000_000  # longer commands are parsed on their first megabyte (the hook has a 20 s budget)



def plain_words(patterns):
    """The command names in bracketed rule patterns (the brackets removed)."""
    return frozenset(w.replace("[", "").replace("]", "") for w in patterns)


TUNNEL_COMMANDS = plain_words(TUNNEL_WORDS)
DETACH_COMMANDS = plain_words(DETACH_WORDS)
WRAPPERS = shell.WRAPPERS | plain_words(DETACH_WRAPPERS)
HTTP_CLIENTS = frozenset({"curl", "wget", "http", "https", "xh", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"})
# Programs that only search, show or record text: an endpoint in their arguments is a mention, not a request.
# Anything else that names an endpoint counts as calling it, so a tool missing from this list is blocked, not missed.
TEXT_TOOLS = frozenset(
    {"grep", "egrep", "fgrep", "rg", "ag", "ack", "git", "gh", "echo", "printf", "sed", "awk", "cat", "tee", "less",
     "more", "head", "tail", "find", "ls", "wc", "diff", "jq", "write-output", "write-host", "select-string"}
)
DATA_OPTIONS = frozenset({"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--json", "-body"})
SCRATCHPAD_RE = re.compile(r"/api/kernel/scratchpad/run\b")
PAYLOAD_PATH_RE = re.compile(r"""^[^\n()'";,\[\]|&<>]+\.py$""")
SUBSTITUTED_FILE_RE = re.compile(r"\$\((?:cat\s+|<\s*)([^\s)]+\.py)\s*\)")
MSYS_DRIVE_RE = re.compile(r"^/([A-Za-z])(/.*)?$")
PATHCONV_ARG_RE = re.compile(r"^(?:-\w|[\w.-]*=)?/marim[o]/")
# Text that makes a call worth a second look: when the guard itself fails, or a command is too long to read in full,
# a call containing it is blocked instead of let through.
RISKY_RE = re.compile(
    r"\b(?:%s|pkill|ssh)\b|\bhf_|\bsk-|%s"
    % ("|".join(TUNNEL_WORDS + DETACH_WORDS + tuple(re.escape(w) for w in gaps.GUARD_WORDS)), CONTEXT_COMMAND_RE.pattern),
    re.I,
)

TUNNEL_MESSAGE = "Tunnels expose molab compute to outside traffic and are bannable."
SSH_MESSAGE = "Reverse SSH forwarding exposes compute and is bannable."
DETACH_MESSAGE = "Detached or scheduled processes violate the foreground-only rule."
PKILL_MESSAGE = "Pattern kill (pkill with -f) can kill its own shell; kill exact PIDs instead."
REVERSE_SSH = SshForward("R")


# --- rules ---------------------------------------------------------------------------------------------------------


def _segment_reasons(segment):
    names = [segment.word, *segment.wrappers]
    args = segment.args
    reasons = []
    # localtunnel's client is `lt`: too short a name to match on its own, so only with its --port option
    if any(name in TUNNEL_COMMANDS for name in names) or segment.word == "lt" and any(
        a in ("--port", "-p") or a.startswith("--port=") for a in args
    ):
        reasons.append(("TOS-TUNNEL", TUNNEL_MESSAGE))
    if segment.word == "ssh" and REVERSE_SSH.forwards(args):
        reasons.append(("TOS-TUNNEL", SSH_MESSAGE))
    if any(name in DETACH_COMMANDS for name in names):
        reasons.append(("TOS-DETACH", DETACH_MESSAGE))
    if segment.word == "pkill" and any(re.fullmatch(r"-[A-Za-z]*f[A-Za-z]*", a) or a == "--full" for a in args):
        reasons.append(("PROC-PKILL-SELF", PKILL_MESSAGE))
    for rule, _, note in gaps.segment_hits(segment, guard=True):
        reasons.append((rule, f"{MESSAGES[rule]} {note}".strip()))
    return reasons


def calls(segment, endpoint_re):
    """Whether this simple command may send a request to the endpoint: it names it and is not a text-only tool. A grep,
    echo, git log or commit message that names it is a mention; curl, python -c, or an unknown program is a call."""
    return segment.word not in TEXT_TOOLS and any(endpoint_re.search(t) for t in [*segment.tokens, *segment.heredocs])


def is_scratchpad(segment):
    """A call that runs code in a marimo kernel: marimo pair execute, execute-code(.sh), or an HTTP client calling the
    REST scratchpad endpoint (its request body is the code; a script that calls it is the client, not the payload)."""
    word, args = segment.word, segment.args
    if word == "marimo":
        return args[:2] == ["pair", "execute"]
    if word.startswith("execute-code"):
        return True
    if word in shell.SHELLS or word in ("source", "."):
        script = next((a for a in args if not a.startswith("-")), "")
        return shell.base(script).startswith("execute-code")
    return segment.word in HTTP_CLIENTS and calls(segment, SCRATCHPAD_RE)


def _local_path(name, base):
    """A path named on the command line, as Python on this machine can open it."""
    name = re.sub(r"^\$\{?HOME\}?(?=/|\\|$)", lambda _: str(Path.home()).replace("\\", "/"), name)
    name = os.path.expanduser(name)
    if sys.platform == "win32":
        drive = MSYS_DRIVE_RE.match(name)  # Git Bash /c/Users/... is C:/Users/...
        if drive:
            name = f"{drive.group(1)}:{drive.group(2) or '/'}"
    path = Path(name)
    return path if path.is_absolute() else base / path


def _readable(path):
    try:
        return path.is_file() and path.stat().st_size <= MANIFEST_BYTES
    except (OSError, ValueError):
        return False


def _payload_files(segment, base):
    """Python files given as arguments to a scratchpad call (`--file x.py`, `--file=x.py`, `execute-code.sh x.py`,
    `"$(cat x.py)"`, `cat x.py | ...`). Paths inside the code it sends refer to the remote box and are not read."""
    piped = segment.piped_from.args if segment.piped_from and segment.piped_from.word == "cat" else []
    for arg in [*segment.args, *piped]:
        value = arg.split("=", 1)[1] if arg.startswith("--") and "=" in arg else arg
        names = SUBSTITUTED_FILE_RE.findall(value) or ([value] if PAYLOAD_PATH_RE.match(value) else [])
        for name in names:
            path = _local_path(name, base)
            if _readable(path):
                yield path


def _request_bodies(segment, base):
    """Code sent in an HTTP body: the JSON `code` field of -d / --data / -Body (inline, @file or @- heredoc)."""
    for value in segment.option_value(DATA_OPTIONS):
        label = "request body"
        if value == "@-" and segment.heredocs:
            value = "\n".join(segment.heredocs)
        elif value.startswith("@"):
            path = _local_path(value[1:], base)
            label, value = path.name, _head(path, MANIFEST_BYTES) if _readable(path) else ""
        try:
            body = json.loads(value)
        except (ValueError, RecursionError):
            body = None
        code = body.get("code") if isinstance(body, dict) else None
        yield label, code if isinstance(code, str) else value


def _payload_sources(segment, base):
    """(label, text, check_secrets) for everything a scratchpad call sends into the kernel. Quoted arguments that
    hold whole statements are checked one by one, so each can be read as Python."""
    words = [a for a in segment.args if not any(c.isspace() for c in a)]
    yield "command line", "\n".join(words), False
    for arg in (a for a in segment.args if any(c.isspace() for c in a)):
        yield "command line", arg, False
    for body in segment.heredocs:
        yield "heredoc", body, False
    if segment.word in HTTP_CLIENTS:
        for label, text in _request_bodies(segment, base):
            yield label, text, label != "request body"
    for path in _payload_files(segment, base):
        yield path.name, _head(path, MANIFEST_BYTES), True


def check_payload(segment, base):
    """Code sent into a kernel runs there: check it as notebook code (a daemon thread dies with the kernel, a
    detached process does not)."""
    reasons = []
    for label, text, secrets in _payload_sources(segment, base):
        only = PAYLOAD_RULES if secrets else PAYLOAD_RULES - {"TOS-SECRET"}
        for f in scan_source("payload.py", text, only=only, notebook=True, precise=True):
            reasons.append((f["rule"], f"{f['message']} (scratchpad payload, {label}, line {f['line']})"))
    return reasons


def check_loops(command, tool):
    name = "command.ps1" if tool == "PowerShell" else "command.sh"
    sources = [(name, text) for text in command.texts()] + [("command.py", code) for code in command.python_code()]
    reasons = []
    for source_name, text in sources:
        for f in scan_source(source_name, text, only=LOOP_RULES):
            reasons.append((f["rule"], f"{f['message']} (line {f['line']} of the command)"))
    return reasons


def _pathconv(command, raw, tool):
    """Git Bash rewrites an argument that starts with /marimo/ into a Windows path before the program sees it."""
    if tool == "PowerShell" or sys.platform != "win32" or PATHCONV_FIX in raw:
        return False
    return any(PATHCONV_ARG_RE.match(arg) for segment in command.segments for arg in segment.tokens)


def check_shell(raw, cwd=None, tool="Bash"):
    always = []
    if len(raw) > MAX_COMMAND and RISKY_RE.search(raw, MAX_COMMAND - 200):
        always.append(("GUARD-LIMIT", f"Command is longer than {MAX_COMMAND} characters and has molab-sensitive text "
                       "past that point; split it up so it can be checked."))
    raw = raw[:MAX_COMMAND]
    command = shell.Command(raw, WRAPPERS)
    if any(calls(segment, KERNEL_RESTART_RE) for segment in command.segments):
        always.append(("KERNEL-RESTART", "Never restart or interrupt a molab kernel yourself; ask the user to do it."))
    if _pathconv(command, raw, tool):
        always.append(("WIN-PATHCONV", "Git Bash will rewrite the marimo container path; prefix with MSYS_NO_PATHCONV=1."))
    base = Path(cwd) if isinstance(cwd, str) and cwd else Path(os.getcwd())
    scratchpads = []
    for segment in command.segments:
        if segment.word == "cd" and segment.args:
            base = _local_path(segment.args[0], base)
        elif is_scratchpad(segment):
            scratchpads.append((segment, base))
    if scratchpads and any(p.search(raw) for p in SECRET_PATTERNS):
        always.append(("TOS-SECRET", "Inline secret in a scratchpad call; load it from molab Secrets (.env) or os.environ."))
    for segment, segment_base in scratchpads:
        always += check_payload(segment, segment_base)
    scoped = [reason for segment in command.segments for reason in _segment_reasons(segment)]
    scoped += check_loops(command, tool)
    return _dedupe(always), _dedupe(scoped)


def _dedupe(reasons):
    seen, out = set(), []
    for rule, message in reasons:
        if rule not in seen:
            seen.add(rule)
            out.append((rule, message))
    return out


# --- is this a molab project? --------------------------------------------------------------------------------------


def _head(path, limit):
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def _mentions(path, pattern, limit=MANIFEST_MAX_BYTES, chunk=1 << 20):
    """Whether the file contains the pattern anywhere (lock files run to megabytes), read in overlapping chunks."""
    try:
        with open(path, "rb") as handle:
            tail, read = "", 0
            while read < limit:
                block = handle.read(chunk)
                if not block:
                    return False
                read += len(block)
                text = tail + block.decode("utf-8", errors="replace")
                if pattern.search(text):
                    return True
                tail = text[-256:]
    except (OSError, ValueError):
        return False
    return False


def _scandir(directory):
    try:
        return sorted(os.scandir(directory), key=lambda e: e.name)
    except (OSError, ValueError):
        return []


def _is_file(entry):
    try:
        return entry.is_file()
    except OSError:
        return False


def _is_dir(entry):
    try:
        return entry.is_dir()
    except OSError:
        return False


def _marimo_manifest(directory):
    for entry in _scandir(directory):
        name = entry.name
        is_manifest = name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt"))
        if is_manifest and _is_file(entry) and _mentions(entry.path, MARIMO_DEP_RE):
            return entry.path
    return None


def _marimo_notebook(root):
    dirs = [root] + [
        Path(e.path) for e in _scandir(root) if _is_dir(e) and e.name not in SKIP_DIRS and not e.name.startswith(".")
    ][:MAX_PROBE_DIRS]
    probed = 0
    for directory in dirs:
        in_dir = 0
        for entry in _scandir(directory):
            if not (entry.name.endswith(".py") and _is_file(entry)):
                continue
            probed, in_dir = probed + 1, in_dir + 1
            if probed > MAX_PROBE_FILES:
                return None
            if in_dir > MAX_PROBE_PER_DIR:
                break
            if NOTEBOOK_RE.search(_head(entry.path, PROBE_BYTES)):
                return os.path.relpath(entry.path, root)
    return None


def workspace_signal(start):
    try:
        start = Path(start).resolve()
    except (OSError, ValueError, RuntimeError):
        return None
    home = Path.home()
    root = start
    for directory in [start, *start.parents][:MAX_ASCENT]:
        try:
            if (directory / MARKER).exists():
                return f"{directory / MARKER} marker"
            manifest = _marimo_manifest(directory)
            if manifest:
                return f"marimo dependency in {manifest}"
            if (directory / ".git").exists():
                root = directory
                break
        except OSError:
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
    cwd = payload.get("cwd")
    return workspace_signal(cwd if isinstance(cwd, str) and cwd else os.getcwd())


# --- file writes ---------------------------------------------------------------------------------------------------


def _new_text(tool_name, tool_input):
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        edits = edits if isinstance(edits, list) else []
        return "\n".join(str(e.get("new_string") or "") for e in edits if isinstance(e, dict))
    key = "content" if tool_name == "Write" else "new_string"
    return str(tool_input.get(key) or "")


def _existing_notebook(path):
    return bool(path) and is_notebook(_head(path, MANIFEST_BYTES))


def _describe(findings):
    return [(f["rule"], f"{f['message']} (line {f['line']} of new text)") for f in findings]


def check_write(tool_name, tool_input):
    path = str(tool_input.get("file_path") or "").replace("\x00", "")
    text = _new_text(tool_name, tool_input)
    ext = Path(path).suffix.lower()
    reasons = []
    if ext in SHELL_EXTS and "\r\n" in text:
        reasons.append(("WIN-CRLF", "CRLF line endings in a shell script; write LF only."))
    if ext in CODE_EXTS:
        reasons += _describe(scan_source(path, text, only={"TOS-SECRET"}))
    if ext == ".py" and (is_notebook(text) or _existing_notebook(path)):
        reasons += _describe(scan_source(path, text, only=NOTEBOOK_TOS_RULES, notebook=True, precise=True))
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
    except (ValueError, RecursionError):
        return 0
    if not isinstance(payload, dict):
        return 0
    try:
        tool, reasons, context = evaluate(payload)
    except Exception as exc:
        # A bug here must not block every tool call, nor silently pass a risky one: block only calls that contain
        # molab-sensitive text, and let the rest through with a note.
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        text = " ".join(str(v) for v in tool_input.values())
        if not RISKY_RE.search(text):
            sys.stderr.write(f"molab-compliance: guard error ({type(exc).__name__}); call not checked\n")
            return 0
        tool = str(payload.get("tool_name") or "tool")
        reasons, context = [("GUARD-ERROR", f"The guard failed ({type(exc).__name__}) on a call with molab-sensitive "
                             "text, so it could not be checked. Rephrase the call, or ask the user to run it.")], None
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
