import argparse
import ast
import fnmatch
import json
import os
import re
import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gaps  # noqa: E402
import shell  # noqa: E402

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM")
SCAN_EXTS = {".py", ".sh", ".bash", ".json", ".yml", ".yaml", ".toml"}
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "build"}
SHELL_EXTS = {".sh", ".bash"}
CODE_EXTS = SHELL_EXTS | {".py"}
TEST_DIRS = {"tests", "test"}
COMMENT_EXEMPT = {"TOS-SECRET", "WIN-NONASCII"}
MAX_BYTES = 5_000_000

TUNNEL_WORDS = ("ngro[k]", "cloudflare[d]", "localtunne[l]")
# Rule words are written as regexes with one letter in brackets, so this file does not match its own rules.
DETACH_WRAPPERS = ("nohu[p]", "setsi[d]")  # these also run the next word as the command
DETACH_WORDS = DETACH_WRAPPERS + ("cronta[b]", "diso[w]n")
SECRET_PATTERNS = (
    re.compile(r"\bhf_[A-Za-z0-9]{20,}"),
    # A key has digits and capitals; CSS class names (sk-toggleable__...) and placeholders have neither.
    re.compile(r"\bsk-(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Z])(?![A-Za-z0-9_-]*__)[A-Za-z0-9_-]{20,}"),
    # MARIMO_TOKEN = "x", os.environ["MARIMO_TOKEN"] = 'x', "MARIMO_TOKEN": "x"; not "$VAR", "<placeholder>", "..."
    re.compile(r"""MARIMO_TOKEN["']?\]?\s*[:=]\s*["'](?![$%{<])(?![xX.*]+["'])[^"'\s]+["']"""),
    # export MARIMO_TOKEN=abc123..., YAML MARIMO_TOKEN: abc123...: unquoted, so require a token-like value
    re.compile(r"""MARIMO_TOKEN\s*[:=]\s*(?![$%{<"'])(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{12,}(?![\w.(\[-])"""),
)
KERNEL_RESTART_RE = re.compile(r"/api/kernel/(?:restart_session|interrupt|shutdown)\b")
# A container path as an argument (Git Bash rewrites arguments that start with a path), not any "/marimo/" substring.
PATHCONV_RE = re.compile(r"(?:^|[\s=:\"'\[(,])/marim[o]/")
PATHCONV_FIX = "MSYS_NO_PATHCONV=1"

NOTEBOOK_RE = re.compile(r"^\s*import marimo\b|\bmarimo\.App\(|^@app\.cell", re.M)
RUNNER_NAME_RE = re.compile(r"^(?:run_\w*|\w*_run)\.py$")
STAGE_NAME_RE = re.compile(r"^(?:run_\w*|\w*_run|\w*runner\w*|stage\w*|\w*_stage)\.py$")
SUPPRESS_RE = re.compile(r"#\s*molab-ok:\s*([A-Za-z0-9_,\s-]+)")
COMMENT_RE = re.compile(r"^\s*#")
MESSAGE_RE = re.compile(r"\b(?:raise|print|echo|logger\.\w+|logging\.\w+|warnings\.warn)\b")
SHELL_CALL_RE = re.compile(r"\b(?:bash|subprocess|os\.system|execute-code|pair\s+execute)\b|\.sh\b")
# Unbounded loops at the start of a command (Python loops are read with ast). Shell: while true|:|1|[ 1 ],
# while sleep N, until false, for ((;;)). PowerShell: while ($true), for (;;).
SH_LOOP_RE = re.compile(
    shell.COMMAND_START
    + r"(?P<kw>while\s+(?:true|:|1|\[\[?\s*1\s*\]\]?|sleep\b[^;\n]*)|until\s+false|for\s*\(\(\s*;\s*;\s*\)\))(?=[\s;]|$)"
)
PS_LOOP_RE = re.compile(shell.COMMAND_START + r"(?P<kw>while\s*\(\s*(?:\$true|1)\s*\)|for\s*\(\s*;\s*;\s*\))", re.I)
SH_DO_RE = re.compile(shell.COMMAND_START + r"do\b")
SH_DONE_RE = re.compile(shell.COMMAND_START + r"done\b")
BRACE_OPEN_RE = re.compile(r"\{")
BRACE_CLOSE_RE = re.compile(r"\}")
LOOP_EXTS = SHELL_EXTS | {".py", ".ps1"}
KEEPALIVE_TARGET_RE = re.compile(r"/api/kernel|keep.?alive|ExecuteCellsCommand|run_cell|execute-code|pair\s+execute", re.I)
LOOP_EXIT_RE = re.compile(r"\b(?:break|return|exit)\b")
# Running code in a kernel. A marimo token alone is not: read-only status and file-API calls send it too.
# execute-code counts as the script (execute-code, execute-code.sh, execute_code(...)), not a file like execute-code.log.
KERNEL_EXEC_RE = re.compile(
    r"execute[-_]code(?:\.sh)?(?![\w.-])|pair\s+execute|ExecuteCellsCommand|\brun_cell\b"
    r"|/api/kernel/(?:run|execute|scratchpad/run|instantiate)\b"
)
SH_FUNC_RE = re.compile(r"^(?:function\s+([A-Za-z_][\w-]*)\s*(?:\(\))?|([A-Za-z_][\w-]*)\s*\(\))\s*\{?\s*(?:#.*)?$")
SH_FUNC_ONELINE_RE = re.compile(
    r"^(?:function\s+([A-Za-z_][\w-]*)\s*(?:\(\))?|([A-Za-z_][\w-]*)\s*\(\))\s*\{(.*)\}\s*;?\s*(?:#.*)?$"
)
SH_VAR_RE = re.compile(r"^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)=(.*)$")
# Where an exec inside a loop stops counting as "then leave": the next branch or nested construct.
SH_BRANCH_END_RE = re.compile(r"\b(?:if|fi|else|elif|done|while|until|for|case|esac)\b|;;|\}")
SH_TERMINAL_RE = re.compile(r"(?:^|[;\n]|\bthen\b)\s*(?:break|exit|return)\b")
SLEEP_RE = re.compile(r"\bsleep\b", re.I)
EXIT_CALLS = frozenset({"exit", "quit", "_exit"})
PY_LOOP_HINT_RE = re.compile(r"\bwhile\b[\s(]*(?:True|1)\b")  # parse a file only if it may have an unbounded loop
MAX_LOOP_LINES = 1000
CLONE_RE = re.compile(r"\bgit[\s\"',]+clone\b")
PIN_RE = re.compile(
    r"\b(?:checkout|reset[\s\"',]+--hard|switch[\s\"',]+--detach)(?:[\s\"',]+-[\w-]+)*[\s\"',]+"
    r"(?:[0-9a-f]{7,40}\b|\$\{?\w+|\{\w+\}|(?:\w+_)?(?:sha|commit|rev|revision|pin|pinned)(?:_\w+)?\b)",
    re.I,
)
BANK_RE = re.compile(
    r"\b(?:HfApi|create_commit|upload_folder|upload_file|upload_large_folder|boto3|s3|gcs|gcsfs|rsync|fsspec)\b|s3://|gs://",
    re.I,
)
SSH_START_RE = re.compile(r"(?:^|[\s;&|(\"'\[,])ssh(?=[\s\"',\]])")
SSH_ARG_OPTS = frozenset("BbcDEeFIiJLlmOopQRSWw")
TOKEN_STRIP = "'\",[]()"

MESSAGES = {
    "TOS-TUNNEL": "Tunnel, proxy or port forward exposes molab compute to outside traffic (bannable).",
    "TOS-DETACH": "Detached/background process or scheduler; molab work must run in a visible foreground cell.",
    "TOS-ALT-UI": "Alternative UI or web server bypasses the marimo editor (termination or ban).",
    "TOS-SERVER": "Model server on loopback: a grey area. Use it only from inside the notebook, never expose it, and stop it with the job.",
    "TOS-ABUSE": "Mining, torrent/peer-to-peer or password-cracking tool: abuse categories that get an account banned.",
    "TOS-SECRET": "Hardcoded credential; use molab's Secrets panel (.env) or scratchpad os.environ.",
    "TOS-KEEPALIVE": "Unbounded sleep loop poking the kernel acts as an automated keep-alive (circumventing enforcement).",
    "KERNEL-TIMED-EXEC": "Timed loop runs code in a marimo kernel; periodic automated execution is non-interactive use. Watch files through the server file API instead.",
    "KERNEL-RUNCELL": "ctx.run_cell blocks the scratchpad on long jobs; queue with ctx.enqueue_command(ExecuteCellsCommand(...)).",
    "KERNEL-RESTART": "Kernel restart/interrupt endpoint; never stop a running job without explicit user permission.",
    "WIN-CRLF": "CRLF line endings break bash and molab transport; convert to LF (on Windows check core.autocrlf, add .gitattributes eol=lf).",
    "WIN-PATHCONV": "Git Bash rewrites marimo container paths; prefix the command with MSYS_NO_PATHCONV=1.",
    "WIN-NONASCII": "Non-ASCII character in a transport script; Windows codepage conversion corrupts it.",
    "PROC-PKILL-SELF": "Pattern kill (pkill with -f) matches its own command line and can kill the caller; kill exact PIDs.",
    "HF-SNAPSHOT": "snapshot_download can deadlock on tqdm in the sandbox; use hf_hub_download or urllib per file.",
    "PATH-RELATIVE": "Relative path in a runner depends on the CWD; anchor it with Path(__file__).resolve().parent.",
    "GIT-UNPINNED": "Cloned repository is not pinned; check out an exact commit SHA after cloning.",
    "RESUME-NO-BANK": "Runner never uploads off-box; long jobs must bank each finished unit (e.g. HfApi.create_commit).",
}


class SshForward:
    def __init__(self, flags, start_re=SSH_START_RE):
        self.flags = frozenset(flags)
        self.start_re = start_re

    def search(self, text):
        return any(self.forwards(text[m.end():].split()) for m in self.start_re.finditer(text))

    def forwards(self, tokens):
        """ssh [options] destination [options] [command]: OpenSSH parses options again after the destination, so scan
        until the second word that is not an option (the remote command)."""
        skip = host = False
        for token in (t.strip(TOKEN_STRIP) for t in tokens):
            if not token:
                continue
            if skip:
                skip = False
                continue
            if token == "--":
                return False
            if not token.startswith("-") or token == "-":
                if host:
                    return False
                host = True
                continue
            opts = token[1:]
            for i, ch in enumerate(opts):
                if ch in self.flags:
                    return True
                if ch in SSH_ARG_OPTS:
                    skip = i == len(opts) - 1
                    break
        return False


class Source:
    def __init__(self, name, text, notebook=None):
        path = Path(name)
        self.name = path.name
        self.ext = path.suffix.lower()
        self.is_test = (
            self.name.startswith("test_")
            or self.name.endswith("_test.py")
            or any(part in TEST_DIRS for part in path.parts[:-1])
        )
        self.text = text
        self.lines = [line.rstrip("\r") for line in text.split("\n")]
        self.notebook = is_notebook(text) if notebook is None else notebook
        self._code_lines = None
        self._keyword_counts = {}
        self._tree = False

    def code_lines(self):
        """Shell and PowerShell lines with quoted strings and comments made spaces (computed once per file)."""
        if self._code_lines is None:
            self._code_lines = [line.rstrip("\r") for line in shell.blank(self.text).split("\n")]
        return self._code_lines

    def tree(self):
        """The Python syntax tree, or None if the file does not parse (then it cannot run either)."""
        if self._tree is False:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")  # invalid escapes in the scanned file are its business, not ours
                    self._tree = ast.parse(self.text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self._tree = None
        return self._tree

    def keyword_counts(self, opens_re, closes_re):
        """Per line, how many loop openers and closers it has (computed once per file and keyword pair)."""
        key = (opens_re.pattern, closes_re.pattern)
        if key not in self._keyword_counts:
            self._keyword_counts[key] = [
                (len(opens_re.findall(code)), len(closes_re.findall(code))) for code in self.code_lines()
            ]
        return self._keyword_counts[key]


def is_notebook(text):
    return bool(NOTEBOOK_RE.search(text))


def _any(src):
    return True


def _code(src):
    return src.ext in CODE_EXTS


def _py(src):
    return src.ext == ".py"


def _uses_flask(src):
    """A Flask app, not a file that mentions the word: every marimo notebook ends with app.run()."""
    if re.search(r"\bapp\s*=\s*(?:marimo|mo)\.App\(", src.text):
        return False
    return bool(re.search(r"^\s*(?:from\s+flas[k]\b|import\s+flas[k]\b)|\bFlas[k]\(", src.text, re.M))


def _transport(src):
    return src.ext in SHELL_EXTS or "execute-code" in src.name or "execute_code" in src.name


LINE_RULES = (
    ("TOS-TUNNEL", "CRITICAL", _any, (
        re.compile(r"\b(?:%s)\b" % "|".join(TUNNEL_WORDS), re.I),
        re.compile(r"\bbore\.pu[b]\b|\bserve[o]\b", re.I),
        SshForward("RLD"),
    )),
    ("TOS-DETACH", "CRITICAL", _code, (
        re.compile(r"start_new_session\s*=\s*True"),
        re.compile(r"\b(?:%s|cro[n])\b" % "|".join(DETACH_WORDS)),
    )),
    ("TOS-ALT-UI", "CRITICAL", _any, (
        re.compile(r"\b(?:gradi[o]|streamli[t]|comfyu[i])\b", re.I),
        re.compile(r"\btensorboar[d](?:\s+--\w+|\.program\b|\.main\b)|\bfrom\s+tensorboar[d]\s+import\s+program\b|%tensorboar[d]\b"),
        re.compile(r"\buvicorn\.run\b"),
        re.compile(r"\bhttp\.server\b"),
    )),
    ("TOS-ALT-UI", "CRITICAL", _uses_flask, (re.compile(r"\bapp\.run\("),)),
    ("TOS-SECRET", "CRITICAL", _any, SECRET_PATTERNS),
    ("KERNEL-RUNCELL", "HIGH", _any, (re.compile(r"\bctx\.run_cell\("),)),
    ("KERNEL-RESTART", "HIGH", _any, (KERNEL_RESTART_RE,)),
    ("WIN-NONASCII", "HIGH", _transport, (re.compile(r"[^\x00-\x7f]"),)),
    ("PROC-PKILL-SELF", "HIGH", _code, (re.compile(r"\bpkill\s+(?:-\S+\s+)*(?:-[A-Za-z]*f\b|--full\b)"),)),
    ("HF-SNAPSHOT", "HIGH", _py, (re.compile(r"\bsnapshot_download\("),)),
)


def check_crlf(src):
    if "\r\n" not in src.text or src.ext not in CODE_EXTS:
        return []
    if src.ext == ".py" and not re.search(r"marimo|molab", src.text, re.I):
        return []
    return [("WIN-CRLF", "HIGH", src.text[: src.text.index("\r\n")].count("\n") + 1)]


def check_pathconv(src):
    if src.ext not in CODE_EXTS or PATHCONV_FIX in src.text:
        return []
    return [
        ("WIN-PATHCONV", "HIGH", i + 1)
        for i, line in enumerate(src.lines)
        if not COMMENT_RE.match(line)
        and PATHCONV_RE.search(line)
        and (src.ext in SHELL_EXTS or SHELL_CALL_RE.search(line))
    ]


def _sh_block(src, start, first, opens_re, closes_re):
    """End (exclusive) of the loop that starts on line `start`: the keyword that closes it (done for shell, a brace for
    PowerShell) may be on a later line and may enclose nested loops. `first` is the loop line from the keyword on."""
    counts = src.keyword_counts(opens_re, closes_re)
    depth = len(opens_re.findall(first)) - len(closes_re.findall(first))
    opened, end = depth > 0 or bool(opens_re.search(first)), start
    if not (opened and depth <= 0):
        for end in range(start + 1, min(len(src.lines), start + MAX_LOOP_LINES)):
            opens, closes = counts[end]
            depth += opens - closes
            opened = opened or opens > 0
            if opened and depth <= 0:
                break
            if not opened and end - start >= 2:  # `while true` / `do` puts the opener on the next line
                return start + 1
    return end + 1


def _sh_loops(src):
    """(line index, body lines, body code lines) for each unbounded shell or PowerShell loop."""
    if src.ext == ".ps1":
        loop_re, opens_re, closes_re = PS_LOOP_RE, BRACE_OPEN_RE, BRACE_CLOSE_RE
    else:
        loop_re, opens_re, closes_re = SH_LOOP_RE, SH_DO_RE, SH_DONE_RE
    code_lines = src.code_lines()
    for i, code in enumerate(code_lines):
        match = loop_re.search(code)
        if match:
            end = _sh_block(src, i, code[match.start("kw"):], opens_re, closes_re)
            yield i, src.lines[i:end], code_lines[i:end]


def _sh_var_re(name):
    return re.compile(r"\$\{?%s\b" % re.escape(name))


def _sh_exec_functions(src, exec_vars):
    """Names of shell functions in this file whose body runs code in a marimo kernel."""
    names = set()
    for i, line in enumerate(src.lines):
        if line[:1].isspace():
            continue
        one = SH_FUNC_ONELINE_RE.match(line.strip())
        match = one or SH_FUNC_RE.match(line.strip())
        if not match:
            continue
        if one:
            body = one.group(3)
        else:
            body = []
            for nxt in src.lines[i + 1:i + MAX_LOOP_LINES]:
                if nxt.startswith("}"):
                    break
                body.append(nxt)
            body = "\n".join(body)
        if KERNEL_EXEC_RE.search(body) or any(_sh_var_re(v).search(body) for v in exec_vars):
            names.add(match.group(1) or match.group(2))
    return names


def _sh_exec_sites(body, code, exec_vars, exec_funcs):
    """(line index, end offset) of each place in the loop body that runs code in a kernel: the command itself, a
    variable holding it (raw text, quotes included), or a call to a function that runs it (as a command, in code)."""
    direct = [KERNEL_EXEC_RE] + [_sh_var_re(v) for v in exec_vars]
    calls = [re.compile(shell.COMMAND_START + r"(?:[A-Za-z_]\w*=\S*\s+)*%s(?=[\s;)|&]|$)" % re.escape(f))
             for f in exec_funcs]
    sites = []
    for k, (line, blank) in enumerate(zip(body, code)):
        match = next((m for p in direct for m in [p.search(line)] if m), None)
        match = match or next((m for p in calls for m in [p.search(blank)] if m), None)
        if match:
            sites.append((k, match.end()))
    return sites


def _sh_leaves_after(code, k, end):
    """Whether the exec at line k is followed by leaving the loop in the same branch: a wait-until-idle loop that runs
    code once and then stops, not a timer."""
    text = code[k][end:] + "\n" + "\n".join(code[k + 1:])
    stop = SH_BRANCH_END_RE.search(text)
    return bool(SH_TERMINAL_RE.search(text[:stop.start()] if stop else text))


def _sh_keepalive(src):
    hits, exec_vars, exec_funcs = [], None, None
    for i, body, code in _sh_loops(src):
        code_text = "\n".join(code)
        if not SLEEP_RE.search(code_text):
            continue
        if KEEPALIVE_TARGET_RE.search("\n".join(body)) and not LOOP_EXIT_RE.search(code_text):
            hits.append(("TOS-KEEPALIVE", "CRITICAL", i + 1))
            continue
        if exec_funcs is None:
            exec_vars = {m.group(1) for m in map(SH_VAR_RE.match, src.lines) if m and KERNEL_EXEC_RE.search(m.group(2))}
            exec_funcs = _sh_exec_functions(src, exec_vars)
        sites = _sh_exec_sites(body, code, exec_vars, exec_funcs)
        if sites and not all(_sh_leaves_after(code, k, end) for k, end in sites):
            hits.append(("KERNEL-TIMED-EXEC", "HIGH", i + 1))
    return hits


def _py_words(node):
    """Names, attribute names and strings in a node: what kernel-execution patterns and helper names are matched on."""
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            yield n.value


def _py_runs_code(node, exec_names):
    return any(KERNEL_EXEC_RE.search(word) or word in exec_names for word in _py_words(node))


def _py_exec_names(tree):
    """Variables assigned a kernel-execution command (EXE = '.../execute-code.sh', not a call's result) and functions
    whose body runs code in a kernel. A name like `_` (every marimo cell) is ignored."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value and not isinstance(node.value, ast.Call):
            if any(KERNEL_EXEC_RE.search(w) for w in _py_words(node.value)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names |= {t.id for t in targets if isinstance(t, ast.Name)}
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    return names | {
        node.name for node in ast.walk(tree)
        if isinstance(node, functions) and len(node.name.strip("_")) >= 2
        and any(_py_runs_code(stmt, names) for stmt in node.body)
    }


def _py_call_name(node):
    func = node.func if isinstance(node, ast.Call) else None
    return getattr(func, "id", None) or getattr(func, "attr", None)


def _py_terminal(stmt):
    return isinstance(stmt, (ast.Break, ast.Return, ast.Raise)) or (
        isinstance(stmt, ast.Expr) and _py_call_name(stmt.value) in EXIT_CALLS
    )


def _py_sites(stmts, exec_names):
    """For each statement in a loop body that runs code in a kernel: whether a later statement of the same block
    leaves the loop (a wait-until-idle loop that runs code once and then stops, not a timer)."""
    for k, stmt in enumerate(stmts):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        blocks = [getattr(stmt, f) for f in ("body", "orelse", "finalbody") if isinstance(getattr(stmt, f, None), list)]
        blocks += [part.body for part in getattr(stmt, "handlers", []) + getattr(stmt, "cases", [])]
        header = [stmt]
        if blocks:
            header = []
            for field in ("test", "iter", "items", "subject"):
                value = getattr(stmt, field, None)
                header += value if isinstance(value, list) else [value] if value else []
        for block in blocks:
            yield from _py_sites(block, exec_names)
        if any(_py_runs_code(node, exec_names) for node in header):
            yield any(_py_terminal(later) for later in stmts[k + 1:])


def _py_keepalive(src):
    tree = src.tree() if PY_LOOP_HINT_RE.search(src.text) else None
    hits, exec_names = [], None
    for loop in ast.walk(tree) if tree else ():
        if not (isinstance(loop, ast.While) and isinstance(loop.test, ast.Constant) and loop.test.value in (True, 1)):
            continue
        inner = list(ast.walk(loop))
        called = {_py_call_name(n) for n in inner if isinstance(n, ast.Call)}
        if "sleep" not in called:
            continue
        leaves = bool(called & EXIT_CALLS) or any(isinstance(n, (ast.Break, ast.Return)) for n in inner)
        if KEEPALIVE_TARGET_RE.search("\n".join(src.lines[loop.lineno - 1:loop.end_lineno])) and not leaves:
            hits.append(("TOS-KEEPALIVE", "CRITICAL", loop.lineno))
            continue
        exec_names = _py_exec_names(tree) if exec_names is None else exec_names
        sites = list(_py_sites(loop.body, exec_names))
        if sites and not all(sites):
            hits.append(("KERNEL-TIMED-EXEC", "HIGH", loop.lineno))
    return hits


def check_keepalive(src):
    if src.ext == ".py":
        return _py_keepalive(src)
    return _sh_keepalive(src) if src.ext in LOOP_EXTS else []


def check_git_unpinned(src):
    text = "\n".join(src.lines)
    last_pin = max((m.start() for m in PIN_RE.finditer(text)), default=-1)
    hits, offset = [], 0
    for i, line in enumerate(src.lines):
        match = CLONE_RE.search(line)
        if match and not COMMENT_RE.match(line) and not MESSAGE_RE.search(line) and last_pin < offset + match.end():
            hits.append(("GIT-UNPINNED", "MEDIUM", i + 1))
        offset += len(line) + 1
    return hits


def check_resume_bank(src):
    if src.is_test or not RUNNER_NAME_RE.match(src.name) or BANK_RE.search(src.text):
        return []
    return [("RESUME-NO-BANK", "MEDIUM", 1)]


def _is_open(func):
    if isinstance(func, ast.Name):
        return func.id == "open"
    return (
        isinstance(func, ast.Attribute)
        and func.attr == "open"
        and isinstance(func.value, ast.Name)
        and func.value.id in {"io", "codecs"}
    )


def _relative_literal(node):
    if isinstance(node, ast.JoinedStr):
        node = node.values[0] if node.values else None
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return False
    value = node.value
    return bool(value) and not value.startswith(("/", "\\", "~")) and not re.match(r"[A-Za-z]:", value)


def check_relative_paths(src):
    if src.ext != ".py" or src.is_test or not STAGE_NAME_RE.match(src.name):
        return []
    tree = src.tree()
    if tree is None:
        return []
    return [
        ("PATH-RELATIVE", "MEDIUM", node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and _is_open(node.func) and node.args and _relative_literal(node.args[0])
    ]


# Read structurally (shell commands and the Python syntax tree) by gaps.py; they return (rule, severity, line, note).
GAP_RULES = gaps.GAP_RULES

FILE_CHECKS = (
    (check_crlf, {"WIN-CRLF"}),
    (check_pathconv, {"WIN-PATHCONV"}),
    (check_keepalive, {"TOS-KEEPALIVE", "KERNEL-TIMED-EXEC"}),
    (check_git_unpinned, {"GIT-UNPINNED"}),
    (check_resume_bank, {"RESUME-NO-BANK"}),
    (check_relative_paths, {"PATH-RELATIVE"}),
)


def _suppressed(rule, line, allow_tos_suppress):
    match = SUPPRESS_RE.search(line)
    if not match or (rule.startswith("TOS-") and not allow_tos_suppress):
        return False
    return rule in re.split(r"[,\s]+", match.group(1).strip())


def redact(line):
    for pattern in SECRET_PATTERNS:
        line = pattern.sub("<redacted>", line)
    return line


def _line_hits(src, rule, severity, patterns):
    skip_comments = rule not in COMMENT_EXEMPT
    return [
        (rule, severity, i + 1)
        for i, line in enumerate(src.lines)
        if not (skip_comments and COMMENT_RE.match(line)) and any(p.search(line) for p in patterns)
    ]


def scan_source(name, text, allow_tos_suppress=False, only=None, notebook=None, precise=False):
    """precise=True leaves out the checks that guess (a `&` with no `wait`, a Popen never waited on), for callers that
    see only part of a program."""
    src = Source(name, text, notebook)
    hits = []
    for rule, severity, scope, patterns in LINE_RULES:
        if (only and rule not in only) or not scope(src):
            continue
        hits.extend(_line_hits(src, rule, severity, patterns))
    for check, check_rules in FILE_CHECKS:
        if not only or check_rules & set(only):
            hits.extend(check(src))
    if not only or GAP_RULES & set(only):
        hits.extend(gaps.check(src, precise))
    findings, seen = [], set()
    for hit in sorted(hits, key=lambda h: (SEVERITIES.index(h[1]), h[2], h[0], h[3:])):
        rule, severity, lineno, *note = hit
        if (only and rule not in only) or (rule, lineno) in seen:
            continue
        seen.add((rule, lineno))
        line = src.lines[lineno - 1] if lineno <= len(src.lines) else ""
        if _suppressed(rule, line, allow_tos_suppress):
            continue
        findings.append({
            "rule": rule,
            "severity": severity,
            "path": name,
            "line": lineno,
            "message": " ".join([MESSAGES[rule], *note]).strip(),
            "snippet": redact(line.strip())[:160],
        })
    return findings


def _excluded(rel, globs):
    parts = rel.split("/")
    return any(
        fnmatch.fnmatch(rel, g) or any(fnmatch.fnmatch(p, g) for p in parts) or rel.startswith(g.rstrip("/") + "/")
        for g in globs
    )


def iter_files(root, excludes):
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not _excluded((rel_dir / d).as_posix(), excludes)
        )
        for filename in sorted(filenames):
            rel = (rel_dir / filename).as_posix()
            if Path(filename).suffix.lower() in SCAN_EXTS and not _excluded(rel, excludes):
                yield Path(dirpath) / filename, rel


def audit(root, excludes=(), allow_tos_suppress=False):
    findings, scanned = [], 0
    for path, rel in iter_files(root, list(excludes)):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        findings.extend(scan_source(rel, text, allow_tos_suppress))
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["path"], f["line"], f["rule"]))
    return findings, scanned


EXIT_USAGE = 64  # bad arguments or path; 2 is reserved for CRITICAL findings


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def exit_code(findings, strict=False):
    severities = {f["severity"] for f in findings}
    if "CRITICAL" in severities:
        return 2
    if "HIGH" in severities or (strict and "MEDIUM" in severities):
        return 1
    return 0


def render_text(findings, counts, scanned, code):
    out = []
    for f in findings:
        snippet = f["snippet"].encode("ascii", "backslashreplace").decode("ascii")
        out.append(f"{f['severity']:<9} {f['rule']:<16} {f['path']}:{f['line']}  {f['message']}")
        if snippet:
            out.append(f"{'':<27}> {snippet}")
    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES)
    out.append(f"Summary: {summary} across {scanned} files -> exit {code}")
    return "\n".join(out)


def main(argv=None):
    parser = _Parser(description="Audit a project for molab TOS and operational-safety issues.")
    parser.add_argument("path")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    parser.add_argument("--strict", action="store_true", help="exit 1 on MEDIUM findings too")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths (repeatable)")
    parser.add_argument("--allow-tos-suppress", action="store_true", help="honour '# molab-ok:' on TOS-* rules")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")  # non-ASCII file names on a cp1252 console
    root = Path(args.path).resolve()
    if not root.exists():
        parser.error(f"path not found: {args.path}")
    findings, scanned = audit(root, args.exclude, args.allow_tos_suppress)
    code = exit_code(findings, args.strict)
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    if args.json:
        report = {"root": str(root), "files_scanned": scanned, "counts": counts, "exit_code": code, "findings": findings}
        print(json.dumps(report, indent=2))
    else:
        print(render_text(findings, counts, scanned, code))
    return code


if __name__ == "__main__":
    sys.exit(main())
