import argparse
import ast
import fnmatch
import json
import os
import re
import sys
from pathlib import Path

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM")
SCAN_EXTS = {".py", ".sh", ".bash", ".json", ".yml", ".yaml", ".toml"}
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "build"}
SHELL_EXTS = {".sh", ".bash"}
CODE_EXTS = SHELL_EXTS | {".py"}
TEST_DIRS = {"tests", "test"}
COMMENT_EXEMPT = {"TOS-SECRET", "WIN-NONASCII"}
MAX_BYTES = 5_000_000

TUNNEL_WORDS = ("ngro[k]", "cloudflare[d]", "localtunne[l]")
SECRET_PATTERNS = (
    re.compile(r"\bhf_[A-Za-z0-9]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"""MARIMO_TOKEN["']?\]?\s*=\s*["'](?![$%{])[^"'\s]+["']"""),
)
KERNEL_RESTART_RE = re.compile(r"/api/kernel/(?:restart_session|interrupt)\b")
PATHCONV_RE = re.compile(r"(?:^|[\s=:\"'\[(,])/marim[o]/")  # a path that starts with /marimo/, not ~/src/marimo/
PATHCONV_FIX = "MSYS_NO_PATHCONV=1"

NOTEBOOK_RE = re.compile(r"^\s*import marimo\b|\bmarimo\.App\(|^@app\.cell", re.M)
RUNNER_NAME_RE = re.compile(r"^(?:run_\w*|\w*_run)\.py$")
STAGE_NAME_RE = re.compile(r"^(?:run_\w*|\w*_run|\w*runner\w*|stage\w*|\w*_stage)\.py$")
SUPPRESS_RE = re.compile(r"#\s*molab-ok:\s*([A-Za-z0-9_,\s-]+)")
COMMENT_RE = re.compile(r"^\s*#")
MESSAGE_RE = re.compile(r"\b(?:raise|print|echo|logger\.\w+|logging\.\w+|warnings\.warn)\b")
SHELL_CALL_RE = re.compile(r"\b(?:bash|subprocess|os\.system|execute-code|pair\s+execute)\b|\.sh\b")
LOOP_RE = re.compile(r"^(\s*)while\s+(?:True|1|true|:)(?=[\s:;]|$)")
KEEPALIVE_TARGET_RE = re.compile(r"/api/kernel|keep.?alive|ExecuteCellsCommand|run_cell|execute-code|pair\s+execute", re.I)
LOOP_EXIT_RE = re.compile(r"\b(?:break|return|exit)\b")
# Running code in a kernel. A marimo token alone is not: read-only status and file-API calls send it too.
KERNEL_EXEC_RE = re.compile(
    r"execute-code|execute_code|pair\s+execute|ExecuteCellsCommand|\brun_cell\b|/api/kernel/(?:run|execute|scratchpad/run)\b"
)
SH_FUNC_RE = re.compile(r"^(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\)\s*\{?\s*(?:#.*)?$")
SH_FUNC_ONELINE_RE = re.compile(r"^(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\)\s*\{(.*)\}\s*;?\s*(?:#.*)?$")
SH_VAR_RE = re.compile(r"^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)=(.*)$")
PY_FUNC_RE = re.compile(r"^(\s*)(?:async\s+)?def\s+(\w+)\s*\(")
# do/done count only as keywords: at the start of a command, after `;`, outside quotes and comments.
SH_DO_RE = re.compile(r"(?:^|;)\s*do\b")
SH_DONE_RE = re.compile(r"(?:^|;)\s*done\b")
SH_QUOTED_RE = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
SH_COMMENT_RE = re.compile(r"(?:^|\s)#.*$")
SLEEP_RE = re.compile(r"\bsleep\b")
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
        return any(self._forwards(text[m.end():]) for m in self.start_re.finditer(text))

    def _forwards(self, rest):
        skip = False
        for token in (t.strip(TOKEN_STRIP) for t in rest.split()):
            if not token:
                continue
            if skip:
                skip = False
                continue
            if not token.startswith("-") or token == "-":
                return False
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


def is_notebook(text):
    return bool(NOTEBOOK_RE.search(text))


def _any(src):
    return True


def _code(src):
    return src.ext in CODE_EXTS


def _py(src):
    return src.ext == ".py"


def _standalone_py(src):
    return src.ext == ".py" and not src.notebook


def _uses_flask(src):
    return bool(re.search(r"\bflas[k]\b", src.text, re.I))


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
        re.compile(r"\b(?:nohu[p]|setsi[d]|diso[w]n|cro[n](?:tab)?)\b"),
    )),
    ("TOS-DETACH", "CRITICAL", _standalone_py, (re.compile(r"\bdaemon\s*=\s*True"),)),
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
    ("PROC-PKILL-SELF", "HIGH", _code, (re.compile(r"\bpkill\s+(?:-\S+\s+)*-[A-Za-z]*f\b"),)),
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


def _sh_code(line):
    """A shell line without quoted strings and comments, for keyword counting."""
    return SH_COMMENT_RE.sub("", SH_QUOTED_RE.sub("''", line))


def _loop_body(src, start, indent):
    if src.ext == ".py":
        body = [src.lines[start]]
        for line in src.lines[start + 1:]:
            if line.strip() and len(line) - len(line.lstrip()) <= indent:
                break
            body.append(line)
        return body
    # Shell: the body runs from the loop line to the `done` that closes its `do`, which may be on a later line
    # (`while true` / `do`) and may enclose nested loops.
    body, depth, opened = [], 0, False
    for line in src.lines[start:]:
        body.append(line)
        if COMMENT_RE.match(line):
            continue
        code = _sh_code(line)
        opens, closes = len(SH_DO_RE.findall(code)), len(SH_DONE_RE.findall(code))
        depth += opens - closes
        opened = opened or opens > 0
        if opened and depth <= 0:
            break
    return body


def _exec_variables(src):
    """Shell variables assigned a kernel-execution command, e.g. EXE=".../execute-code.sh"."""
    if src.ext == ".py":
        return set()
    names = set()
    for line in src.lines:
        match = SH_VAR_RE.match(line)
        if match and KERNEL_EXEC_RE.search(match.group(2)):
            names.add(match.group(1))
    return names


def _runs_code(text, exec_vars):
    return bool(KERNEL_EXEC_RE.search(text)) or any(re.search(r"\$\{?%s\b" % re.escape(v), text) for v in exec_vars)


def _kernel_exec_functions(src, exec_vars):
    """Names of functions in this file whose body runs code in a marimo kernel."""
    names = set()
    for i, line in enumerate(src.lines):
        if src.ext == ".py":
            match = PY_FUNC_RE.match(line)
            if not match:
                continue
            indent, name, body = len(match.group(1)), match.group(2), []
            for nxt in src.lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                body.append(nxt)
        else:
            if line[:1].isspace():
                continue
            one = SH_FUNC_ONELINE_RE.match(line.strip())
            match = one or SH_FUNC_RE.match(line.strip())
            if not match:
                continue
            name, body = match.group(1), []
            if one:
                body.append(one.group(2))
            else:
                for nxt in src.lines[i + 1:]:
                    if nxt.startswith("}"):
                        break
                    body.append(nxt)
        # marimo cells are all `def _():`; a name like `_` would match any throwaway variable in a loop body
        if len(name.strip("_")) < 2:
            continue
        if _runs_code("\n".join(body), exec_vars):
            names.add(name)
    return names


def check_keepalive(src):
    if src.ext not in CODE_EXTS:
        return []
    hits = []
    exec_vars = exec_funcs = None
    for i, line in enumerate(src.lines):
        match = LOOP_RE.match(line)
        if not match:
            continue
        body = "\n".join(_loop_body(src, i, len(match.group(1))))
        if not SLEEP_RE.search(body):
            continue
        if KEEPALIVE_TARGET_RE.search(body) and not LOOP_EXIT_RE.search(body):
            hits.append(("TOS-KEEPALIVE", "CRITICAL", i + 1))
            continue
        if exec_funcs is None:
            exec_vars = _exec_variables(src)
            exec_funcs = _kernel_exec_functions(src, exec_vars)
        calls = any(re.search(r"(?<![\w.$-])%s\b" % re.escape(name), body) for name in exec_funcs)
        if _runs_code(body, exec_vars) or calls:
            hits.append(("KERNEL-TIMED-EXEC", "HIGH", i + 1))
    return hits


def check_git_unpinned(src):
    hits = []
    for i, line in enumerate(src.lines):
        match = CLONE_RE.search(line)
        if not match or COMMENT_RE.match(line) or MESSAGE_RE.search(line):
            continue
        rest = line[match.end():] + "\n" + "\n".join(src.lines[i + 1:])
        if not PIN_RE.search(rest):
            hits.append(("GIT-UNPINNED", "MEDIUM", i + 1))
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
    try:
        tree = ast.parse(src.text)
    except (SyntaxError, ValueError):
        return []
    return [
        ("PATH-RELATIVE", "MEDIUM", node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and _is_open(node.func) and node.args and _relative_literal(node.args[0])
    ]


FILE_CHECKS = (check_crlf, check_pathconv, check_keepalive, check_git_unpinned, check_resume_bank, check_relative_paths)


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


def scan_source(name, text, allow_tos_suppress=False, only=None, notebook=None):
    src = Source(name, text, notebook)
    hits = []
    for rule, severity, scope, patterns in LINE_RULES:
        if (only and rule not in only) or not scope(src):
            continue
        hits.extend(_line_hits(src, rule, severity, patterns))
    for check in FILE_CHECKS:
        hits.extend(check(src))
    findings, seen = [], set()
    for rule, severity, lineno in sorted(hits, key=lambda h: (SEVERITIES.index(h[1]), h[2], h[0])):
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
            "message": MESSAGES[rule],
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
    parser = argparse.ArgumentParser(description="Audit a project for molab TOS and operational-safety issues.")
    parser.add_argument("path")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    parser.add_argument("--strict", action="store_true", help="exit 1 on MEDIUM findings too")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths (repeatable)")
    parser.add_argument("--allow-tos-suppress", action="store_true", help="honour '# molab-ok:' on TOS-* rules")
    args = parser.parse_args(argv)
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
