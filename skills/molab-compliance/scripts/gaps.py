"""Background work, exposure, model servers and abuse tools.

Rules in this module read commands and code structurally, so a word in a comment, a docstring or a message does not
count: shell files and the command strings inside Python calls are read with `shell.Command` (the program each simple
command runs), and Python is read with `ast`.

    TOS-DETACH   tmux/screen detached sessions, systemd-run, at/batch, a trailing `&` nobody waits for, a Popen that is
                 never waited on, os.fork, daemon threads and processes
    TOS-TUNNEL   frpc, zrok, pinggy, chisel, tailscale funnel/serve/up, a web demo launched with a public share link
    TOS-ALT-UI   model servers bound beyond loopback (vllm, sglang, llama-server, ollama, text-generation-launcher),
                 Python web servers (socketserver, ThreadingHTTPServer)
    TOS-SERVER   the same model servers bound to loopback only: a grey area, reported lower
    TOS-ABUSE    miners, torrent clients, password crackers (commands, installs, imports)

Rule words are written with one letter in brackets (`tmu[x]`), so this file does not match its own rules.
"""

import ast
import re
import shlex

import shell

CRITICAL, HIGH = "CRITICAL", "HIGH"
GAP_RULES = frozenset({"TOS-DETACH", "TOS-TUNNEL", "TOS-ALT-UI", "TOS-SERVER", "TOS-ABUSE"})
LOOPBACK = frozenset({"localhost", "ip6-localhost", "::1"})


def plain(pattern):
    return pattern.replace("[", "").replace("]", "")


def names(*patterns):
    """Command names from bracketed rule words."""
    return frozenset(plain(p) for p in patterns)


TUNNEL_COMMANDS = names("frp[c]", "zro[k]", "pingg[y]", "chise[l]")
TAILSCALE = plain("tailscal[e]")
TAILSCALE_GUARD = names("funne[l]", "serv[e]")  # `tailscale up` only joins a network: audit, but never block it
TAILSCALE_ALL = TAILSCALE_GUARD | {"up"}

MINERS = names(
    "xmri[g]", "xmr-sta[k]", "ethmine[r]", "nbmine[r]", "t-re[x]", "lolmine[r]", "phoenixmine[r]", "gmine[r]",
    "teamredmine[r]", "nanomine[r]", "cpumine[r]", "cpumine[r]-multi", "cgmine[r]", "bfgmine[r]", "minerd",
    "srbmine[r]", "srbmine[r]-multi", "bzmine[r]", "ccmine[r]", "kawpowmine[r]",
)
CRACKERS = names("hashca[t]", "johntheripper", "ophcrac[k]", "fcrackzi[p]", "pdfcrac[k]", "aircrack-n[g]")
TORRENT_CLIENTS = names(
    "qbittorren[t]", "qbittorrent-no[x]", "transmission-cl[i]", "transmission-daemo[n]", "transmission-remot[e]",
    "transmission-gt[k]", "transmission-q[t]", "rtorren[t]", "delug[e]d", "webtorren[t]",
    "webtorrent-cl[i]", "ctorren[t]",
)
TORRENT_LIBS = names("libtorren[t]", "python-libtorren[t]", "qbittorrent-ap[i]", "transmission-rp[c]")
TORRENT_MODULES = names("libtorren[t]", "qbittorrentap[i]", "transmission_rp[c]")
ABUSE_COMMANDS = MINERS | CRACKERS | TORRENT_CLIENTS
INSTALLED_NAMES = ABUSE_COMMANDS | TORRENT_LIBS
INSTALLERS = frozenset(
    "apt apt-get aptitude dnf yum zypper pacman apk brew snap pip pip3 pipx uv conda mamba npm pnpm yarn cargo docker "
    "podman git".split()
)
INSTALL_VERBS = frozenset({"install", "add", "i", "pull", "run", "create"})
JOHN_OPTIONS = ("--wordlist", "--format", "--incremental", "--show", "--single", "--rules", "--pot", "--session",
                "--restore", "--loopback", "--external", "--mask")
ARIA_TORRENT_OPTIONS = ("--bt-", "--seed-", "--follow-torrent", "--enable-dht", "--torrent-file", "--select-file")
SERVER_MODULES = ("vllm.entrypoints", "sglang.launch_server", "llama_cpp.server")
# Where each model server listens when no host is given.
DEFAULT_ALL, DEFAULT_LOOPBACK = True, False
WAITERS = frozenset({"wait", "communicate", "poll", "returncode", "stdout", "stderr"})
SUBPROCESS_CALLS = frozenset({"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"})
SHELL_STRING_CALLS = frozenset({"subprocess.getoutput", "subprocess.getstatusoutput", "os.system", "os.popen"})
OS_CALLS = frozenset({"system", "popen"})
PY_HINT_RE = re.compile(
    r"subprocess|\bos\b|\bpty\b|asyncio|daemo[n]|launch|socketserve[r]|HTTPServe[r]|libtorren[t]|qbittorrentap[i]"
    r"|transmission_rp[c]|P_NOWAIT|Popen"
)
SH_FUNCTION_RE = re.compile(r"^\s*(?:function\s+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)\s*\(\s*\))", re.M)
ENV_RE = re.compile(r"^OLLAMA_HOS[T]=(.*)$")
PACKAGE_END_RE = re.compile(r"[=<>~!;\[@:]")
MANIFEST_DEP_RE = re.compile(r"""["'](%s)(?=[\s"'<>=~!;\[,])""" % "|".join(sorted(TORRENT_LIBS)))
SCRIPT_HEADER_RE = re.compile(r"^# /// script\s*$(.*?)^# ///\s*$", re.M | re.S)

NOTE_SERVER_LOOPBACK = "(bound to loopback only)"
NOTE_SERVER_PUBLIC = "(bound beyond loopback: %s)"


# Program names the guard looks at, as plain text (used to decide whether a call is worth a second look).
GUARD_WORDS = sorted(
    TUNNEL_COMMANDS | ABUSE_COMMANDS | {plain("tmu[x]"), plain("systemd-ru[n]"), TAILSCALE}
)


def _first_arg(args):
    return next((a for a in args if not a.startswith("-")), "")


# systemd-run options that take a separate value, so that value is not mistaken for the program.
SYSTEMD_VALUE_OPTS = {"-p", "--property", "-u", "--unit", "-E", "--setenv", "-M", "--machine", "-H", "--host", "--slice", "--description"}


def _systemd_waits(args):
    """True when systemd-run stays in the foreground: --scope, --wait, --pty/-t, --pipe/-P, --shell/-S."""
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a in SYSTEMD_VALUE_OPTS:
            skip = True
        elif not a.startswith("-") or a == "--":
            return False
        elif a in ("--scope", "--wait", "--pty", "--pipe", "--shell") or re.fullmatch(r"-[A-Za-z]*[tPS][A-Za-z]*", a):
            return True
    return False


def host_of(value):
    """The host in `0.0.0.0`, `127.0.0.1:8000`, `[::1]:8080`, `http://localhost:11434`, `:11434` (empty = all)."""
    value = re.sub(r"^\w+://", "", value.strip())
    if value.startswith("["):
        return value[1:value.index("]")] if "]" in value else value[1:]
    if value.count(":") == 1:
        return value.split(":")[0]
    return value


def is_loopback(host):
    host = host.strip().lower()
    return host in LOOPBACK or bool(re.fullmatch(r"127(?:\.\d{1,3}){3}", host))


def _server_hit(segment, default_all, env):
    """A model server: loopback only is a grey area (TOS-SERVER); anything else, a bind to all interfaces, a public
    address or a host that is not a literal, exposes the box (TOS-ALT-UI). `default_all`: it listens on all
    interfaces when no host is given."""
    values = segment.option_value({"--host", "--hostname"})
    if not values and segment.word == "ollama" and "OLLAMA_HOST" in env:
        values = [env["OLLAMA_HOST"]]
    if values:
        host = host_of(values[-1])
    else:
        host = "" if default_all else "127.0.0.1"
    if is_loopback(host):
        return "TOS-SERVER", HIGH, NOTE_SERVER_LOOPBACK, False
    return "TOS-ALT-UI", CRITICAL, NOTE_SERVER_PUBLIC % (host or "all interfaces"), True


def _model_server(segment, env):
    word, args = segment.word, segment.args
    if word == "vllm" and _first_arg(args) == "serve" or word.startswith("vllm.entrypoints"):
        return _server_hit(segment, DEFAULT_ALL, env)
    if word == "sglang" and _first_arg(args) in ("serve", "launch_server") or word.startswith("sglang.launch_server"):
        return _server_hit(segment, DEFAULT_LOOPBACK, env)
    if word in ("llama-server", "llama-server.exe") or word.startswith("llama_cpp.server"):
        return _server_hit(segment, DEFAULT_LOOPBACK, env)
    if word == "ollama" and _first_arg(args) == "serve":
        return _server_hit(segment, DEFAULT_LOOPBACK, env)
    if word == "text-generation-launcher":
        return _server_hit(segment, DEFAULT_ALL, env)
    return None


def _flag_letters(args):
    return {ch for a in args if a.startswith("-") and not a.startswith("--") for ch in a[1:]}


def _tmux_detached(args):
    skip, sub = False, ""
    for a in args:
        if skip:
            skip = False
        elif a in ("-L", "-S", "-f", "-c", "-T"):
            skip = True
        elif not a.startswith("-"):
            sub = a
            break
    return sub in ("new", "new-session", "neww", "new-window") and "d" in _flag_letters(args)


def _installed_name(arg):
    arg = arg.strip().lower().rstrip("/")
    if arg.startswith("-") or not arg:
        return ""
    arg = arg.rsplit("/", 1)[-1]
    arg = PACKAGE_END_RE.split(arg, 1)[0]
    return arg[:-4] if arg.endswith(".git") else arg


def _abuse(segment):
    word, args = segment.word, segment.args
    if word in ABUSE_COMMANDS or word.endswith("2john"):
        return True
    if word == "john":
        return any(a.startswith(JOHN_OPTIONS) or a.startswith(("-w=", "-w:")) for a in args)
    if word in ("aria2c", "aria2"):
        return any(a.endswith(".torrent") or a.startswith("magnet:") or a.startswith(ARIA_TORRENT_OPTIONS) for a in args)
    if word in INSTALLERS:  # `git commit -m "..."` or `pip uninstall x` do not count: it must fetch or install
        verbs = {"clone"} if word == "git" else INSTALL_VERBS
        if verbs & set(args) or (word == "pacman" and any(a.startswith("-S") for a in args)):
            return any(_installed_name(a) in INSTALLED_NAMES for a in args)
    return False


def segment_hits(segment, env=None, guard=False):
    """(rule, severity, note) for one simple command. With guard=True only the forms a local developer would almost
    never run in a molab project: tunnel programs, detached sessions, mining, cracking and torrent tools."""
    env = env if env is not None else {}
    word, args = segment.word, segment.args
    hits = []  # (rule, severity, note, guard)
    if word in TUNNEL_COMMANDS:
        hits.append(("TOS-TUNNEL", CRITICAL, "", True))
    elif word == TAILSCALE and _first_arg(args) in TAILSCALE_ALL:
        hits.append(("TOS-TUNNEL", CRITICAL, "Tailscale exposes or joins the box to a network.", _first_arg(args) in TAILSCALE_GUARD))
    if word == plain("tmu[x]") and _tmux_detached(args):
        hits.append(("TOS-DETACH", CRITICAL, "Detached tmux session.", True))
    elif word == plain("scree[n]") and _flag_letters(args) & set("dD") and "m" in _flag_letters(args):
        hits.append(("TOS-DETACH", CRITICAL, "Detached screen session.", True))
    elif word == plain("systemd-ru[n]") and not _systemd_waits(args):
        hits.append(("TOS-DETACH", CRITICAL, "systemd-run starts a transient background unit.", True))
    elif word == plain("a[t]") and args and not {"-l", "-d", "-r", "-c", "-V"} & set(args):
        hits.append(("TOS-DETACH", CRITICAL, "Scheduled job.", True))
    elif word == plain("batc[h]"):
        hits.append(("TOS-DETACH", CRITICAL, "Scheduled job.", True))
    if not guard:
        server = _model_server(segment, env)
        if server:
            hits.append(server)
    if _abuse(segment):
        hits.append(("TOS-ABUSE", CRITICAL, "", True))
    return [(rule, severity, note) for rule, severity, note, in_guard in hits if in_guard or not guard]


def _track_env(segment, env):
    for token in segment.tokens:
        match = ENV_RE.match(token)
        if match:
            env["OLLAMA_HOST"] = match.group(1)


def command_hits(command, skip=frozenset()):
    """(segment, rule, severity, note) for every simple command in a shell.Command."""
    env, out = {}, []
    for segment in command.segments:
        _track_env(segment, env)
        if segment.word in skip:
            continue
        out += [(segment, *hit) for hit in segment_hits(segment, env)]
    return out


def background_ops(text):
    """Offsets of the `&` operators in a shell command that run something in the background and are never followed by
    a `wait`: `cmd &` at the end of a script, not `cmd1 & wait`, `a && b`, `2>&1`, `&>file` or `|&`."""
    marks = []
    items, _, _ = shell.scan(text, marks)
    waits = [k for k, (kind, value) in enumerate(items) if kind == "word" and value == "wait" and _starts_command(items, k)]
    last_wait = max(waits, default=-1)
    return [
        marks[k] for k, (kind, value) in enumerate(items)
        if kind == "op" and value == "&" and k > 0 and items[k - 1] != ("op", "|") and k > last_wait
    ]


def _starts_command(items, k):
    return k == 0 or items[k - 1][0] == "op" or items[k - 1] in (("word", "then"), ("word", "do"), ("word", "else"))


def _line(text, offset):
    return text.count("\n", 0, offset) + 1


# --- shell files ---------------------------------------------------------------------------------------------------


def _shell_file(src, precise):
    defined = {m.group(1) or m.group(2) for m in SH_FUNCTION_RE.finditer(src.text)}
    hits = [
        (rule, severity, _line(src.text, segment.offset), note)
        for segment, rule, severity, note in command_hits(shell.Command(src.text), frozenset(defined))
    ]
    if not precise:
        hits += [("TOS-DETACH", CRITICAL, _line(src.text, off), "Background `&` that nothing waits for.")
                 for off in background_ops(src.text)]
    return hits


# --- Python --------------------------------------------------------------------------------------------------------


class _Python:
    def __init__(self, tree):
        self.tree = tree
        self.modules, self.functions = {}, {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.modules[alias.asname or alias.name.split(".")[0]] = alias.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    self.functions[alias.asname or alias.name] = (node.module.split(".")[0], alias.name)
        self.parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        self.waited = self._waited()

    def canonical(self, func):
        """`subprocess.run`, `os.system` ... for a call target, whatever the import alias."""
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in self.modules:
            return f"{self.modules[func.value.id]}.{func.attr}"
        if isinstance(func, ast.Name) and func.id in self.functions:
            return ".".join(self.functions[func.id])
        return None

    def _waited(self):
        """Expressions whose process is waited on, polled, read to the end or used as a context manager."""
        waited = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute) and node.attr in WAITERS:
                waited.add(ast.unparse(node.value))
            elif isinstance(node, ast.withitem):
                waited.add(ast.unparse(node.context_expr))
        return waited

    def popen_unwaited(self, call):
        parent = self.parents.get(call)
        if isinstance(parent, ast.Expr):
            return True
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is call:
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            keys = [ast.unparse(t) for t in targets if isinstance(t, (ast.Name, ast.Attribute))]
            return bool(keys) and len(keys) == len(targets) and not any(k in self.waited for k in keys)
        return False  # waited on in place, a context manager, returned, stored or passed on: not judged


def _text_of(node):
    """A command written as a literal: a string, or a list of strings (anything computed becomes `$X`)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(p.value if isinstance(p, ast.Constant) else "$X" for p in node.values)
    if isinstance(node, (ast.List, ast.Tuple)):
        parts = [_text_of(e) for e in node.elts]
        return [p if isinstance(p, str) else "$X" for p in parts]
    return None


def _call_command(call, kind):
    """The shell text a subprocess / os call runs, if it is written out in the source."""
    args = call.args
    if kind == "asyncio.create_subprocess_exec":
        parts = [_text_of(a) for a in args]
        return shlex.join(p if isinstance(p, str) else "$X" for p in parts) if parts else None
    if not args:
        return None
    text = _text_of(args[0])
    if isinstance(text, list):
        text = shlex.join(text)
    return text


def _has_true(call, name):
    return any(k.arg == name and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords)


def _python(src, precise):
    tree = src.tree() if PY_HINT_RE.search(src.text) else None
    if tree is None:
        return []
    info, hits, env = _Python(tree), [], {}
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 1)
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root == "socketserver":
                    hits.append(("TOS-ALT-UI", CRITICAL, line, "Python socket server."))
                if root in TORRENT_MODULES:
                    hits.append(("TOS-ABUSE", CRITICAL, line, ""))
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            root = node.module.split(".")[0]
            if root == "socketserver":
                hits.append(("TOS-ALT-UI", CRITICAL, line, "Python socket server."))
            if root in TORRENT_MODULES:
                hits.append(("TOS-ABUSE", CRITICAL, line, ""))
        elif isinstance(node, ast.Name) and node.id == "ThreadingHTTPServer":
            hits.append(("TOS-ALT-UI", CRITICAL, line, "Python web server."))
        elif isinstance(node, ast.Attribute) and node.attr == "ThreadingHTTPServer":
            hits.append(("TOS-ALT-UI", CRITICAL, line, "Python web server."))
        elif isinstance(node, ast.Attribute) and node.attr == "P_NOWAIT":
            hits.append(("TOS-DETACH", CRITICAL, line, "os.spawn with P_NOWAIT starts a background process."))
        elif isinstance(node, ast.Assign) and not src.notebook and _daemon_flag(node):
            hits.append(("TOS-DETACH", CRITICAL, line, "Daemon thread or process."))
        elif isinstance(node, ast.Call):
            hits += _call_hits(node, info, src, precise, env)
    return hits


def _daemon_flag(node):
    """Assigning True to a `daemon` attribute, on a thread object or in a thread subclass."""
    if not (isinstance(node.value, ast.Constant) and node.value.value is True):
        return False
    return any(
        (isinstance(t, ast.Attribute) and t.attr == "daemon") or (isinstance(t, ast.Name) and t.id == "daemon")
        for t in node.targets
    )


def _call_hits(call, info, src, precise, env):
    hits, line = [], call.lineno
    canonical = info.canonical(call.func)
    if not src.notebook and _has_true(call, "daemon"):
        hits.append(("TOS-DETACH", CRITICAL, line, "Daemon thread or process."))
    if isinstance(call.func, ast.Attribute) and call.func.attr == "launch" and _has_true(call, "share"):
        hits.append(("TOS-TUNNEL", CRITICAL, line, "A public share link exposes the app to outside traffic."))
    if canonical in ("os.fork", "os.forkpty", "pty.fork"):
        hits.append(("TOS-DETACH", CRITICAL, line, "fork leaves a child process running."))
    module, _, func = (canonical or "").partition(".")
    runs = (
        (module == "subprocess" and func in SUBPROCESS_CALLS)
        or (module == "os" and func in OS_CALLS)
        or canonical in ("asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec")
    )
    if not runs:
        return hits
    text = _call_command(call, canonical)
    if text:
        for segment, rule, severity, note in command_hits(shell.Command(text)):
            hits.append((rule, severity, line, note))
        if not precise and (module == "os" or _has_true(call, "shell")):
            hits += [("TOS-DETACH", CRITICAL, line, "Background `&` that nothing waits for.") for _ in background_ops(text)[:1]]
    if not precise and canonical == "subprocess.Popen" and info.popen_unwaited(call):
        hits.append(("TOS-DETACH", CRITICAL, line, "Popen that is never waited on keeps running after the cell."))
    return hits


# --- manifests -----------------------------------------------------------------------------------------------------


def _manifest(src):
    """Torrent libraries in pyproject.toml dependencies or a notebook's inline script header."""
    hits = []
    if src.ext == ".toml":
        for i, line in enumerate(src.lines):
            if not line.lstrip().startswith("#") and MANIFEST_DEP_RE.search(line.lower()):
                hits.append(("TOS-ABUSE", CRITICAL, i + 1, ""))
    elif src.ext == ".py":
        for header in SCRIPT_HEADER_RE.finditer(src.text):
            for k, line in enumerate(header.group(1).split("\n")):
                if MANIFEST_DEP_RE.search(line.lstrip("# ").lower()):
                    hits.append(("TOS-ABUSE", CRITICAL, _line(src.text, header.start(1)) + k, ""))
    return hits


def check(src, precise=False):
    """(rule, severity, line, note) for a source file. precise=True leaves out the checks that guess (a `&` with no
    `wait`, a Popen that is never waited on): the guard sees one cell or one edit, not the whole program."""
    if src.ext == ".py":
        return _python(src, precise) + _manifest(src)
    if src.ext in (".sh", ".bash"):
        return _shell_file(src, precise)
    if src.ext == ".toml":
        return _manifest(src)
    return []
