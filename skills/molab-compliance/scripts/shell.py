"""Reading shell commands the way the shell does.

One scanner walks a command once and finds its quoted strings, comments, heredocs and the operators between simple
commands. Two views come from it:

- `Command` gives the simple commands: the program each one runs (behind `sudo`, `timeout 5`, `uv run` ...), its
  arguments with quotes resolved, its heredoc bodies, and commands nested in `bash -c "..."`, `eval` or `bash <<EOF`.
- `blank` gives the text with quoted strings and comments turned into spaces, character for character, so line-based
  rules can look for keywords (`while`, `do`, `done`) without being fooled by text that only mentions them.

It also reads PowerShell well enough for these rules: quotes and `#` comments work the same way.
"""

import re

# Where a new simple command can start, as a prefix for line-based rules run on `blank` text.
COMMAND_START = r"(?:^|[;&|(){}!`]|\b(?:then|do|else|elif|if|while|until)\b)\s*"

# Words that run the next word as the command: `sudo X`, `timeout 5 X`, `nice -n 5 X`, `npx X`.
WRAPPERS = frozenset(
    {"sudo", "doas", "exec", "env", "command", "builtin", "nice", "ionice", "time", "timeout", "xargs", "stdbuf",
     "npx", "pnpx", "bunx", "uvx", "caffeinate", "chrt", "taskset"}
)
KEYWORDS = frozenset({"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "case", "esac"})
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
POWERSHELLS = frozenset({"powershell", "pwsh"})
PYTHON_RE = re.compile(r"python[\d.]*|py")

SPECIAL_RE = re.compile(r"""[\s\\'"#<>$;&|()`{}]""")
HEREDOC_RE = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_][\w.-]*)\1")
PARAM_RE = re.compile(r"\$\{[^}\n]*\}")
ASSIGNMENT_RE = re.compile(r"^[A-Za-z_]\w*=")
NUMBER_RE = re.compile(r"^\d[\w.:]*$")
MAX_DEPTH = 3


def _blank_span(blank, start, end, fill=" "):
    for k in range(start, end):
        if blank[k] != "\n":
            blank[k] = fill


def scan(text, marks=None):
    """Returns (items, heredocs, blank). items are ("word", text), ("op", operator) and ("heredoc", index) in order;
    heredocs holds the bodies; blank is the text with quoted strings and comments made spaces (same length).
    If `marks` is a list, it gets the offset in `text` where each item starts (parallel to items)."""
    blank = list(text)
    items, heredocs, pending = [], [], []
    word, in_word, start = [], False, 0
    i, n = 0, len(text)

    def add(item, offset):
        items.append(item)
        if marks is not None:
            marks.append(offset)

    def end_word():
        nonlocal word, in_word
        if in_word:
            add(("word", "".join(word)), start)
        word, in_word = [], False

    def op(value, size):
        end_word()
        add(("op", value), i)
        return i + size

    while i < n:
        if not in_word:
            start = i
        match = SPECIAL_RE.search(text, i)
        j = match.start() if match else n
        if j > i:
            word.append(text[i:j])
            in_word, i = True, j
            if i >= n:
                break
        c = text[i]
        if c == "\n":
            i = op("\n", 1)
            for tag in pending:  # heredoc bodies start on the next line
                body = []
                while i < n:
                    end = text.find("\n", i)
                    end = n if end < 0 else end
                    line, i = text[i:end], end + 1
                    if line.strip() == tag:
                        break
                    body.append(line)
                heredocs.append("\n".join(body))
            pending = []
        elif c.isspace():
            end_word()
            i += 1
        elif c == "\\":  # kept as written, so Windows paths survive (`C:\tools\x.exe`); `\;` is not an operator
            escaped = text[i + 1:i + 2]
            if escaped not in ("\n", ""):
                word.append(c + escaped)
                in_word = True
                if not escaped.isalnum():
                    _blank_span(blank, i + 1, i + 2, "_")
            i += 2
        elif c == "'":
            end = text.find("'", i + 1)
            end = n if end < 0 else end
            word.append(text[i + 1:end])
            in_word = True
            _blank_span(blank, i + 1, end)
            i = end + 1
        elif c == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            end = min(end, n)
            word.append(text[i + 1:end])
            in_word = True
            _blank_span(blank, i + 1, end)
            i = end + 1
        elif c == "#" and not in_word:  # a comment runs to the end of the line
            end = text.find("\n", i)
            end = n if end < 0 else end
            _blank_span(blank, i, end)
            i = end
        elif c == "<" and text.startswith("<<<", i):
            end_word()
            add(("word", "<<<"), i)
            i += 3
        elif c == "<" and HEREDOC_RE.match(text, i):
            heredoc = HEREDOC_RE.match(text, i)
            end_word()
            add(("heredoc", len(heredocs) + len(pending)), i)
            pending.append(heredoc.group(2))
            i = heredoc.end()
        elif c in "<>":  # a redirection is part of the word: `2>&1`, `>&2`
            size = 2 if text[i + 1:i + 2] == "&" else 1
            word.append(text[i:i + size])
            in_word, i = True, i + size
        elif c == "$":
            param = PARAM_RE.match(text, i)
            if param:
                word.append(param.group())
                in_word, i = True, param.end()
            elif text.startswith("$(", i):
                i = op("$(", 2)
            else:
                word.append("$")
                in_word, i = True, i + 1
        elif c == "&":
            if text.startswith("&&", i):
                i = op("&&", 2)
            elif text.startswith("&>", i):
                word.append("&>")
                in_word, i = True, i + 2
            else:
                i = op("&", 1)
        elif c == "|":
            i = op("||", 2) if text.startswith("||", i) else op("|", 1)
        elif c == "{" and (in_word or not text[i + 1:i + 2].isspace()):
            word.append(c)
            in_word, i = True, i + 1
        elif c == "}" and in_word:
            word.append(c)
            i += 1
        else:  # ; ( ) ` { }
            i = op(c, 1)
    end_word()
    heredocs.extend("" for _ in pending)
    return items, heredocs, "".join(blank)


def blank(text):
    """The text with quoted strings and comments made spaces, keeping every other character in place."""
    return scan(text)[2]


def base(word):
    """The program name of a command word: `/usr/local/bin/X`, `./X`, `C:\\tools\\X.exe` -> `x`."""
    name = re.split(r"[\\/]", word.strip())[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


class Segment:
    """One simple command: the wrappers in front of it, its program name, and its arguments (quotes resolved)."""

    def __init__(self, tokens, heredocs, piped_from=None, wrappers=WRAPPERS):
        self.tokens = tokens
        self.heredocs = heredocs
        self.offset = 0  # where the command starts in the text it was read from (set by Command)
        self.piped_from = piped_from  # the segment whose output is this one's stdin (`cat x.py | ...`)
        self.wrappers = []
        i = 0
        while i < len(tokens):
            token, name = tokens[i], base(tokens[i])
            if token in KEYWORDS or ASSIGNMENT_RE.match(token):
                i += 1
            elif name in wrappers:
                self.wrappers.append(name)
                i += 1
                while i < len(tokens) and (tokens[i].startswith("-") or NUMBER_RE.match(tokens[i])):
                    i += 1
            else:
                break
        self.word = base(tokens[i]) if i < len(tokens) else ""
        self.args = tokens[i + 1:]
        self._unwrap()

    def _unwrap(self):
        """`uv run X`, `uv tool run X`, `python -m X` and PowerShell `Start-Process X` run X."""
        for _ in range(MAX_DEPTH):
            args = self.args
            if self.word == "uv" and args[:1] == ["run"]:
                rest = args[1:]
            elif self.word == "uv" and args[:2] == ["tool", "run"]:
                rest = args[2:]
            elif PYTHON_RE.fullmatch(self.word) and args[:1] == ["-m"]:
                rest = args[1:]
            elif self.word in ("start-process", "saps"):
                program = self.option_value({"-filepath"})
                positional = [a for i, a in enumerate(args) if not a.startswith("-")
                              and (i == 0 or args[i - 1].lower() not in ("-filepath", "-argumentlist"))]
                listed = " ".join(self.option_value({"-argumentlist"})).split()
                rest = (program[:1] or positional[:1]) + listed + positional[1:]
            else:
                return
            while rest and rest[0].startswith("-"):
                rest = rest[1:]
            if not rest:
                return
            self.word, self.args = base(rest[0]), rest[1:]

    def option_value(self, names):
        """Values given to any of these options: `-d X`, `-dX` (two-letter names), `--data=X`; compared lowercased."""
        values = []
        for i, arg in enumerate(self.args):
            low = arg.lower()
            if low in names and i + 1 < len(self.args):
                values.append(self.args[i + 1])
            elif "=" in arg and low.split("=", 1)[0] in names:
                values.append(arg.split("=", 1)[1])
            elif len(arg) > 2 and not low.startswith("--") and low[:2] in names:
                values.append(arg[2:])
        return values


class Command:
    """A command read into simple commands (`segments`), including those nested in `bash -c "..."`, `eval`,
    `pwsh -c` and `bash <<EOF`. `texts()` is the command and each nested command; `python_code()` is the code run by
    `python -c` or `python <<EOF`."""

    def __init__(self, text, wrappers=WRAPPERS, depth=0):
        marks = []
        items, heredocs, _ = scan(text, marks)
        marks.append(len(text))
        self.text = text
        self.segments, self.nested, self.python = [], [], []
        tokens, docs, separator, previous, first = [], [], None, None, 0
        for index, (kind, value) in enumerate([*items, ("op", None)]):
            if kind == "word":
                if not tokens:
                    first = marks[index]
                tokens.append(value)
            elif kind == "heredoc":
                docs.append(heredocs[value])
            else:
                if tokens:
                    segment = Segment(tokens, docs, previous if separator == "|" else None, wrappers)
                    segment.offset = first
                    self.segments.append(segment)
                    self.python += _python_code(segment)
                    if depth < MAX_DEPTH:
                        for inner_text in _nested_commands(segment):
                            inner = Command(inner_text, wrappers, depth + 1)
                            for nested_segment in inner.segments:
                                nested_segment.offset = first  # inner offsets are into the inner text
                            self.nested.append(inner)
                            self.segments += inner.segments
                    previous = segment
                tokens, docs, separator = [], [], value

    def texts(self):
        yield self.text
        for inner in self.nested:
            yield from inner.texts()

    def python_code(self):
        yield from self.python
        for inner in self.nested:
            yield from inner.python_code()


def _nested_commands(segment):
    word, args = segment.word, segment.args
    if word in SHELLS:
        for i, arg in enumerate(args):
            if (re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", arg) or arg == "<<<") and i + 1 < len(args):
                return [args[i + 1]]
        if not any(not a.startswith("-") for a in args):  # `bash <<EOF`: the heredoc is the script
            return segment.heredocs
    elif word in POWERSHELLS:
        for i, arg in enumerate(args):
            if arg.lower() in ("-c", "-command") and i + 1 < len(args):
                return [" ".join(args[i + 1:])]
    elif word == "eval" and args:
        return [" ".join(args)]
    return []


def _python_code(segment):
    """Python run straight from the command line: `python -c CODE`, `python <<EOF`, `python - <<EOF`."""
    if not PYTHON_RE.fullmatch(segment.word):
        return []
    for i, arg in enumerate(segment.args):
        if arg == "-c" and i + 1 < len(segment.args):
            return [segment.args[i + 1]]
    if not any(not a.startswith("-") for a in segment.args):
        return segment.heredocs
    return []
