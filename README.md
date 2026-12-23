# molab-compliance

[![ci](https://github.com/PEEXR/molab-compliance/actions/workflows/ci.yml/badge.svg)](https://github.com/PEEXR/molab-compliance/actions/workflows/ci.yml)

A Claude Code plugin and portable Agent Skill that keeps agent-written code inside marimo **molab**'s Terms of Service and away from the operational traps that kill long-running jobs.

- **Guard:** a `PreToolUse` hook. It blocks bannable or kernel-killing tool calls (tunnels, `nohup`, kernel restarts, `pkill -f`, CRLF shell scripts, hardcoded tokens) *before* they run.
- **Auditor:** a deterministic scanner for existing repos. It covers 18 rules across TOS, kernel safety, Windows transport and resumability. A clean scan means "no known pattern found", not "allowed under the terms" (see below).
- **Watcher:** `molab_watch.py` reads kernel status and files through the marimo server, never the kernel, so it is safe while a long cell runs.
- **Skill:** hard rules, pre-flight and audit workflows, and references for the molab TOS, how cells and the scratchpad behave, and field-tested gotchas. It works in Claude Code, Antigravity, OpenCode and Hermes Agent.

## The one thing to know before running a long job on molab

**A scratchpad call to a busy kernel stops the running cell.** The call (`execute-code.sh`, `marimo pair execute`) queues behind the cell; after about a minute of silence the stream closes, and the server interrupts the kernel on disconnect. The cell gets `KeyboardInterrupt`, even one the user started from the editor (verified on molab, marimo 0.25.2, 2026-12-10). So:

- check `molab_watch.py status` first and send code only when it says `idle`;
- start long cells with `ctx.enqueue_command(ExecuteCellsCommand(...))` (or let the user press Run), not `ctx.run_cell`;
- watch a running job with `molab_watch.py read --tail N` / `ls`, never with scratchpad calls or timers.

The full story, with notebook layout and reconnect traps, is in [`references/cells.md`](skills/molab-compliance/references/cells.md).

## Install (one command)

**macOS / Linux / WSL / Git Bash**

```bash
curl -fsSL https://raw.githubusercontent.com/PEEXR/molab-compliance/main/install.sh | bash
```

**Windows (PowerShell 5.1 or 7)**

```powershell
irm https://raw.githubusercontent.com/PEEXR/molab-compliance/main/install.ps1 | iex
```

Then restart Claude Code.

### What the installer does

1. **Checks dependencies and installs what's missing.**
   - It needs **Python 3.10+**. The scripts use only the standard library, so there are no pip packages.
   - On Windows it also needs **Git for Windows** for the hook's bash and for git.
   - If the plugin will be fetched from GitHub, it needs **git**.
   - It installs anything missing with the platform's package manager:

   | Platform | Package manager |
   | --- | --- |
   | macOS | Homebrew |
   | Debian / Ubuntu | apt |
   | Fedora / RHEL | dnf, yum |
   | Arch | pacman |
   | openSUSE | zypper |
   | Alpine | apk |
   | Windows | winget, scoop |

   It uses `sudo` only when it isn't already root.
2. **Installs the Claude Code plugin** (skill + guard hooks) with `claude plugin install molab-compliance --marketplace PEEXR/molab-compliance`, if the `claude` CLI is on your PATH.
3. **Copies the skill** to `~/.agents/skills/molab-compliance` for other agent harnesses. It also copies to `~/.claude/skills` if the plugin wasn't installed.
4. **Runs a self-check.** The auditor must run cleanly, the guard must allow a benign command, and the guard must block a CRLF shell-script write.

Re-running the same command updates an existing install.

**Pinned install.** To install a release instead of `main`, use its tag in both the URL and `--ref`:

```bash
curl -fsSL https://raw.githubusercontent.com/PEEXR/molab-compliance/v1.2.0/install.sh | bash -s -- --ref v1.2.0
```

This pins the downloaded script and skill copies. The Claude Code plugin itself follows the marketplace's default branch.

### Options

```bash
curl -fsSL https://raw.githubusercontent.com/PEEXR/molab-compliance/main/install.sh | bash -s -- --no-plugin --target ~/.config/opencode/skills
```

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/PEEXR/molab-compliance/main/install.ps1))) -NoPlugin -Target C:\path\to\skills
```

| bash | PowerShell | Effect |
| --- | --- | --- |
| `--no-plugin` | `-NoPlugin` | skip the Claude Code plugin, only copy the skill |
| `--no-deps` | `-NoDeps` | report missing dependencies instead of installing them |
| `--no-claude` | `-NoClaude` | never copy the skill into `~/.claude/skills` |
| `--link` | `-Link` | symlink (bash) or directory-junction (PowerShell) instead of copying |
| `--target DIR` | `-Target DIR` | install the skill into DIR instead of the defaults (repeatable) |
| `--ref REF` | `-Ref REF` | install a branch, tag or commit instead of `main` |

Downloads land in `~/.molab-compliance` (override with `MOLAB_COMPLIANCE_HOME`).

### Other ways to install

- **Claude Code only, Python already installed:**
  `claude plugin install molab-compliance --marketplace PEEXR/molab-compliance`
- **Inside Claude Code:**
  `/plugin marketplace add PEEXR/molab-compliance`, then `/plugin install molab-compliance@molab-compliance`
- **Inspect before running:**
  download `install.sh` / `install.ps1`, read it, then run it. Run from a clone, the installer uses the clone and downloads nothing.

### Uninstall

```bash
claude plugin uninstall molab-compliance@molab-compliance
rm -rf ~/.agents/skills/molab-compliance ~/.claude/skills/molab-compliance ~/.molab-compliance
```

## Guard

Runs before every `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit` and `MultiEdit` call. It exits 2 with the reason on stderr, and Claude sees the reason and has to change approach.

| Applies | Tool | Blocks |
| --- | --- | --- |
| everywhere | `Bash`, `PowerShell`, `Monitor` | calls to `/api/kernel/restart_session`, `/api/kernel/interrupt` or `/api/kernel/shutdown`; under Git Bash on Windows, a `/marimo/...` argument without `MSYS_NO_PATHCONV=1`; `hf_`/`sk-`/`MARIMO_TOKEN` secrets in `execute-code`, `marimo pair execute` or `/api/kernel/scratchpad/run` calls; detach, tunnel, alternative-UI, keep-alive or timed-exec patterns in the code those calls send (inline, heredoc, a JSON request body, or `.py` files given as arguments, via `$(cat x.py)` or piped from `cat`, which are also checked for secrets) |
| everywhere | `Write`, `Edit`, `MultiEdit` | CRLF in `.sh`/`.bash`; hardcoded secrets in `.py`/`.sh`/`.bash`; tunnel, alternative-UI, detach or keep-alive patterns written into marimo notebooks |
| molab projects only | `Bash`, `PowerShell`, `Monitor` | ngrok, cloudflared, localtunnel (`lt`), `frpc`, `zrok`, `pinggy`, `chisel`, `tailscale funnel|serve`, or `ssh -R` run as a command; `nohup`, `crontab`, `setsid`, `disown`; detached `tmux new -d`, `screen -dm`, `systemd-run` (without `--scope`/`--wait`), `at`, `batch`; miners, password crackers and torrent clients (`xmrig`, `hashcat`, `aria2c` with a torrent or magnet, `pip install libtorrent`, ...); `pkill -f`/`--full`; unbounded loops (`while true`, `while sleep N`, `until false`, `for ((;;))`, PowerShell `while ($true)`, `python -c`/heredoc `while True`) that sleep and keep a kernel alive or run code in one |

Rules marked "molab projects only" apply when any of these holds. Otherwise those commands pass, so your web apps, bots and servers are left alone.

| Signal | Example |
| --- | --- |
| The command mentions molab or marimo | `nohup marimo run nb.py`, `execute-code.sh`, `MARIMO_TOKEN`, `/api/kernel` |
| A `.molab` marker file in the working directory or any parent | `touch .molab` at the repo root |
| A manifest in the working directory or any parent depends on marimo | `pyproject.toml`, `requirements*.txt`, `setup.cfg`, `setup.py`, `environment.yml`, `uv.lock`, `Pipfile` |
| A marimo notebook in the repo root or one directory down (the repo root is the nearest parent with `.git`) | `notebooks/pilot.py` containing `marimo.App(` |
| An environment override | `MOLAB_COMPLIANCE_ENFORCE=always` (e.g. in Claude Code `settings.json` `env`) |

The project scan runs only after a molab-only rule has matched, so ordinary commands cost nothing extra. When a block happens, the message says which signal applied.

The guard reads a command the way the shell does: it splits it into simple commands at `;`, `&&`, `|`, `$(`, newlines and the like, and looks at the program each one runs. That program can carry a path (`./ngrok`, `C:\tools\ngrok.exe`), sit behind `sudo`, `timeout 5`, `nice`, `npx`, `uv run` or `Start-Process`, or be nested in `bash -c "..."`, `eval`, `pwsh -c` or `bash <<EOF`. Words that only appear as arguments, inside quotes or in heredoc bodies are allowed (`grep -rnE "foo|ngrok" src/`, a commit message that says "nohup is banned"). A command that names a kernel endpoint counts as calling it unless its program only searches or prints text (`grep`, `git`, `echo`, `cat`, ...): `grep -rn /api/kernel/interrupt` passes, while `curl`, `python -c` or a program the guard does not know is blocked. An SSH remote command (`ssh host "ls -R"`) is not a tunnel; options after the host (`ssh host -N -R ...`) still count.

If the guard itself fails, it blocks the call only when it contains molab-sensitive text (a tunnel or detach command, `pkill`, `ssh`, a kernel endpoint, a scratchpad call, a token), with a `GUARD-ERROR` reason; any other call goes through with a "guard error" note on stderr, so one bug cannot block every tool call. A malformed payload, a missing guard script or a missing Python lets the call through. The hook launcher (`hooks/guard.sh`) picks the first interpreter that is really Python 3.10+, skipping the Windows Store stubs. Commands over 1 MB are parsed on their first megabyte; molab-sensitive text past that point blocks the call (`GUARD-LIMIT`).

## Watcher

```bash
export MARIMO_TOKEN=...   # the notebook's token; kept off the command line
python ~/.molab-compliance/skills/molab-compliance/scripts/molab_watch.py --url URL status
python ~/.molab-compliance/skills/molab-compliance/scripts/molab_watch.py --url URL --file notebook.py status
python ~/.molab-compliance/skills/molab-compliance/scripts/molab_watch.py --url URL read runs/train.log --tail 20
python ~/.molab-compliance/skills/molab-compliance/scripts/molab_watch.py --url URL ls runs
```

| `status` exit | Meaning |
| --- | --- |
| 0 | kernel idle: a scratchpad call is safe |
| 3 | a cell is running: send nothing to this kernel |
| 4 | notebook gone (HTTP 410), unreachable, or any other state |
| 2 | several sessions and none chosen, or no match (the sessions are listed) |

`status` uses the server's only session, or the one chosen with `--session ID` (checked against the list) or `--file NAME` (the notebook's path or filename). With several sessions and no choice it lists them and stops rather than guess, like marimo-pair's `execute-code.sh`. An unexpected answer (not JSON, a login page, a different shape) also gives 4, so anything but 0 means "send nothing". `read` and `ls` exit 1 on errors. It uses `GET /api/sessions`, `GET /api/kernel/status` and the file-explorer API (`/api/files/file_details`, `/api/files/list_files`), all answered by the server. Standard library only.

The token can also come from an `access_token` in the URL. It is stripped of surrounding whitespace, sent only to the `--url` host (a redirect to another host drops it), and never printed; messages show only the scheme and host. Output the console cannot encode (a tqdm bar on a cp1252 console) is printed with escapes.

## Auditor

```bash
python ~/.molab-compliance/skills/molab-compliance/scripts/audit_project.py <path> [--json] [--strict] [--exclude GLOB]... [--allow-tos-suppress]
```

| Exit | Meaning |
| --- | --- |
| 0 | clean, or only MEDIUM findings without `--strict` |
| 1 | HIGH findings, or MEDIUM with `--strict` |
| 2 | CRITICAL findings |
| 64 | bad arguments or path |

| Rule | Severity | Detects |
| --- | --- | --- |
| `TOS-TUNNEL` | CRITICAL | ngrok, cloudflared, localtunnel, bore.pub, serveo, frpc, zrok, pinggy, chisel, `tailscale funnel`/`serve`/`up`, `.launch(share=True)`, `ssh` with `-R`/`-L`/`-D` among its options (not in the remote command) |
| `TOS-DETACH` | CRITICAL | `start_new_session=True`, nohup, setsid, disown, cron/crontab, `tmux new -d`, `screen -dm`, `systemd-run` (without `--scope`/`--wait`), `at`, `batch`, a `&` that no later `wait` joins (not `&&`, `2>&1`, `&>`, `cmd1 & wait`), a `subprocess.Popen` never waited on (no `.wait()`, `.communicate()`, `.poll()`, `.returncode`, `with`, or read output; one that is returned, stored or passed on is not judged), `os.fork`, `os.P_NOWAIT`, and `daemon=True` or `.daemon = True` in non-notebook Python |
| `TOS-ALT-UI` | CRITICAL | gradio, streamlit, comfyui, TensorBoard *servers* (`tensorboard --logdir`, `tensorboard.program`, `%tensorboard`; `SummaryWriter` logging is fine), `uvicorn.run`, Flask `app.run(`, `http.server`, `socketserver`, `ThreadingHTTPServer`; `vllm serve`, `sglang`, `llama-server`, `ollama serve`, `text-generation-launcher` bound to `0.0.0.0`, `::`, a public address or a non-literal host (vLLM and text-generation-launcher default to all interfaces) |
| `TOS-ABUSE` | CRITICAL | miners (xmrig, ethminer, nbminer, t-rex, lolminer, ...), password crackers (hashcat, john with cracking options, `*2john`), torrent clients (aria2 with `.torrent`/`magnet:`/`--bt-*`, qbittorrent, transmission, rtorrent, libtorrent); as a command, an install or clone (`pip install`, `apt install`, `git clone`, `docker run`), a Python import or a dependency. Prose, comments and strings do not count |
| `TOS-SECRET` | CRITICAL | `hf_...`, `sk-...`, `MARIMO_TOKEN = "..."` literals (redacted in output) |
| `TOS-KEEPALIVE` | CRITICAL | unbounded loops that sleep and hit `/api/kernel` or execute cells |
| `TOS-SERVER` | HIGH | the same model servers bound to loopback only (the default for llama-server, ollama and sglang). A grey area: fine when used from inside the notebook and never exposed, so it is reported lower and says so |
| `KERNEL-RUNCELL` | HIGH | `ctx.run_cell(` |
| `KERNEL-RESTART` | HIGH | `/api/kernel/restart_session`, `/api/kernel/interrupt` |
| `KERNEL-TIMED-EXEC` | HIGH | `while true` loops that sleep and run code in a kernel (`execute-code`, `marimo pair execute`, `ExecuteCellsCommand`, `run_cell`, `/api/kernel/run`, `/execute` or `/scratchpad/run`), directly, through a function defined in the same file, or through a shell variable holding such a command, even when the loop can exit. Status and file-API calls that only send a token are not flagged |
| `WIN-CRLF` | HIGH | CRLF in `.sh`/`.bash`, or in `.py` files mentioning marimo/molab (data files are ignored) |
| `WIN-PATHCONV` | HIGH | a `/marimo/...` path argument in shell commands without `MSYS_NO_PATHCONV=1` (not `~/src/marimo/` or URLs) |
| `WIN-NONASCII` | HIGH | non-ASCII in `.sh`/`.bash` or `execute-code*` files |
| `PROC-PKILL-SELF` | HIGH | `pkill -f` in shell or Python |
| `HF-SNAPSHOT` | HIGH | `snapshot_download(` |
| `PATH-RELATIVE` | MEDIUM | `open("relative/path")` in `run_*.py`, `*_run.py`, `*runner*.py`, `stage*.py`, `*_stage.py` |
| `GIT-UNPINNED` | MEDIUM | `git clone` with no later `checkout`/`reset --hard` of a 7-40 char SHA, a `$VAR`/`{var}`, or a name like `COMMIT_SHA`/`pinned_rev` |
| `RESUME-NO-BANK` | MEDIUM | `run_*.py` / `*_run.py` with no HfApi, create_commit, upload_*, s3, gcs, fsspec or rsync (test files are ignored) |

Shell files and the command strings in Python calls (`subprocess.*`, `os.system`) are read the way the shell reads them, and Python with its syntax tree, so a rule word in a comment, a docstring, a message or a variable name (`batch`, `john`) does not match. Add a function named `batch` or `at` to a shell script and calls to it are skipped.

#### What a clean scan means

A clean scan means "no known pattern found". It does **not** mean the notebook is allowed under molab's terms. The scanner cannot judge what a notebook is for (file hosting, reselling compute or AI endpoints, denial-of-service tools, deepfakes), who is running it (a banned account, a restricted region), commands built at run time or started by other files, packages or tools (`systemctl`, `docker run -d`, `daemonize`, a `Popen` handed to another function), servers started by libraries, miners, crackers or torrent clients under other names, or whether a loopback model server is really only used from inside the notebook. See `references/tos-rules.md`, section 6.

Scans `.py .sh .bash .json .yml .yaml .toml` and skips `.git node_modules .venv __pycache__ dist build`. Full-line comments are ignored by every rule except `TOS-SECRET` and `WIN-NONASCII`. A clone or log message such as `raise RuntimeError("git clone failed")` doesn't count as a clone. Tests often assert on the very strings the rules look for, so consider `--exclude tests`. To suppress a false positive, put `# molab-ok: RULE_ID` on the same line. `TOS-*` rules ignore suppressions unless you pass `--allow-tos-suppress`.

## Policy sources

The skill's `references/tos-rules.md` follows the official pages and marks what is verbatim and what is derived:

- [molab restrictions on use](https://marimo.io/pages/molab/restrictions) (updated 2026-12-04)
- [Storage on molab](https://marimo.io/pages/molab/storage) (updated 2026-08-26)

This project is not affiliated with marimo. When in doubt, the official pages win.

## Development

```bash
python -m pytest -v
python skills/molab-compliance/scripts/audit_project.py . --exclude tests --strict
claude plugin validate .
```

CI runs on Ubuntu, macOS and Windows. It runs the tests, a strict self-audit, both installers, the published one-liners, and dependency installation in bare Debian, Ubuntu, Fedora and Arch containers. The scanner's regexes write keywords as one-character classes (e.g. `ngro[k]`) so its own source audits clean.

### What the guard leaves to the auditor

The guard sees one command, edit or scratchpad payload, not the whole program, so it blocks only forms a local developer almost never runs in a molab project: tunnel programs, `tailscale funnel`/`serve` (not `tailscale up`), detached `tmux`/`screen`/`systemd-run`/`at`/`batch`, and mining, cracking and torrent tools. It leaves out a trailing `&`, a `Popen` with no visible wait, and model servers (`vllm serve`, `ollama serve`, `llama-server`), which are common in local work. In notebook writes and scratchpad payloads it also blocks `os.fork`, `share=True` and abuse imports, and model servers bound beyond loopback; a daemon thread in a payload is still allowed.
