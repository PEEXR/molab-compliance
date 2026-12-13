# molab-compliance

[![ci](https://github.com/PEEXR/molab-compliance/actions/workflows/ci.yml/badge.svg)](https://github.com/PEEXR/molab-compliance/actions/workflows/ci.yml)

A Claude Code plugin and portable Agent Skill that keeps agent-written code inside marimo **molab**'s Terms of Service and away from the operational traps that kill long-running jobs.

- **Guard:** a `PreToolUse` hook. It blocks bannable or kernel-killing tool calls (tunnels, `nohup`, kernel restarts, `pkill -f`, CRLF shell scripts, hardcoded tokens) *before* they run.
- **Auditor:** a deterministic scanner for existing repos. It covers 16 rules across TOS, kernel safety, Windows transport and resumability.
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
curl -fsSL https://raw.githubusercontent.com/PEEXR/molab-compliance/v1.1.2/install.sh | bash -s -- --ref v1.1.2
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
| everywhere | `Bash`, `PowerShell`, `Monitor` | `/api/kernel/restart_session` and `/api/kernel/interrupt`; under Git Bash on Windows, a `/marimo/...` path without `MSYS_NO_PATHCONV=1`; `hf_`/`sk-` secrets in `execute-code`, `marimo pair execute` or `/api/kernel/scratchpad/run` calls; detach, tunnel, alternative-UI, keep-alive or timed-exec patterns in the code those calls send (inline or heredoc, plus `.py` files named on the command line, which are also checked for secrets) |
| everywhere | `Write`, `Edit`, `MultiEdit` | CRLF in `.sh`/`.bash`; hardcoded secrets in `.py`/`.sh`/`.bash`; tunnel, alternative-UI, detach or keep-alive patterns written into marimo notebooks |
| molab projects only | `Bash`, `PowerShell`, `Monitor` | ngrok, cloudflared, localtunnel, or `ssh -R` at command position; `nohup`, `crontab`, `setsid`, `disown`; `pkill -f`; `while true` loops that sleep and keep a kernel alive or run code in one |

Rules marked "molab projects only" apply when any of these holds. Otherwise those commands pass, so your web apps, bots and servers are left alone.

| Signal | Example |
| --- | --- |
| The command mentions molab or marimo | `nohup marimo run nb.py`, `execute-code.sh`, `MARIMO_TOKEN`, `/api/kernel` |
| A `.molab` marker file in the working directory or any parent | `touch .molab` at the repo root |
| A manifest in the working directory or any parent depends on marimo | `pyproject.toml`, `requirements*.txt`, `setup.cfg`, `setup.py`, `environment.yml`, `uv.lock`, `Pipfile` |
| A marimo notebook in the repo root or one directory down | `notebooks/pilot.py` containing `marimo.App(` |
| An environment override | `MOLAB_COMPLIANCE_ENFORCE=always` (e.g. in Claude Code `settings.json` `env`) |

The project scan runs only after a molab-only rule has matched, so ordinary commands cost nothing extra. When a block happens, the message says which signal applied.

Words that only appear as arguments are allowed (for example `grep -rn ngrok src/`). So are SSH options after the remote host (`ssh host "ls -lR"`) and a malformed hook payload. The hook launcher (`hooks/guard.sh`) picks the first interpreter that is really Python 3.10+, skipping the Windows Store stubs. If Python or the guard script is missing, it warns and lets the call through.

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

| Rule | Severity | Detects |
| --- | --- | --- |
| `TOS-TUNNEL` | CRITICAL | ngrok, cloudflared, localtunnel, bore.pub, serveo, `ssh` with `-R`/`-L`/`-D` among its options (not in the remote command) |
| `TOS-DETACH` | CRITICAL | `start_new_session=True`, nohup, setsid, disown, cron/crontab, `daemon=True` in non-notebook Python |
| `TOS-ALT-UI` | CRITICAL | gradio, streamlit, comfyui, TensorBoard *servers* (`tensorboard --logdir`, `tensorboard.program`, `%tensorboard`; `SummaryWriter` logging is fine), `uvicorn.run`, Flask `app.run(`, `http.server` |
| `TOS-SECRET` | CRITICAL | `hf_...`, `sk-...`, `MARIMO_TOKEN = "..."` literals (redacted in output) |
| `TOS-KEEPALIVE` | CRITICAL | unbounded loops that sleep and hit `/api/kernel` or execute cells |
| `KERNEL-RUNCELL` | HIGH | `ctx.run_cell(` |
| `KERNEL-RESTART` | HIGH | `/api/kernel/restart_session`, `/api/kernel/interrupt` |
| `KERNEL-TIMED-EXEC` | HIGH | `while true` loops that sleep and run code in a kernel (`execute-code`, `marimo pair execute`, `ExecuteCellsCommand`, `run_cell`, `/api/kernel/run`, `/execute` or `/scratchpad/run`), directly, through a function defined in the same file, or through a shell variable holding such a command, even when the loop can exit. Status and file-API calls that only send a token are not flagged |
| `WIN-CRLF` | HIGH | CRLF in `.sh`/`.bash`, or in `.py` files mentioning marimo/molab (data files are ignored) |
| `WIN-PATHCONV` | HIGH | a `/marimo/...` path in shell commands without `MSYS_NO_PATHCONV=1` (not `~/src/marimo/` or URLs) |
| `WIN-NONASCII` | HIGH | non-ASCII in `.sh`/`.bash` or `execute-code*` files |
| `PROC-PKILL-SELF` | HIGH | `pkill -f` in shell or Python |
| `HF-SNAPSHOT` | HIGH | `snapshot_download(` |
| `PATH-RELATIVE` | MEDIUM | `open("relative/path")` in `run_*.py`, `*_run.py`, `*runner*.py`, `stage*.py`, `*_stage.py` |
| `GIT-UNPINNED` | MEDIUM | `git clone` with no later `checkout`/`reset --hard` of a 7-40 char SHA, a `$VAR`/`{var}`, or a name like `COMMIT_SHA`/`pinned_rev` |
| `RESUME-NO-BANK` | MEDIUM | `run_*.py` / `*_run.py` with no HfApi, create_commit, upload_*, s3, gcs, fsspec or rsync (test files are ignored) |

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
