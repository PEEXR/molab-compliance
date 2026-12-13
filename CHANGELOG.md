# Changelog

## Unreleased

### Added
- **`references/cells.md`:** how cells, the scratchpad and the kernel interact on molab. Covers why a scratchpad call to a busy kernel stops the running cell (stream closes after about a minute; the server interrupts the kernel on disconnect), how to start a long cell with `enqueue_command` (0.25.x and newer signatures; `/api/kernel/run` is refused on molab since 2026-12-10), notebook layout, read-only monitoring, reconnected and duplicated notebooks, and small API traps.
- **`scripts/molab_watch.py`:** `status` (exit 0 only when idle), `read --tail N` and `ls` through the server, never the kernel. `status` uses the only session or the one chosen with `--session` / `--file`, and lists the sessions instead of guessing when there are several (exit 2). Standard library only, with tests.
- **The REST scratchpad endpoint is covered:** `/api/kernel/scratchpad/run` counts as a scratchpad call in the guard (payload and secret checks) and as running code for `KERNEL-TIMED-EXEC`.
- **More field notes in `references/gotchas.md`:** Windows transport (base64 uploads, emoji and backslash traps, CRLF loops, WSL bash), sandbox expiry and partial persistence, box-local done-markers, gVisor and process limits, thread caps, Hugging Face pagination and quota, and package pitfalls (`packages.add` pulling torch, transformers 5 with old protobuf).
- **`KERNEL-TIMED-EXEC` (HIGH):** a `while true` loop that sleeps and runs code in a marimo kernel, directly, through a function defined in the same file (shell, including one-line functions, or Python), or through a shell variable holding such a command (`EXE=.../execute-code.sh`), even when the loop has an exit. `TOS-KEEPALIVE` only catches loops with no exit, so a polling loop that ran a script in each notebook every few minutes, with an `exit` for the all-down case, passed. Wait-until-idle loops, loops that only read files, and loops that merely send a marimo token to the status or file API are not flagged. Functions named `_` (every marimo cell) are ignored.
- **The guard checks scratchpad payloads.** For `execute-code` / `marimo pair execute` calls, the code sent (inline or heredoc, plus `.py` files given as arguments on the command line itself; file names inside the payload refer to the remote box and are not read locally) is checked like notebook code for detach, tunnel, alternative-UI, keep-alive and timed-exec patterns; payload files are also checked for secrets. A daemon thread in the payload is allowed (it dies with the kernel); `start_new_session=True` is not.
- **The guard covers the `Monitor` tool**, which runs shell commands as long-lived watchers. Shell commands are now also checked for keep-alive and timed-exec loops (molab projects only).

### Fixed
- **Nested shell loops:** a loop body ran only to the first `done`, so an inner `while read ...; done` hid the outer loop's `sleep`. Bodies now run from the loop line to the `done` that closes its `do` (which may sit on its own line), counting nested loops and ignoring `do`/`done` in comments, strings and arguments (`echo all done`).
- **`GIT-UNPINNED`** accepts option flags between `checkout`/`reset --hard`/`switch --detach` and the pin, e.g. `git checkout -q <sha>` and `['git', 'checkout', '-q', REPO_SHA]`.
- **`TOS-SECRET`** no longer flags a marimo token assigned from a variable (`="$2"`, `='${TOKEN}'`).
- **The `/marimo/` path rule blocked ordinary commands everywhere**, e.g. `ls ~/src/marimo/docs` or a `git clone` of the marimo repository, on every OS and in PowerShell. It now needs a path that starts with `/marimo/`, and the guard applies it only under Git Bash on Windows, where the rewrite happens.
- **Hook launcher:** a missing guard script (bad `CLAUDE_PLUGIN_ROOT`, or `MSYS_NO_PATHCONV=1` with the fallback path) made Python exit 2 and blocked every tool call. It now warns and lets calls through, and passes Windows Python a `C:/` path.
- **Installers no longer delete their own source** when `--target`/`-Target` is the checkout's `skills/` folder or the folder above a checkout named `molab-compliance`.
- **`install.ps1`** run through `irm | iex` no longer leaves `$ErrorActionPreference = 'Stop'` and `$ProgressPreference` set in your session.
- **`molab_watch.py`:** a token with a trailing newline, or one in the URL's query, is no longer printed in error messages, and the token is not forwarded on a redirect to another host. `read` prints logs with characters the console cannot encode instead of reporting "could not reach". Unexpected responses give the documented exit codes instead of a traceback. `--session` is checked against the session list.

## 1.1.2 - 2026-12-11

### Fixed
- **The guard failed open on payloads that start with a UTF-8 byte-order mark.** Windows PowerShell 5.1 adds a BOM to piped input when `$OutputEncoding` is UTF-8, as it is on GitHub's Windows runners. The guard now strips a leading BOM.
- The `install.ps1` self-check now includes the guard's real exit code when it fails.

## 1.1.1 - 2026-12-11

### Fixed
- **`install.ps1` failed under Windows PowerShell 5.1**, the default `powershell.exe` on Windows 10/11. 5.1 turns a program's stderr output into a terminating error when `$ErrorActionPreference` is `Stop`, so the self-check aborted with a red `NativeCommandError` after the plugin was already installed. Python detection (Store stubs) and winget could hit the same problem. External programs now run with stop-on-error temporarily off; PowerShell's own commands still stop on errors.
- **Both installers fall back** to `claude plugin marketplace add` + `claude plugin install` when one-step `install --marketplace` isn't available in an older Claude Code.

### CI
- The installers now also run under Windows PowerShell 5.1, both from a checkout and as `irm | iex`. The local test suite runs the PowerShell installer under both `pwsh` and `powershell`.

## 1.1.0 - 2026-12-11

### Changed
- **Guard is scoped to molab projects** for tunnel, `ssh -R`, `nohup`/`crontab`/`setsid`/`disown` and `pkill -f` rules. A project counts as molab if any of these holds:
  - the command mentions molab/marimo
  - the project or a parent folder has a `.molab` marker file or a manifest that depends on marimo
  - there's a marimo notebook in the repo root or one level down
  - `MOLAB_COMPLIANCE_ENFORCE=always` is set

  Kernel restart/interrupt, `/marimo/` path conversion, secrets and CRLF rules still apply everywhere. Block messages name the signal that applied.
- **`TOS-ALT-UI`:** flags TensorBoard only when its server is launched (`tensorboard --logdir`, `tensorboard.program`, `%tensorboard`). `SummaryWriter` logging and `tensorboard` dependencies are no longer flagged.
- **`TOS-TUNNEL`:** parses `ssh` options up to the destination host, so `ssh host "ls -lR"` and `ssh -p 2222 host 'cp -R a b'` pass, while `-R`/`-L`/`-D` (including combined forms like `-fNR`) are still caught.
- **`GIT-UNPINNED`:** a pin must be a 7-40 char SHA, a `$VAR`/`{var}`, or a name like `COMMIT_SHA`/`pinned_rev`, so `git checkout previous` no longer counts. Commented-out clones and clone error/log messages are ignored.
- **`WIN-CRLF`:** checks `.sh`/`.bash`, plus `.py` files that mention marimo/molab. JSON, YAML and TOML data files are ignored. The message points at `core.autocrlf` and `.gitattributes`.
- **`RESUME-NO-BANK` and `PATH-RELATIVE`:** files in `tests/`/`test/` directories and `test_*.py` files are skipped.
- **Line rules:** full-line comments are skipped, except by `TOS-SECRET` and `WIN-NONASCII`.

## 1.0.0 - 2026-12-11

Initial release: PreToolUse guard, 15-rule auditor, portable skill, one-command installers with dependency handling, cross-platform CI.
