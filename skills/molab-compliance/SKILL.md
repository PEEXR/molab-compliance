---
name: molab-compliance
description: Enforces marimo molab Terms of Service and operational safety. Use whenever writing, launching or monitoring code that runs on molab or in marimo notebooks, calling execute-code.sh or marimo pair, running GPU notebook jobs, or auditing a repository for molab compliance, TOS violations, Windows transport traps, kernel-killing calls or resumability gaps.
---

# molab Compliance

molab bans accounts without notice for abuse and terminates notebooks for non-interactive use. A ban deletes the account and its data after 14 days. These rules protect the user's account and their running jobs.

The scripts live next to this file. Run them by absolute path from any directory:

```bash
python <this-skill-dir>/scripts/audit_project.py <target> --strict
```

On Windows, use `py` if `python` is missing.

## Hard rules (non-negotiable)

1. **Foreground, visible cells only.** Never create:
   - detached or background processes (`nohup`, `setsid`, `disown`, `start_new_session=True`, `tmux new -d`, `screen -dm`, `systemd-run` (without `--scope`/`--wait`), `at`/`batch`, a trailing `&` nobody waits for, a `Popen` that is never waited on, `os.fork`, daemon threads or processes)
   - SSH sessions, cron or crontab entries, file watchers
   - tunnels or proxies (ngrok, cloudflared, localtunnel, frpc, zrok, pinggy, chisel, `tailscale funnel|serve|up`, a Gradio `share=True` link, reverse SSH)
   - alternative UIs (ComfyUI, Gradio, Streamlit, TensorBoard, Jupyter)
   - file, media or model servers reachable from outside (a Python web server, `vllm serve`, `llama-server`, `ollama serve` bound to `0.0.0.0` or a public address)
   - cryptocurrency miners, torrent or peer-to-peer clients, password crackers
   - proxies for molab AI endpoints
   - automated keep-alives
2. **Never stop, restart or interrupt a running job** without explicit user permission. Never call `/api/kernel/restart_session` or `/api/kernel/interrupt` yourself. If the user wants it, they trigger it.
3. **Never send a scratchpad call to a busy kernel.** Before `execute-code.sh` or `marimo pair execute`, check the kernel and continue only on `idle`: `python <skill-dir>/scripts/molab_watch.py --url URL status` exits 0 only then. A call to a busy kernel stops the running cell (`references/cells.md`). Watch a running job with `molab_watch.py read --tail N` / `ls`, never with scratchpad calls.
4. **Secrets** go in molab's Secrets panel (`.env`) or scratchpad `os.environ`. Never put them in cells, scripts or payloads.
5. **Any job over 1 hour must be resumable.** Each finished unit is written atomically and banked off-box right away (Hugging Face, S3/GCS). Box-local setup `.done` markers are never restored. Each session re-runs setup.

A model server bound to loopback only and used from inside the notebook is a grey area, not a clear violation. Tell the user it is a judgement call, keep it on loopback, and stop it with the job.

If the user asks for something that breaks rules 1 or 4, refuse that part, explain the TOS risk, and offer the compliant alternative (e.g. `mo.ui` instead of Gradio, banking to HF instead of serving files). Never look for a workaround to a block from the pre-execution guard. Fix the code instead.

## Workflow A: new code / pre-flight gate

Before launching a run cell, uploading scripts, or sending a long payload:

0. **Account check.** Ask the user: "Has this molab account, or any account you use, ever been banned or suspended on molab?" If the answer is yes, stop. Do not launch anything. Using another account, or someone else's, is likely "circumventing abuse enforcement" (derived from the restrictions page, not quoted from it), which is itself bannable. Tell the user that the page gives 14 calendar days after a suspension to file an appeal (the form is linked on the restrictions page), and that they can ask marimo support. Never suggest a workaround: no second account, no borrowed account, no new email, no VPN.
1. Run `python <skill-dir>/scripts/audit_project.py <target_path> --strict`.
2. Fix every `CRITICAL` and `HIGH` finding. Fix `MEDIUM` findings, or state why each one is acceptable.
3. Check the launch plan by hand:
   - A tools cell holds definitions only. A separate `<prefix>_run` cell does the work.
   - The run is queued with `ctx.enqueue_command(ExecuteCellsCommand(...))`, not `ctx.run_cell`.
   - Code goes over with `marimo pair execute --file`, ASCII only, under ~30 KB per payload.
   - Paths are anchored with `Path(__file__)`, and outputs are written atomically and banked per unit.
   - The kernel status is `idle` (`molab_watch.py status` exits 0).
   - Old `<prefix>_run` cells on a reconnected notebook are deleted before any upstream cell runs.
4. Re-run the audit until the exit code is `0`.
5. A clean audit means "no known pattern found". It does not mean the notebook is allowed under the terms (see "What a clean scan does not mean").

## Workflow B: audit an existing project

1. Run `python <skill-dir>/scripts/audit_project.py <repo_path> --json` and parse the findings.
2. Open every flagged file and confirm each finding is real (the patterns are deterministic and can over-match).
3. Inspect notebooks and runners by hand for gaps the scanner can't see:
   - missing off-box banking, or banking only at the end of a run
   - unpinned git commits and unpinned package versions
   - stale tests that no longer match the runner
   - relative paths and CWD assumptions
   - a missing `tools_cell` / `<prefix>_run` split, or run cells that re-trigger on reconnect
   - setup markers restored from remote storage
   - polling loops that could act as keep-alives
   - the things the scanner cannot judge (see "What a clean scan does not mean")
4. Report findings ranked `CRITICAL` > `HIGH` > `MEDIUM`. For each one give `file:line`, the rule ID, why it matters on molab, and a concrete patch (diff or replacement code).

## Audit rules

| Severity | Rules |
| --- | --- |
| CRITICAL (exit 2) | `TOS-TUNNEL`, `TOS-DETACH`, `TOS-ALT-UI`, `TOS-ABUSE`, `TOS-SECRET`, `TOS-KEEPALIVE` |
| HIGH (exit 1) | `TOS-SERVER`, `KERNEL-RUNCELL`, `KERNEL-RESTART`, `KERNEL-TIMED-EXEC`, `WIN-CRLF`, `WIN-PATHCONV`, `WIN-NONASCII`, `PROC-PKILL-SELF`, `HF-SNAPSHOT` |
| MEDIUM (exit 1 with `--strict`) | `PATH-RELATIVE`, `GIT-UNPINNED`, `RESUME-NO-BANK` |

What the newer rules match (commands are read like a shell reads them, Python with its syntax tree, so words in comments, docs and strings do not count):

- `TOS-DETACH`: `tmux new -d`, `screen -dm`, `systemd-run` (without `--scope`/`--wait`), `at`, `batch`; a `&` at the end of a command that no later `wait` joins; a `subprocess.Popen` that is never waited on (no `.wait()`, `.communicate()`, `.poll()`, `.returncode`, `with`, or reading its output); `os.fork`; daemon threads and processes in non-notebook code (`daemon=True`, `.daemon = True`).
- `TOS-TUNNEL`: also `frpc`, `zrok`, `pinggy`, `chisel`, `tailscale funnel|serve|up`, and `.launch(share=True)`.
- `TOS-ALT-UI`: also model servers (`vllm serve`, `sglang`, `llama-server`, `ollama serve`, `text-generation-launcher`) bound to `0.0.0.0`, `::`, a public address or a host that is not a literal loopback (vLLM and text-generation-launcher listen on all interfaces when no host is given), and Python `socketserver` / `ThreadingHTTPServer`.
- `TOS-SERVER` (HIGH): the same model servers bound to loopback only (the default for llama-server, ollama and sglang). Grey area: judge it, do not just delete it.
- `TOS-ABUSE`: miners (xmrig, ethminer, nbminer, t-rex, lolminer, ...), torrent clients (aria2 with torrents or magnets, qbittorrent, transmission, rtorrent, libtorrent), password crackers (hashcat, john, `*2john`), run, installed (`pip install`, `apt install`, `git clone`, `docker run`) or imported.

Options: `--json`, `--strict`, `--exclude GLOB` (repeatable), `--allow-tos-suppress`. Exit 64 means bad arguments or a missing path, not findings.

A false positive can be suppressed on its own line with `# molab-ok: RULE_ID`. `TOS-*` suppressions are ignored unless `--allow-tos-suppress` is passed. Only pass that flag when the user confirms the match is not a TOS issue (e.g. documentation text).

## What a clean scan does not mean

A clean scan means "no known pattern found". It is not a statement that the work is allowed under molab's terms. The scanner cannot judge:

- what a notebook is for: file hosting, reselling compute or AI endpoints, denial-of-service tools, deepfakes or "subjectively problematic" media, and use from a restricted region or by a banned account
- commands built at run time (`cmd = "tm" + "ux"`, `getattr`, base64, a downloaded script), or run from another file, an installed package or a notebook's `!` line
- processes started by other means: `systemctl`, `service`, `docker run -d`, tools like `daemonize`, a `Popen` handed to another function or stored in a list, Jupyter or marimo magics, YAML, JSON or TOML that names commands
- servers started by libraries (FastAPI or Flask apps run by another tool, `mo.ui` wrappers), and whether a "loopback" server is really only used from inside the notebook
- miners, crackers or torrent clients under another name or built from source, and unusual cracking tools (`hydra`, `crunch` and similar are too common as words to match)
- PEP 723 script headers for rules other than `TOS-ABUSE`, and tests, docs or comments (skipped on purpose)

Treat the scan as a floor. Read the code for what it does.

## Pre-execution guard (Claude Code plugin)

When installed as a plugin, `scripts/pre_exec_guard.py` runs before each `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit` and `MultiEdit` call. It blocks (exit 2) on:
- **everywhere:**
  - kernel restart/interrupt/shutdown calls (a grep or commit message that names the endpoint is fine)
  - under Git Bash on Windows, `/marimo/...` arguments without `MSYS_NO_PATHCONV=1`
  - secrets in scratchpad calls (`execute-code`, `marimo pair execute`, `POST /api/kernel/scratchpad/run`)
  - detach, tunnel, alternative-UI, keep-alive and timed-exec patterns in the code a scratchpad call sends (inline, heredoc, a JSON request body, or a `.py` file given as an argument or piped in)
  - CRLF written to shell scripts
  - hardcoded secrets in code
  - TOS patterns written into marimo notebooks (including detached sessions, `os.fork`, `share=True`, model servers beyond loopback and abuse tools). A `Popen` with no visible wait, a trailing `&`, a loopback-only model server and `tailscale up` are not blocked: the guard sees one edit or one cell, not the whole program, and those forms are common in local work. The auditor reports them.
- **only in molab projects:** tunnels (also `frpc`, `zrok`, `pinggy`, `chisel`, `tailscale funnel|serve`), `ssh -R`, `nohup`/`crontab`/`setsid`/`disown`, detached sessions (`tmux new -d`, `screen -dm`, `systemd-run` (without `--scope`/`--wait`), `at`/`batch`), mining, cracking and torrent tools, `pkill -f`, and timed loops that keep a kernel alive or run code in one, wherever the command sits (after `&&`, in `bash -c "..."`, behind `sudo`/`timeout`, as `./ngrok`). Words inside quotes, heredoc bodies and arguments do not count. A project counts as molab if any of these holds:
  - the command mentions molab/marimo
  - the project or a parent folder has a `.molab` marker file or a manifest that depends on marimo
  - there's a marimo notebook in the repo root or one level down
  - `MOLAB_COMPLIANCE_ENFORCE=always` is set

When it blocks, read the reason and change the approach. If a molab project isn't detected, suggest the user add an empty `.molab` file at its root.

## References

- `references/tos-rules.md`: the official restrictions and storage/secrets policy, verbatim vs derived. Read it for any question about what is allowed.
- `references/cells.md`: how cells, the scratchpad and the kernel interact. Read it before starting or watching a long job: why a call to a busy kernel stops the cell, how to start a long cell (`enqueue_command`), notebook layout, read-only monitoring, reconnected notebooks.
- `scripts/molab_watch.py`: kernel status and file reads through the server, never the kernel (`status`, `read --tail N`, `ls`). Safe while a cell runs.
- `references/gotchas.md`: read it when hitting Windows transport problems, HTTP 410 / sandbox death, reconnect issues, process control, gVisor, Hugging Face limits, or package/CUDA build failures.
