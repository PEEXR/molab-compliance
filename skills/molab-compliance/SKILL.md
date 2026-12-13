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
   - detached processes (`nohup`, `setsid`, `disown`, `start_new_session=True`, daemon workers)
   - SSH sessions, cron or crontab entries, file watchers
   - tunnels or proxies (ngrok, cloudflared, localtunnel, reverse SSH)
   - alternative UIs (ComfyUI, Gradio, Streamlit, TensorBoard, Jupyter)
   - file or media servers
   - proxies for molab AI endpoints
   - automated keep-alives
2. **Never stop, restart or interrupt a running job** without explicit user permission. Never call `/api/kernel/restart_session` or `/api/kernel/interrupt` yourself. If the user wants it, they trigger it.
3. **Never send a scratchpad call to a busy kernel.** Before `execute-code.sh` or `marimo pair execute`, check the kernel and continue only on `idle`: `python <skill-dir>/scripts/molab_watch.py --url URL status` exits 0 only then. A call to a busy kernel stops the running cell (`references/cells.md`). Watch a running job with `molab_watch.py read --tail N` / `ls`, never with scratchpad calls.
4. **Secrets** go in molab's Secrets panel (`.env`) or scratchpad `os.environ`. Never put them in cells, scripts or payloads.
5. **Any job over 1 hour must be resumable.** Each finished unit is written atomically and banked off-box right away (Hugging Face, S3/GCS). Box-local setup `.done` markers are never restored. Each session re-runs setup.

If the user asks for something that breaks rules 1 or 4, refuse that part, explain the TOS risk, and offer the compliant alternative (e.g. `mo.ui` instead of Gradio, banking to HF instead of serving files). Never look for a workaround to a block from the pre-execution guard. Fix the code instead.

## Workflow A: new code / pre-flight gate

Before launching a run cell, uploading scripts, or sending a long payload:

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
4. Report findings ranked `CRITICAL` > `HIGH` > `MEDIUM`. For each one give `file:line`, the rule ID, why it matters on molab, and a concrete patch (diff or replacement code).

## Audit rules

| Severity | Rules |
| --- | --- |
| CRITICAL (exit 2) | `TOS-TUNNEL`, `TOS-DETACH`, `TOS-ALT-UI`, `TOS-SECRET`, `TOS-KEEPALIVE` |
| HIGH (exit 1) | `KERNEL-RUNCELL`, `KERNEL-RESTART`, `KERNEL-TIMED-EXEC`, `WIN-CRLF`, `WIN-PATHCONV`, `WIN-NONASCII`, `PROC-PKILL-SELF`, `HF-SNAPSHOT` |
| MEDIUM (exit 1 with `--strict`) | `PATH-RELATIVE`, `GIT-UNPINNED`, `RESUME-NO-BANK` |

Options: `--json`, `--strict`, `--exclude GLOB` (repeatable), `--allow-tos-suppress`. Exit 64 means bad arguments or a missing path, not findings.

A false positive can be suppressed on its own line with `# molab-ok: RULE_ID`. `TOS-*` suppressions are ignored unless `--allow-tos-suppress` is passed. Only pass that flag when the user confirms the match is not a TOS issue (e.g. documentation text).

## Pre-execution guard (Claude Code plugin)

When installed as a plugin, `scripts/pre_exec_guard.py` runs before each `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit` and `MultiEdit` call. It blocks (exit 2) on:
- **everywhere:**
  - kernel restart/interrupt/shutdown calls (a grep or commit message that names the endpoint is fine)
  - under Git Bash on Windows, `/marimo/...` arguments without `MSYS_NO_PATHCONV=1`
  - secrets in scratchpad calls (`execute-code`, `marimo pair execute`, `POST /api/kernel/scratchpad/run`)
  - detach, tunnel, alternative-UI, keep-alive and timed-exec patterns in the code a scratchpad call sends (inline, heredoc, a JSON request body, or a `.py` file given as an argument or piped in)
  - CRLF written to shell scripts
  - hardcoded secrets in code
  - TOS patterns written into marimo notebooks
- **only in molab projects:** tunnels, `ssh -R`, `nohup`/`crontab`/`setsid`/`disown`, `pkill -f`, and timed loops that keep a kernel alive or run code in one, wherever the command sits (after `&&`, in `bash -c "..."`, behind `sudo`/`timeout`, as `./ngrok`). Words inside quotes, heredoc bodies and arguments do not count. A project counts as molab if any of these holds:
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
