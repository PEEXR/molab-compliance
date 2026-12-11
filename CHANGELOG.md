# Changelog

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
