# molab Operational Gotchas

Read the section that matches the symptom. For how cells, the scratchpad and the kernel interact (why a call to a busy kernel stops the job, how to start a long cell, notebook layout, reconnected notebooks), read `cells.md`.

## 1. Running jobs without killing them

- **Layout.** Put a **tools cell** that defines functions only (no side effects) upstream of one **`<prefix>_run` cell** that does the work. Re-running the tools cell must never start a job by itself.
- **Launching.** From the scratchpad, queue the run cell with `ctx.enqueue_command(ExecuteCellsCommand(cell_ids=[c.id], codes=[c.code]))` (marimo 0.25.x; newer versions take `execution_requests=[...]`, see `cells.md` section 2). It returns right away, and the cell runs visibly in the notebook. `ctx.run_cell(...)` inside `cm.get_context()` runs as part of the scratchpad call and is interrupted when the call's stream ends (about a minute of silence). Audit rule: `KERNEL-RUNCELL`.
- **Sending code.** Prefer `marimo pair execute --file payload.py` over inline `--code` strings, so quoting, backslashes and length limits can't corrupt the code.
- **Busy kernel.** Before any scratchpad call (`execute-code.sh` or `marimo pair execute`), `GET /api/kernel/status` and continue only on `idle` (`scripts/molab_watch.py status` exits 0 only then). A call to a busy kernel **stops the running cell**: it queues, the stream times out, and the server interrupts the kernel on disconnect (verified 2026-12-10, marimo 0.25.2; `cells.md` section 1).
- **Monitoring is read-only.** Watch progress with `scripts/molab_watch.py read --tail N` / `ls` (the server's file API) plus `status`. A timed watcher is fine as long as it only reads (status, files, your off-box store). Don't monitor by executing code in the kernel, least of all on a timer (audit rule: `KERNEL-TIMED-EXEC`).
- **No `mo.ui.refresh` timers on a notebook with a running job.** Each tick queues cell runs behind the job.
- **One GPU job per notebook** unless sharing is deliberate. Two jobs filled 91 GB and one library's silent out-of-memory fallback halved its context, so results changed without an error.
- **No resource probes** (mmap ladders, memory or fd stress) on a box that is working. One ended a session and lost an unbanked run.
- **Never stop a job yourself.** No interrupt, no restart, no `/api/kernel/restart_session` or `/api/kernel/interrupt`, unless the user explicitly asks. Audit rule: `KERNEL-RESTART`.

## 2. Windows transport traps

- Call bash by absolute path: `"C:/Program Files/Git/bin/bash.exe"`.
- Git Bash rewrites POSIX-looking arguments such as `/marimo/...` into `C:/Program Files/Git/marimo/...`. Prefix commands with `MSYS_NO_PATHCONV=1`. Audit rule: `WIN-PATHCONV`.
- Keep `jq`-built JSON payloads **under ~30 KB**. Split larger code into files and use `--file`.
- Payloads must be **ASCII only**. Smart quotes, arrows, check marks and emoji get mangled by codepage conversion. Audit rule: `WIN-NONASCII`.
- Backslashes get stripped or doubled in transit. Use forward slashes in paths and `\\` escapes deliberately, or ship the code as a file.
- `.sh` files and anything sent to molab must be **LF only**. CRLF gives `$'\r': command not found` and broken heredocs. Set `git config core.autocrlf false` or add `.gitattributes` with `*.sh text eol=lf`. Audit rule: `WIN-CRLF`.
- `TaskStop` on a background shell task can leave child processes running. Record child PIDs when you launch, and after stopping, check for leftovers and kill them by PID. On Windows, Git Bash `ps`/`pgrep` cannot see `python.exe`; list survivors with PowerShell `Get-CimInstance Win32_Process` and `Stop-Process -Id`. Never put a delayed launch in a background script.
- Use Git Bash, not WSL bash: Python's `subprocess.run(["bash", ...])` can resolve to WSL bash, which cannot see `C:/` paths.
- Larger than ~30 KB: upload as base64 pieces of 12-18 KB appended on the box, then decode and sha256-verify in a final call.
- An emoji inside a heredoc can silently kill the call; use `\N{NAME}` escapes or plain ASCII. `\x00` in a bash argument fails with `embedded null byte`.
- The transport can turn `"\\n"` in code pushed into a cell into a real newline and break compilation. Build such code with `chr(10)`, or ship it as a file.
- CRLF in a box shell script can loop forever at load 0: a flag carries a trailing `\r` and never matches. Write box files with `newline="\n"` and check `b"\r\n" not in data` before upload.
- Uploads must fail loudly: create parent directories, write empty files too (`__init__.py`), verify hashes, and start each run script with a guard that stops if an uploaded module is missing.
- Never wait on a process name to decide a file is complete; wait on the artifact itself (size, member count, `zipfile.testzip()`).

## 3. Sandbox death, reconnection, resumability

- **HTTP 410** from the notebook API means the sandbox is gone. Box-local state is lost. Don't retry the old session. Reconnect, re-run setup, and resume from the off-box bank.
- **Sandboxes expire without warning,** anywhere from minutes to more than 11 hours in, often overnight; two of four notebooks once died in one night while the others ran on. Plan every run over an hour around this. Remind the user that closing the notebook tab can also end the sandbox.
- **Reconnected notebooks.** A new URL can be an old notebook reconnected, with its old cells and files. Before running upstream cells, delete or disable stale `<prefix>_run` cells. Otherwise reactive execution restarts the job as soon as its inputs re-run. A code clone can come back without its `.git`: delete it before re-cloning.
- **Persistence is partial.** Sometimes the work folder comes back on respawn, sometimes only files created through the notebook UI do; venv symlinks are often broken. Re-run setup every session. "Duplicate notebook" copies a stale snapshot with exec bits stripped.
- **Watch the off-box store, not the box.** A watcher polling a box log hangs once the box returns 410; make watchers exit on 410.
- **Done-markers of setup stages whose products stay on the box** (a venv, downloaded data) get banked while the products don't. Restored on a new box, they make the runner skip setup and the next stage fails. Keep a list of box-local markers that are never restored; have compute stages skip each unit whose output exists.
- **Check each stage's timeout against its expected run time.** A stage that hits its timeout is killed and reads as a failure; banked units survive, but the hours are lost.
- **Never restore box-local setup markers** (`.done`, `installed.ok`) from off-box storage. The new box hasn't run that setup.
- **Anchor paths to the script.** Use `ROOT = Path(__file__).resolve().parent`. Relative `open("out/x.json")` depends on the CWD. Audit rule: `PATH-RELATIVE`.
- **Atomic writes.** Write to `name.tmp`, then `os.replace(tmp, final)`, so a crash never leaves a half-written unit that looks complete.
- **Per-unit banking.** For any job over 1 hour, upload each finished unit (shard, epoch checkpoint, eval split) off-box right away, and skip units that already exist remotely on restart. Audit rule: `RESUME-NO-BANK`.
- **Pin dependencies cloned from git:** `git clone ... && git -C repo checkout <sha>`. Audit rule: `GIT-UNPINNED`.

## 4. Process control

- `pkill -f pattern` matches its own command line (and the bash wrapper that runs it), so it can kill the calling shell or scratchpad. Write PIDs to a file when you launch and `kill <pid>` exactly. Audit rule: `PROC-PKILL-SELF`.
- Progress bars flood logs and can deadlock under captured output. Call `datasets.disable_progress_bars()`, set `HF_HUB_DISABLE_PROGRESS_BARS=1`, and use `tqdm(disable=True)`.
- Set `OMP_NUM_THREADS` / `MKL_NUM_THREADS` to the allotted cores. Oversubscription thrashes the sandbox.
- gVisor limits: very large `mmap` regions and `/dev/shm`-heavy multiprocessing (DataLoader workers) can fail or stall. Use `num_workers=0` or a small worker count, and don't mmap multi-GB files. Mapping the same files thousands of times segfaults where plain RAM use is fine.
- `ps` can show little inside the sandbox (gVisor). Walk `/proc/*/cmdline` instead.
- 32 processes with default torch threads thrashed 128 cores; `OMP_NUM_THREADS=2` to `4` per process ran about 6x faster.
- Spawned multiprocessing workers re-import the launcher's top level. Keep heavy imports (torch) inside functions, or each worker starts with the parent's memory and capped workers fail with ENOMEM.
- The kernel's environment leaks into subprocesses (`UV_PYTHON`, `VIRTUAL_ENV`, `PYTHONPATH` pointing at the kernel venv). For a second venv run with `env -u PYTHONPATH -u VIRTUAL_ENV -u UV_PYTHON`.
- Two dataset-heavy threads in one kernel can deadlock on tqdm's class lock; only a restart clears it.
- Reap what you start: an exited `Popen` child stays a zombie until `.poll()` or `os.waitpid(pid, os.WNOHANG)`.
- Queue on PIDs (`while kill -0 PID; do sleep 30; done`), not `pgrep -f`, which can match its own shell. Before any relaunch, check the box for a runner already alive: a second launch can overwrite a script under a running bash and start a duplicate.

## 5. Hugging Face

- `snapshot_download` can deadlock on tqdm and thread pools in the sandbox. Prefer `hf_hub_download` per file, or plain `urllib` against `https://huggingface.co/<repo>/resolve/<rev>/<file>`. Audit rule: `HF-SNAPSHOT`.
- Commits are rate-limited (about **128 commits/hour** per repo). Batch several files into one `HfApi.create_commit(operations=[...])`, or use `upload_folder`. Don't make one commit per tiny file.
- List endpoints are paginated (tree listings at about 50 items; follow the `Link` header). Follow every page before deciding what is already banked: a truncated listing looks like data loss.
- Private storage quota counts across all private repos of the account, and the limit has changed without notice. Very large multi-file commits occasionally hang; keep batches moderate.
- After an upload, check the remote file size or sha (`HfApi.get_paths_info`) before marking a unit done.

## 6. Packages and builds

- Install with `ctx.packages.add(...)` only while the kernel is **idle**.
- `ctx.packages.add()` can pull a new `torch` into the kernel venv and pin it in the notebook metadata while the live kernel keeps the old one until restart. For packages with heavy dependency trees, `pip install --no-deps` into the kernel's python keeps torch intact.
- `protobuf` and `transformers` versions conflict often. Pin both together. With transformers 5.x and the image's older protobuf (2026-12), sentencepiece tokenizers (Llama-2 family, DeBERTa) fail to load; `protobuf>=7.36.1` installed while idle fixed it.
- After installing, clear cached availability checks (e.g. transformers' `is_sentencepiece_available.cache_clear()`).
- Missing on the image: `make`, `g++`, `unzip`, `7z`, `file`. `apt-get install -y make g++` works; extract archives with Python's `zipfile`.
- Typical GPU box (2026-12): RTX PRO 6000 Blackwell (sm_120, ~95 GB), 20 vCPU, ~160 GB RAM, Python 3.13. Some boxes are CPU-only: check `torch.cuda.is_available()` before planning GPU work.
- `torch` and `torchvision` (and `torchaudio`) must be a matched release pair from the same index URL.
- JIT-compiled CUDA extensions need `CPATH` and `LIBRARY_PATH` (and often `CUDA_HOME`) pointing at the CUDA toolkit include and lib dirs before import.
- Installed packages are scratch (see `tos-rules.md` section 4). Put setup in an idempotent cell that runs every session.
