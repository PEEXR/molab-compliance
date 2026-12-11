# molab Operational Gotchas

Read the section that matches the symptom.

## 1. Running jobs without killing them

- **Layout.** Put a **tools cell** that defines functions only (no side effects) upstream of one **`<prefix>_run` cell** that does the work. Re-running the tools cell must never start a job by itself.
- **Launching.** From the scratchpad, queue the run cell with `ctx.enqueue_command(ExecuteCellsCommand(cell_ids=[...]))`. It returns right away, and the cell runs visibly in the notebook. `ctx.run_cell(...)` blocks the scratchpad call until the cell finishes, so long jobs hit transport timeouts. Audit rule: `KERNEL-RUNCELL`.
- **Sending code.** Prefer `marimo pair execute --file payload.py` over inline `--code` strings, so quoting, backslashes and length limits can't corrupt the code.
- **Busy kernel.** Before any scratchpad call (`execute-code.sh` or `marimo pair execute`), `GET /api/kernel/status` and continue only on `idle`. Sending code to a busy kernel queues behind the job or interferes with it.
- **Monitoring is read-only.** Watch progress with `read-file.sh` on a log or progress file plus `/api/kernel/status`. Don't monitor by executing code in the kernel.
- **Never stop a job yourself.** No interrupt, no restart, no `/api/kernel/restart_session` or `/api/kernel/interrupt`, unless the user explicitly asks. Audit rule: `KERNEL-RESTART`.

## 2. Windows transport traps

- Call bash by absolute path: `"C:/Program Files/Git/bin/bash.exe"`.
- Git Bash rewrites POSIX-looking arguments such as `/marimo/...` into `C:/Program Files/Git/marimo/...`. Prefix commands with `MSYS_NO_PATHCONV=1`. Audit rule: `WIN-PATHCONV`.
- Keep `jq`-built JSON payloads **under ~30 KB**. Split larger code into files and use `--file`.
- Payloads must be **ASCII only**. Smart quotes, arrows, check marks and emoji get mangled by codepage conversion. Audit rule: `WIN-NONASCII`.
- Backslashes get stripped or doubled in transit. Use forward slashes in paths and `\\` escapes deliberately, or ship the code as a file.
- `.sh` files and anything sent to molab must be **LF only**. CRLF gives `$'\r': command not found` and broken heredocs. Set `git config core.autocrlf false` or add `.gitattributes` with `*.sh text eol=lf`. Audit rule: `WIN-CRLF`.
- `TaskStop` on a background shell task can leave child processes running. Record child PIDs when you launch, and after stopping, check for leftovers and kill them by PID.

## 3. Sandbox death, reconnection, resumability

- **HTTP 410** from the notebook API means the sandbox is gone. Box-local state is lost. Don't retry the old session. Reconnect, re-run setup, and resume from the off-box bank.
- **Reconnected notebooks.** Before running upstream cells, delete or disable stale `<prefix>_run` cells. Otherwise reactive execution restarts the job as soon as its inputs re-run.
- **Never restore box-local setup markers** (`.done`, `installed.ok`) from off-box storage. The new box hasn't run that setup.
- **Anchor paths to the script.** Use `ROOT = Path(__file__).resolve().parent`. Relative `open("out/x.json")` depends on the CWD. Audit rule: `PATH-RELATIVE`.
- **Atomic writes.** Write to `name.tmp`, then `os.replace(tmp, final)`, so a crash never leaves a half-written unit that looks complete.
- **Per-unit banking.** For any job over 1 hour, upload each finished unit (shard, epoch checkpoint, eval split) off-box right away, and skip units that already exist remotely on restart. Audit rule: `RESUME-NO-BANK`.
- **Pin dependencies cloned from git:** `git clone ... && git -C repo checkout <sha>`. Audit rule: `GIT-UNPINNED`.

## 4. Process control

- `pkill -f pattern` matches its own command line (and the bash wrapper that runs it), so it can kill the calling shell or scratchpad. Write PIDs to a file when you launch and `kill <pid>` exactly. Audit rule: `PROC-PKILL-SELF`.
- Progress bars flood logs and can deadlock under captured output. Call `datasets.disable_progress_bars()`, set `HF_HUB_DISABLE_PROGRESS_BARS=1`, and use `tqdm(disable=True)`.
- Set `OMP_NUM_THREADS` / `MKL_NUM_THREADS` to the allotted cores. Oversubscription thrashes the sandbox.
- gVisor limits: very large `mmap` regions and `/dev/shm`-heavy multiprocessing (DataLoader workers) can fail or stall. Use `num_workers=0` or a small worker count, and don't mmap multi-GB files.

## 5. Hugging Face

- `snapshot_download` can deadlock on tqdm and thread pools in the sandbox. Prefer `hf_hub_download` per file, or plain `urllib` against `https://huggingface.co/<repo>/resolve/<rev>/<file>`. Audit rule: `HF-SNAPSHOT`.
- Commits are rate-limited (about **128 commits/hour** per repo). Batch several files into one `HfApi.create_commit(operations=[...])`, or use `upload_folder`. Don't make one commit per tiny file.
- List endpoints are paginated. Follow every page before deciding what is already banked.
- After an upload, check the remote file size or sha (`HfApi.get_paths_info`) before marking a unit done.

## 6. Packages and builds

- Install with `ctx.packages.add(...)` only while the kernel is **idle**.
- `protobuf` and `transformers` versions conflict often. Pin both together.
- `torch` and `torchvision` (and `torchaudio`) must be a matched release pair from the same index URL.
- JIT-compiled CUDA extensions need `CPATH` and `LIBRARY_PATH` (and often `CUDA_HOME`) pointing at the CUDA toolkit include and lib dirs before import.
- Installed packages are scratch (see `tos-rules.md` section 4). Put setup in an idempotent cell that runs every session.
