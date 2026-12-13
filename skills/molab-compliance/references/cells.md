# How cells, the scratchpad and the kernel interact on molab

Field notes from running multi-hour GPU jobs in molab notebooks with an agent, 2026-07 to 2026-12, mostly on marimo
0.25.x. Version-specific items carry a date; re-check them on a new image. This file explains *why* the hard rules in
`SKILL.md` exist and how to run a long job without stopping it by accident.

## 1. The one fact that matters most

**A scratchpad call to a busy kernel stops the running cell.** (Verified on molab 2026-12-10, marimo 0.25.2.)

1. The kernel runs one thing at a time. A scratchpad call (`execute-code.sh`, `marimo pair execute`) sent while a
   cell runs waits in the kernel's queue.
2. The call streams its result back. When the stream is silent for about a minute, molab's proxy closes it ("the
   server ended the stream without a result").
3. On client disconnect the server interrupts the kernel (`session.try_interrupt()` in marimo's execution endpoint).
4. The running cell gets `KeyboardInterrupt`. That applies even to a cell the user started from the editor.

So: **check `GET /api/kernel/status` before every scratchpad call and send code only when it says `idle`.**
`scripts/molab_watch.py status` does this (exit 0 only when idle). Watch a busy notebook through the file API
(`molab_watch.py read` / `ls`), which the server answers without involving the kernel.

Related behaviour:

- **One call at a time per kernel.** A second scratchpad call to the same kernel interrupts the first
  (`MarimoInterrupt`). Serialize calls to one notebook; calls to different notebooks can run in parallel.
- **About a minute of silence ends any call,** busy kernel or not, and sends `KeyboardInterrupt` to the work. Anything
  longer belongs in a run cell (section 3), not in a scratchpad call.
- **stdout from a scratchpad call is often swallowed or delayed.** Write results to a file with `flush=True` and read
  them back with a short call or through the file API.

## 2. Starting a long cell so it is not tied to your call

- **`ctx.run_cell(...)` inside `cm.get_context()` runs as part of your call** and is interrupted when the call's
  stream ends. Use it for short cells only.
- **Queue the editor's own command instead.** The kernel runs it after the scratchpad call returns, and the cell runs
  visibly in the notebook like a click on Run:

  ```python
  import marimo._code_mode as cm
  from marimo._runtime.commands import ExecuteCellsCommand

  async with cm.get_context() as ctx:
      c = ctx.cells["train_run"]
      ctx.enqueue_command(ExecuteCellsCommand(cell_ids=[c.id], codes=[c.code]))  # marimo 0.25.x
  ```

  Newer marimo versions take `ExecuteCellsCommand(execution_requests=[ExecuteCellCommand(cell_id=c.id, code=c.code)])`
  (`ExecuteCellCommand` from the same module). Check `help(ExecuteCellsCommand)` on the box. One command can list
  several cells (a tools cell, then the run cell that uses it); they run in order, and dependents run reactively
  after them.
- **`POST /api/kernel/run` no longer works from outside the editor on molab:** HTTP 403 ("This connection is
  read-only for this action") since 2026-12-10, and servers reached with `marimo pair execute` return 404 for it.
- **Or ask the user to press Run.** It is their notebook.
- A `success: true` from the scratchpad call means the scratchpad code ran, not that the queued cell will succeed.
  Confirm the start from the job's own log through the file API.

## 3. Notebook layout for a long job

- **A tools cell** that defines functions only (and clones pinned tooling at a commit, never a branch). Re-running it
  must never start work by itself. It holds no secrets.
- **One run cell per job, named `<prefix>_run`.** Its first lines say what it runs and that stopping the cell stops the
  job. It restores earlier results from the off-box store, runs the stages in order in the foreground, prints a
  progress line every few minutes (or updates in place with `mo.status.progress_bar` / `mo.output.replace`), and banks
  each finished unit off-box right away.
- **Display cells downstream of the run cell, never upstream:** a markdown header (`mo.md`) saying what the notebook
  is for, a status table (`mo.ui.table`) built from small result files, and a results cell that runs reactively when
  the job ends. Keep them cheap: read small JSON files, never load models or start computation.
- **No `mo.ui.refresh` timers on a notebook with a running job.** Each tick queues cell runs behind the job (section
  1). Read live progress from the run cell's own output or through the file API.
- Add display cells while the notebook is idle; adding one is a scratchpad call.

## 4. While a cell runs: what never to do

- No scratchpad call to that kernel (section 1).
- Do not edit, run or delete the running cell or any cell upstream of it. Running an upstream cell reruns its
  dependents, which restarts the job. Do not define a name the run cell uses in a new cell either.
- No package installs (`ctx.packages.add`, pip into the kernel's venv). Install while idle.
- No kernel restart or interrupt. Restarting the session also drops it until the browser tab reloads. If a job must
  stop, ask the user to press Stop in the editor.
- No resource probes (memory, mmap or file-descriptor stress) on a box that is working: one ended a session and lost
  an unbanked run.

## 5. Monitoring, read-only

- **Kernel state:** `GET /api/kernel/status` with header `Marimo-Session-Id` (from `GET /api/sessions`) returns
  `running`, `idle` or `stopped`. When it shows `idle`, the cell has ended: read the job's log to see whether it
  finished or failed before starting anything else.
- **Files:** `POST /api/files/file_details {"path": ...}` returns a file's contents; `POST /api/files/list_files`
  lists a directory. Both work during a run. `molab_watch.py read --tail N` and `ls` wrap them.
- **HTTP 410 means the sandbox is gone,** disk included. Do not retry it; relaunch on a new notebook from the off-box
  store.
- **Watch the off-box store, not the box.** A watcher polling a box log hangs forever once the box returns 410; make
  any watcher exit on 410.
- **Never report a job's state from memory.** Read its log (and the store) first.
- A watcher on your own machine must only *read* (status, files, the store). A timed loop that *runs code* in the
  kernel is automated, non-interactive use (`KERNEL-TIMED-EXEC`), and it also stops the job whenever it fires while a
  cell is running.

## 6. Reconnected and duplicated notebooks

- **A "new" notebook URL can be an old notebook reconnected.** It keeps the old cells, including old run cells, and
  old files under the work folder (a code clone can come back without its `.git`: delete it before re-cloning).
- **List the cells before running anything.** Running a shared upstream cell (an import or tools cell) reruns every
  dependent, so a stale run cell would relaunch its job, possibly duplicating one now running elsewhere. Delete old
  run cells first (check `ctx.graph.descendants(...)`), then reuse the upstream cells instead of redefining their names.
- **"Duplicate notebook" copies a stale snapshot:** recent files missing, environments broken, exec bits stripped.
  Rebuild them.
- **Secrets set through scratchpad `os.environ` are lost** when the kernel restarts or the notebook reconnects. Set
  them again; never put them in a cell (cells are saved to the notebook file).

## 7. Small API traps

- **`edit_cell` raises `StaleCellError`** unless the cell was read through `ctx.cells[...]` in the same context.
- **`create_cell` defaults to hidden code** in recent versions; pass `hide_code=False` if the user should see it.
- **`marimo pair execute` results are JSON** (`success`, `outcome`, `stdout`, `stderr`), possibly after log lines:
  parse from the first `{`. Pass code with `--file PATH` (LF endings), not inline.
- **REST fallback:** `POST /api/kernel/scratchpad/run` with header `Marimo-Session-Id` runs scratchpad code. The same
  busy-kernel rule applies, and the guard checks what it sends like any other scratchpad call.
- **`/api/sessions` is an object keyed by session id**, each value carrying the notebook's `path` or `filename`. With
  more than one session, pick the one you mean (`molab_watch.py --session` / `--file`) instead of the first listed.
