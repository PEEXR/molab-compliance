import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "skills" / "molab-compliance" / "scripts" / "pre_exec_guard.py"
HF = "hf_" + "Ab3" * 10
SK = "sk-" + "Xy9" * 10
MT = "MARIMO_" + "TOKEN"
NB = "import marimo\napp = marimo.App()\n\n@app.cell\ndef _():\n"


def run_guard(payload, cwd=None, env=None):
    data = payload if isinstance(payload, str) else json.dumps(payload)
    full_env = {k: v for k, v in os.environ.items() if k != "MOLAB_COMPLIANCE_ENFORCE"}
    full_env.update(env or {})
    return subprocess.run([sys.executable, str(GUARD)], input=data.encode(), capture_output=True, cwd=cwd, env=full_env)


def shell(command, cwd, tool="Bash"):
    return {"hook_event_name": "PreToolUse", "cwd": str(cwd), "tool_name": tool, "tool_input": {"command": command}}


def write(path, content):
    return {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": str(path), "content": content}}


def edit(path, new_string):
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": str(path), "old_string": "x = 1", "new_string": new_string},
    }


def assert_blocked(result, rule):
    stderr = result.stderr.decode()
    assert result.returncode == 2, stderr
    assert stderr.startswith("molab-compliance blocked this ")
    assert f"- [{rule}] " in stderr
    assert "do not work around this guard" in stderr


def assert_allowed(result):
    assert result.returncode == 0, result.stderr.decode()
    assert result.stderr == b""


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


@pytest.fixture
def plain(tmp_path):
    project = tmp_path / "webapp"
    (project / ".git").mkdir(parents=True)
    put(project / "pyproject.toml", '[project]\nname = "webapp"\ndependencies = ["fastapi"]\n')
    put(project / "app.py", "print('hello')\n")
    return project


@pytest.fixture
def molab(tmp_path):
    project = tmp_path / "experiment"
    (project / ".git").mkdir(parents=True)
    put(project / ".molab", "")
    return project


SCOPED = [
    ("ngrok http 8080", "TOS-TUNNEL"),
    ("cloudflared tunnel --url http://localhost:2718", "TOS-TUNNEL"),
    ("npx localtunnel --port 2718", "TOS-TUNNEL"),
    ("cd app && ngrok http 2718", "TOS-TUNNEL"),
    ("ssh -R 80:localhost:2718 serveo.net", "TOS-TUNNEL"),
    ("ssh -fNR 9000:localhost:22 user@host", "TOS-TUNNEL"),
    ("nohup python train.py > log 2>&1 &", "TOS-DETACH"),
    ("crontab -e", "TOS-DETACH"),
    ("cd x && nohup ./run.sh", "TOS-DETACH"),
    ("sudo nohup ./run.sh", "TOS-DETACH"),
    ("./run.sh & disown", "TOS-DETACH"),
    ("pkill -f train.py", "PROC-PKILL-SELF"),
    ("pkill -9 -f train.py", "PROC-PKILL-SELF"),
    # program paths, shell keywords, wrappers and nested shells still put the word at command position
    ("./ngrok http 8000", "TOS-TUNNEL"),
    ("/usr/local/bin/ngrok http 8000", "TOS-TUNNEL"),
    ("~/bin/cloudflared tunnel --url http://localhost:2718", "TOS-TUNNEL"),
    ("for i in 1 2; do nohup python t.py & done", "TOS-DETACH"),
    ("if true; then nohup python t.py & fi", "TOS-DETACH"),
    ("{ nohup python t.py & }", "TOS-DETACH"),
    ('bash -c "nohup python t.py &"', "TOS-DETACH"),
    ("eval 'nohup python t.py &'", "TOS-DETACH"),
    ("bash <<'EOF'\nnohup python t.py &\nEOF", "TOS-DETACH"),
    ("timeout 5 nohup python t.py", "TOS-DETACH"),
    ('FOO="a b" nohup python t.py', "TOS-DETACH"),
    ("ssh user@host -N -R 8080:localhost:80", "TOS-TUNNEL"),
    ("pkill --full train.py", "PROC-PKILL-SELF"),
    # exposure, detached sessions and abuse tools added by the gap-closing rules
    ("frpc -c frpc.toml", "TOS-TUNNEL"),
    ("zrok share public localhost:8080", "TOS-TUNNEL"),
    ("./chisel client https://host:8080 R:2718:localhost:2718", "TOS-TUNNEL"),
    ("tailscale funnel 2718", "TOS-TUNNEL"),
    ("sudo tailscale serve --bg 2718", "TOS-TUNNEL"),
    ("tmux new -d -s train 'python t.py'", "TOS-DETACH"),
    ("tmux new-session -ds train python t.py", "TOS-DETACH"),
    ("screen -dmS train python t.py", "TOS-DETACH"),
    ("systemd-run --user python t.py", "TOS-DETACH"),
    ("echo 'python t.py' | at now + 1 minute", "TOS-DETACH"),
    ("cd x && tmux new -d python t.py", "TOS-DETACH"),
    ('bash -c "screen -dm python t.py"', "TOS-DETACH"),
    ("xmrig -o pool.example:3333", "TOS-ABUSE"),
    ("./lolMiner --algo ETCHASH", "TOS-ABUSE"),
    ("hashcat -m 0 hashes.txt words.txt", "TOS-ABUSE"),
    ("john --wordlist=words.txt hashes.txt", "TOS-ABUSE"),
    ("aria2c file.torrent", "TOS-ABUSE"),
    ("qbittorrent-nox", "TOS-ABUSE"),
    ("pip install libtorrent", "TOS-ABUSE"),
    ("git clone https://github.com/xmrig/xmrig", "TOS-ABUSE"),
]

ALWAYS = [
    ("curl -X POST $URL/api/kernel/restart_session", "KERNEL-RESTART"),
    ("curl -X POST $URL/api/kernel/interrupt", "KERNEL-RESTART"),
    ("curl -X POST $URL/api/kernel/shutdown", "KERNEL-RESTART"),
    (f"bash execute-code.sh 'os.environ[\"HF_TOKEN\"] = \"{HF}\"'", "TOS-SECRET"),
    (f"marimo pair execute --code \"key = '{SK}'\"", "TOS-SECRET"),
]


@pytest.mark.parametrize("command,rule", SCOPED)
def test_scoped_rules_block_in_molab_project(molab, command, rule):
    result = run_guard(shell(command, molab))
    assert_blocked(result, rule)
    assert "molab rules apply here because:" in result.stderr.decode()


@pytest.mark.parametrize("command,rule", SCOPED)
def test_scoped_rules_allow_in_unrelated_project(plain, command, rule):
    assert_allowed(run_guard(shell(command, plain)))


@pytest.mark.parametrize("command,rule", ALWAYS)
def test_always_rules_block_everywhere(plain, command, rule):
    assert_blocked(run_guard(shell(command, plain)), rule)


def test_context_from_marimo_dependency(plain):
    put(plain / "requirements.txt", "numpy\nmarimo>=0.10\n")
    result = run_guard(shell("nohup python train.py &", plain))
    assert_blocked(result, "TOS-DETACH")
    assert "marimo dependency in" in result.stderr.decode()


def test_context_from_notebook_in_subdirectory(plain):
    put(plain / "notebooks" / "pilot.py", NB + "    x = 1\n")
    result = run_guard(shell("ngrok http 2718", plain))
    assert_blocked(result, "TOS-TUNNEL")
    assert "marimo notebook" in result.stderr.decode()


def test_context_found_from_nested_cwd(molab):
    nested = molab / "src" / "pkg"
    nested.mkdir(parents=True)
    assert_blocked(run_guard(shell("nohup ./run.sh", nested)), "TOS-DETACH")


def test_context_from_command_text(plain):
    result = run_guard(shell("nohup marimo run nb.py &", plain))
    assert_blocked(result, "TOS-DETACH")
    assert "the command references molab/marimo" in result.stderr.decode()


def test_context_from_enforce_env(plain):
    result = run_guard(shell("pkill -f train.py", plain), env={"MOLAB_COMPLIANCE_ENFORCE": "always"})
    assert_blocked(result, "PROC-PKILL-SELF")
    assert "MOLAB_COMPLIANCE_ENFORCE=always" in result.stderr.decode()


def test_context_falls_back_to_process_cwd(molab):
    payload = {"tool_name": "Bash", "tool_input": {"command": "nohup ./run.sh"}}
    assert_blocked(run_guard(payload, cwd=molab), "TOS-DETACH")


def test_powershell_tool_is_guarded(molab):
    result = run_guard(shell("ngrok http 2718", molab, tool="PowerShell"))
    assert_blocked(result, "TOS-TUNNEL")
    assert "blocked this PowerShell call" in result.stderr.decode()


def test_multiple_reasons_are_reported(molab):
    stderr = run_guard(shell("nohup ngrok http 2718", molab)).stderr.decode()
    assert "[TOS-TUNNEL]" in stderr and "[TOS-DETACH]" in stderr


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "grep -rn ngrok src/",
        "echo cron jobs are not allowed",
        "MSYS_NO_PATHCONV=1 bash read-file.sh /marimo/out.log",
        "curl -s $URL/api/kernel/status",
        "kill 12345",
        "ssh -i key.pem user@host ls",
        'ssh host "ls -lR /data"',
        "ssh -L 8888:localhost:8888 user@host",
        "python audit_project.py . --json",
        "bash execute-code.sh 'print(1)'",
        f"export HF_TOKEN={HF}",
        # words inside quotes or heredoc bodies are arguments, not commands
        'grep -rnE "foo|ngrok" src/',
        'git commit -m "docs: explain (nohup is banned)"',
        "git commit -m \"$(cat <<'EOF'\nngrok is not allowed on molab\nnohup neither\nEOF\n)\"",
        "echo 'ssh -R is not allowed'",
        "ls ~/src/marimo/docs",
        "git clone https://github.com/marimo-team/marimo/ && cd marimo",
        # attached sessions, status commands, backgrounding with a wait, servers and plain downloads are not blocked
        "tmux ls",
        "tmux new -s work",
        "tmux attach -t work",
        "screen -ls",
        "tailscale status",
        "tailscale up",
        "python a.py &",
        "python a.py & python b.py & wait",
        "at -l",
        "atq",
        "vllm serve m --host 0.0.0.0",
        "ollama serve",
        "llama-server -m x.gguf --host 0.0.0.0",
        "python -m http.server 8000",
        "aria2c https://example.com/model.bin",
        "echo john smith",
        "john --version",
        "git commit -m 'bump xmrig docs'",
        "grep -rn hashcat docs/",
        "pip uninstall libtorrent",
        "echo 'tmux new -d x; frpc; xmrig'",
        "git log --grep=zrok",
    ],
)
def test_shell_allowed_in_molab_project(molab, command):
    assert_allowed(run_guard(shell(command, molab)))


def test_write_crlf_shell_script_blocked(tmp_path):
    assert_blocked(run_guard(write(tmp_path / "run.sh", "echo hi\r\necho bye\r\n")), "WIN-CRLF")


def test_write_lf_shell_script_allowed(tmp_path):
    assert_allowed(run_guard(write(tmp_path / "run.sh", "echo hi\necho bye\n")))


@pytest.mark.parametrize("secret", [HF, SK])
def test_write_secret_in_python_blocked(tmp_path, secret):
    assert_blocked(run_guard(write(tmp_path / "cfg.py", f'TOKEN = "{secret}"\n')), "TOS-SECRET")


def test_write_marimo_token_blocked(tmp_path):
    assert_blocked(run_guard(write(tmp_path / "cfg.py", 'MARIMO_TOKEN = "abc123"\n')), "TOS-SECRET")


def test_write_secret_in_dotenv_allowed(tmp_path):
    assert_allowed(run_guard(write(tmp_path / ".env", f"HF_TOKEN={HF}\n")))


@pytest.mark.parametrize(
    "body,rule",
    [
        ("    subprocess.Popen(cmd, start_new_session=True)\n", "TOS-DETACH"),
        ("    import gradio as gr\n", "TOS-ALT-UI"),
        ("    from pyngrok import ngrok\n", "TOS-TUNNEL"),
        ("    while True:\n        requests.get(URL + '/api/kernel/status')\n        time.sleep(60)\n", "TOS-KEEPALIVE"),
    ],
)
def test_write_tos_pattern_in_notebook_blocked(tmp_path, body, rule):
    assert_blocked(run_guard(write(tmp_path / "nb.py", NB + body)), rule)


@pytest.mark.parametrize(
    "body,rule",
    [
        ("    subprocess.run(['tmux', 'new', '-d', 'python', 't.py'])\n", "TOS-DETACH"),
        ("    import os\n    os.fork()\n", "TOS-DETACH"),
        ("    import libtorrent as lt\n", "TOS-ABUSE"),
        ("    subprocess.run(['xmrig', '-o', 'pool:3333'])\n", "TOS-ABUSE"),
        ("    subprocess.run(['llama-server', '-m', 'x.gguf', '--host', '0.0.0.0'])\n", "TOS-ALT-UI"),
        ("    demo.launch(share=True)\n", "TOS-TUNNEL"),
    ],
)
def test_write_new_patterns_in_notebook_blocked(tmp_path, body, rule):
    assert_blocked(run_guard(write(tmp_path / "nb.py", NB + "    import subprocess\n" + body)), rule)


@pytest.mark.parametrize(
    "body",
    [
        "    p = subprocess.Popen(cmd)\n",  # waited on elsewhere or not: the guard sees one edit, not the program
        "    subprocess.Popen(cmd)\n",
        "    subprocess.run(['llama-server', '-m', 'x.gguf'])\n",  # loopback only: a grey area, not blocked
        "    t = threading.Thread(target=f, daemon=True)\n",
    ],
)
def test_write_uncertain_patterns_in_notebook_allowed(tmp_path, body):
    assert_allowed(run_guard(write(tmp_path / "nb.py", NB + "    import subprocess\n" + body)))


def test_write_shell_script_with_a_background_job_is_allowed(tmp_path):
    assert_allowed(run_guard(write(tmp_path / "run.sh", "python a.py &\n")))


def test_write_tensorboard_logging_in_notebook_allowed(tmp_path):
    body = "    from torch.utils.tensorboard import SummaryWriter\n    writer = SummaryWriter('runs')\n"
    assert_allowed(run_guard(write(tmp_path / "nb.py", NB + body)))


def test_write_alt_ui_outside_notebook_allowed(tmp_path):
    assert_allowed(run_guard(write(tmp_path / "ui.py", "import gradio as gr\n")))


def test_write_markdown_mentioning_tunnels_allowed(tmp_path):
    assert_allowed(run_guard(write(tmp_path / "notes.md", "Never use ngrok or nohup on molab.\n")))


def test_edit_existing_notebook_blocked(tmp_path):
    notebook = tmp_path / "nb.py"
    put(notebook, NB + "    x = 1\n")
    assert_blocked(run_guard(edit(notebook, "import streamlit as st")), "TOS-ALT-UI")


def test_edit_non_notebook_allowed(tmp_path):
    script = tmp_path / "tool.py"
    put(script, "x = 1\n")
    assert_allowed(run_guard(edit(script, "import streamlit as st")))


def test_multiedit_secret_blocked(tmp_path):
    payload = {
        "tool_name": "MultiEdit",
        "tool_input": {
            "file_path": str(tmp_path / "cfg.py"),
            "edits": [{"old_string": "a", "new_string": "a = 1"}, {"old_string": "b", "new_string": f'b = "{HF}"'}],
        },
    }
    assert_blocked(run_guard(payload), "TOS-SECRET")


def test_payload_with_utf8_bom_is_still_guarded(tmp_path):
    payload = json.dumps(write(tmp_path / "run.sh", "echo hi\r\n"))
    result = subprocess.run([sys.executable, str(GUARD)], input=b"\xef\xbb\xbf" + payload.encode(), capture_output=True)
    assert_blocked(result, "WIN-CRLF")


def test_secret_value_not_echoed_in_reason(tmp_path):
    result = run_guard(write(tmp_path / "cfg.py", f'TOKEN = "{HF}"\n'))
    assert HF.encode() not in result.stderr


@pytest.mark.parametrize(
    "payload",
    [
        {"tool_name": "Read", "tool_input": {"file_path": "x.sh"}},
        {"tool_name": "Grep", "tool_input": {"pattern": "ngrok"}},
        {"tool_name": "Bash", "tool_input": {}},
        {"tool_name": "Bash"},
        [],
        "not json",
        "",
    ],
)
def test_non_matching_or_malformed_input_allowed(payload):
    assert_allowed(run_guard(payload))


DETACH_PAYLOAD = "bash execute-code.sh --url $URL - <<'PY'\nimport subprocess\nsubprocess.Popen(['python', 'run.py'], start_new_session=True)\nPY"


def test_scratchpad_heredoc_payload_checked_everywhere(plain):
    result = run_guard(shell(DETACH_PAYLOAD, plain))
    assert_blocked(result, "TOS-DETACH")
    assert "scratchpad payload" in result.stderr.decode()


def test_scratchpad_payload_file_checked(plain):
    put(plain / "job.py", "import subprocess\nsubprocess.Popen(cmd, start_new_session=True)\n")
    assert_blocked(run_guard(shell("marimo pair execute --file job.py", plain)), "TOS-DETACH")


def test_scratchpad_payload_file_secret_blocked(plain):
    put(plain / "job.py", f'TOKEN = "{HF}"\n')
    result = run_guard(shell("bash execute-code.sh --url $URL job.py", plain))
    assert_blocked(result, "TOS-SECRET")
    assert HF.encode() not in result.stderr


def test_scratchpad_daemon_thread_allowed(plain):
    command = "bash execute-code.sh - <<'PY'\nimport threading\nthreading.Thread(target=show, daemon=True).start()\nPY"
    assert_allowed(run_guard(shell(command, plain)))


def test_scratchpad_unwaited_popen_allowed_but_detached_session_blocked(plain):
    command = "bash execute-code.sh - <<'PY'\nimport subprocess\nsubprocess.Popen(['sleep', '5'])\nPY"
    assert_allowed(run_guard(shell(command, plain)))
    command = "bash execute-code.sh - <<'PY'\nimport subprocess\nsubprocess.run(['tmux', 'new', '-d', 'x'])\nPY"
    assert_blocked(run_guard(shell(command, plain)), "TOS-DETACH")


def test_scratchpad_token_from_variable_allowed(plain):
    assert_allowed(run_guard(shell(MT + '="$TOK" bash execute-code.sh --url "$URL" \'print(1)\'', plain)))


def test_timed_kernel_exec_loop_blocked(molab):
    result = run_guard(shell("while true; do bash execute-code.sh status.py || exit 3; sleep 900; done", molab))
    assert_blocked(result, "KERNEL-TIMED-EXEC")


def test_monitor_tool_is_guarded(molab):
    command = "while true; do bash execute-code.sh status.py || break; sleep 60; done"
    result = run_guard(shell(command, molab, tool="Monitor"))
    assert_blocked(result, "KERNEL-TIMED-EXEC")
    assert "blocked this Monitor call" in result.stderr.decode()


@pytest.mark.parametrize(
    "command",
    [
        "while true; do bash read-file.sh --tail 3 out.log || break; sleep 60; done",
        "while true; do " + MT + "=$T bash read-file.sh --tail 3 out.log || break; sleep 60; done",
        "while true\ndo\n  curl -s $URL/api/kernel/status | grep -q idle && break\n  sleep 30\ndone\nbash execute-code.sh job.py",
        "until curl -s $URL/api/kernel/status | grep -q idle; do sleep 5; done; bash execute-code.sh 'print(1)'",
    ],
)
def test_monitor_file_watch_and_wait_then_run_allowed(molab, command):
    assert_allowed(run_guard(shell(command, molab, tool="Monitor")))


def test_monitor_websocket_payload_allowed():
    assert_allowed(run_guard({"tool_name": "Monitor", "tool_input": {"ws": {"url": "wss://example.com/events"}}}))


def test_paths_inside_the_payload_are_not_read_locally(plain):
    put(plain / "train.py", "import subprocess\nsubprocess.Popen(cmd, start_new_session=True)\n")
    heredoc = "bash execute-code.sh --url $URL - <<'PY'\nimport subprocess\nsubprocess.run(['python', 'train.py'])\nPY"
    inline = "bash execute-code.sh --url $URL \"subprocess.run(['python', 'train.py'])\""
    assert_allowed(run_guard(shell(heredoc, plain)))
    assert_allowed(run_guard(shell(inline, plain)))


def test_payload_file_given_with_equals_is_read(plain):
    put(plain / "job.py", "import subprocess\nsubprocess.Popen(cmd, start_new_session=True)\n")
    assert_blocked(run_guard(shell("marimo pair execute --file=job.py", plain)), "TOS-DETACH")


def test_rest_scratchpad_payload_checked(plain):
    command = (
        "curl -s -X POST $URL/api/kernel/scratchpad/run -H 'Marimo-Session-Id: s1' "
        "-d '{\"code\": \"import subprocess; subprocess.Popen(cmd, start_new_session=True)\"}'"
    )
    result = run_guard(shell(command, plain))
    assert_blocked(result, "TOS-DETACH")
    assert "scratchpad payload" in result.stderr.decode()


def test_rest_scratchpad_inline_secret_blocked(plain):
    command = f"curl -s -X POST $URL/api/kernel/scratchpad/run -d '{{\"code\": \"TOKEN = \\\"{HF}\\\"\"}}'"
    assert_blocked(run_guard(shell(command, plain)), "TOS-SECRET")




def test_powershell_quoted_program_path_is_a_command(molab):
    assert_blocked(run_guard(shell('& "C:\\tools\\ngrok.exe" http 8080', molab, tool="PowerShell")), "TOS-TUNNEL")


# --- WIN-PATHCONV: only a /marimo/ argument, only under Git Bash on Windows ---


def test_pathconv_argument(plain):
    result = run_guard(shell("bash read-file.sh /marimo/out.log", plain))
    if sys.platform == "win32":
        assert_blocked(result, "WIN-PATHCONV")
    else:
        assert_allowed(result)


@pytest.mark.parametrize(
    "command,tool",
    [
        ("ls ~/src/marimo/docs", "Bash"),
        ("git clone https://github.com/marimo-team/marimo/", "Bash"),
        ("curl -s https://github.com/marimo-team/marimo/releases", "PowerShell"),
        ("bash read-file.sh /marimo/out.log", "PowerShell"),
    ],
)
def test_pathconv_not_for_other_paths_or_powershell(plain, command, tool):
    assert_allowed(run_guard(shell(command, plain, tool=tool)))


# --- what counts as a scratchpad call ---


def test_mentioning_scratchpad_words_is_not_a_scratchpad_call(plain):
    put(plain / "notes.py", "import subprocess\nsubprocess.Popen(cmd, start_new_session=True)\n")
    for command in (
        'grep -rn "execute-code\\|nohup" .',
        "git log --oneline --grep execute-code -- notes.py",
        'grep -rn "/api/kernel/scratchpad/run" docs/ | grep -v cron',
    ):
        assert_allowed(run_guard(shell(command, plain)))


BAD_PAYLOAD = "import subprocess\nsubprocess.Popen(cmd, start_new_session=True)\n"


@pytest.mark.parametrize(
    "command",
    [
        'marimo pair execute --file "pay dir/bad.py"',
        'marimo pair execute --code "print(1 << 2)" --file "pay dir/bad.py"',
        'cd "pay dir" && bash execute-code.sh bad.py',
        'uv run marimo pair execute --file "pay dir/bad.py"',
    ],
)
def test_payload_file_forms_are_read(plain, command):
    put(plain / "pay dir" / "bad.py", BAD_PAYLOAD)
    assert_blocked(run_guard(shell(command, plain)), "TOS-DETACH")


def test_payload_file_substitution(plain):
    put(plain / "bad.py", BAD_PAYLOAD)
    assert_blocked(run_guard(shell('bash execute-code.sh nb "$(cat bad.py)"', plain)), "TOS-DETACH")


@pytest.mark.skipif(sys.platform != "win32", reason="Git Bash drive paths")
def test_payload_file_git_bash_drive_path(plain):
    put(plain / "bad.py", BAD_PAYLOAD)
    posix = str(plain / "bad.py").replace("\\", "/")
    msys = "/" + posix[0].lower() + posix[2:]
    assert_blocked(run_guard(shell(f"marimo pair execute --file {msys}", plain)), "TOS-DETACH")


def test_rest_scratchpad_json_body_loop_checked(plain):
    body = '{"code": "import time\\nwhile True:\\n    ctx.run_cell(c)\\n    time.sleep(300)\\n"}'
    command = f"curl -s -X POST \"$U/api/kernel/scratchpad/run\" -H \"Marimo-Session-Id: $SID\" -d '{body}'"
    assert_blocked(run_guard(shell(command, plain)), "TOS-KEEPALIVE")


def test_rest_scratchpad_body_file_checked(plain):
    put(plain / "body.json", json.dumps({"code": BAD_PAYLOAD}))
    assert_blocked(run_guard(shell("curl -X POST $U/api/kernel/scratchpad/run -d @body.json", plain)), "TOS-DETACH")


# --- timed loops in shell commands ---

K = "curl -s $URL/api/kernel/status"


@pytest.mark.parametrize(
    "command",
    [
        f"cd /tmp && while true; do {K}; sleep 60; done",
        f"export X=1; while true; do {K}; sleep 60; done",
        f"while [ 1 ]; do {K}; sleep 60; done",
        f"while sleep 60; do {K}; done",
        f"until false; do {K}; sleep 60; done",
        f"for ((;;)); do {K}; sleep 60; done",
        f'bash -c "while true; do {K}; sleep 60; done"',
    ],
)
def test_keepalive_loop_forms_blocked(molab, command):
    assert_blocked(run_guard(shell(command, molab)), "TOS-KEEPALIVE")


@pytest.mark.parametrize(
    "command",
    [
        "while ($true) { curl.exe -s $env:URL/api/kernel/status; Start-Sleep 60 }",
        "while ($true) { bash execute-code.sh nb 'print(1)'; Start-Sleep -Seconds 60 }",
        "for (;;) { Invoke-RestMethod $u/api/kernel/status; Start-Sleep 30 }",
    ],
)
def test_powershell_keepalive_loops_blocked(molab, command):
    assert_blocked(run_guard(shell(command, molab, tool="PowerShell")), "TOS-KEEPALIVE")


def test_powershell_bounded_loop_allowed(molab):
    command = "while ($true) { if ((irm $u/api/kernel/status).state -eq 'idle') { break }; Start-Sleep 30 }"
    assert_allowed(run_guard(shell(command, molab, tool="PowerShell")))


def test_wait_until_idle_then_run_once_allowed(molab):
    command = 'while true; do if [ "$(status)" = idle ]; then bash execute-code.sh nb x; break; fi; sleep 5; done'
    assert_allowed(run_guard(shell(command, molab)))


# --- project detection ---


def test_context_notebook_after_a_large_package(plain):
    for k in range(210):
        put(plain / "a_lib" / f"m{k:03}.py", "x = 1\n")
    put(plain / "notebooks" / "pilot.py", NB + "    x = 1\n")
    assert_blocked(run_guard(shell("nohup python t.py &", plain)), "TOS-DETACH")


def test_context_found_from_deeply_nested_cwd(plain):
    put(plain / "nb.py", NB + "    x = 1\n")
    deep = plain.joinpath(*"abcdefghij")
    deep.mkdir(parents=True)
    assert_blocked(run_guard(shell("nohup python t.py &", deep)), "TOS-DETACH")


def test_context_from_marimo_entry_deep_in_a_lock_file(plain):
    put(plain / "uv.lock", "# pad\n" * 60000 + '[[package]]\nname = "marimo"\n')
    assert_blocked(run_guard(shell("nohup python t.py &", plain)), "TOS-DETACH")


# --- robustness ---


@pytest.mark.parametrize(
    "payload",
    [
        {"tool_name": "Bash", "cwd": 5, "tool_input": {"command": "bash execute-code.sh 'print(1)'"}},
        {"tool_name": "MultiEdit", "tool_input": {"file_path": "x.py", "edits": 5}},
        {"tool_name": "Write", "tool_input": {"file_path": "a\u0000b.py", "content": "x = 1\n"}},
        "[" * 100000,
    ],
)
def test_odd_payloads_do_not_crash(payload):
    result = run_guard(payload)
    assert result.returncode == 0, result.stderr.decode()
    assert b"Traceback" not in result.stderr


@pytest.mark.parametrize("command", [";a=" * 200000, "while true\n" * 20000, "while true; do\n" * 3000 + "done\n" * 3000])
def test_pathological_commands_finish_within_the_hook_timeout(molab, command):
    # Catches quadratic blow-ups (minutes), not slowness: these take about 2 s; the hook gives up at 20 s.
    start = time.monotonic()
    run_guard(shell(command, molab))
    assert time.monotonic() - start < 18


def test_inline_unquoted_marimo_token_blocked(plain):
    assert_blocked(run_guard(shell("MARIMO_TOKEN=abc123def456ghi bash execute-code.sh 'print(1)'", plain)), "TOS-SECRET")


@pytest.mark.parametrize(
    "command",
    ['grep -rn "/api/kernel/interrupt" src/', 'git commit -m "docs: never call /api/kernel/interrupt"'],
)
def test_naming_the_restart_endpoint_is_not_calling_it(plain, command):
    assert_allowed(run_guard(shell(command, plain)))


def test_restart_endpoint_called_from_python_blocked(plain):
    command = "python -c \"import requests; requests.post(U + '/api/kernel/interrupt')\""
    assert_blocked(run_guard(shell(command, plain)), "KERNEL-RESTART")


def test_localtunnel_binary_blocked(molab):
    assert_blocked(run_guard(shell("lt --port 2718", molab)), "TOS-TUNNEL")


def test_powershell_start_process_tunnel_blocked(molab):
    command = 'Start-Process ngrok -ArgumentList "http 8080"'
    assert_blocked(run_guard(shell(command, molab, tool="PowerShell")), "TOS-TUNNEL")


def test_payload_piped_from_cat_is_read(plain):
    put(plain / "bad.py", BAD_PAYLOAD)
    assert_blocked(run_guard(shell("cat bad.py | bash execute-code.sh -", plain)), "TOS-DETACH")


@pytest.mark.parametrize(
    "command",
    [
        "python -c \"import time, requests\nwhile True:\n    requests.get(U + '/api/kernel/status')\n    time.sleep(60)\"",
        "python - <<'PY'\nimport time, requests\nwhile True:\n    requests.get(U + '/api/kernel/status')\n    time.sleep(60)\nPY",
    ],
)
def test_python_keepalive_from_the_shell_blocked(molab, command):
    assert_blocked(run_guard(shell(command, molab)), "TOS-KEEPALIVE")


# --- fail-safe: forged lexer markers, guard errors, over-long commands ---


def test_forged_lexer_markers_do_not_disable_the_guard(molab):
    result = run_guard(shell("echo \x0199\x02 <<\x037\x03; nohup python t.py &", molab))
    assert_blocked(result, "TOS-DETACH")
    assert b"Traceback" not in result.stderr


def _main_with(monkeypatch, payload, error=RuntimeError("boom")):
    sys.path.insert(0, str(GUARD.parent))
    import pre_exec_guard as guard

    def broken(_):
        raise error

    monkeypatch.setattr(guard, "evaluate", broken)
    stdin = type("Stdin", (), {"buffer": io.BytesIO(json.dumps(payload).encode())})()
    stderr = io.StringIO()
    stderr.buffer = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stderr", stderr)
    return guard.main(), stderr.getvalue() + stderr.buffer.getvalue().decode()


def test_guard_error_on_risky_call_blocks(monkeypatch):
    code, err = _main_with(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": "nohup python t.py &"}})
    assert code == 2 and "[GUARD-ERROR]" in err


def test_guard_error_on_plain_call_lets_it_through(monkeypatch):
    code, err = _main_with(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": "git status"}})
    assert code == 0 and "guard error (RuntimeError)" in err


def test_overlong_command_with_risky_tail_blocked(plain):
    command = "echo " + "x" * 1_000_100 + "; nohup python t.py &"
    assert_blocked(run_guard(shell(command, plain)), "GUARD-LIMIT")


def test_overlong_plain_command_allowed(plain):
    assert_allowed(run_guard(shell("echo " + "x" * 1_000_100, plain)))


def test_unquoted_windows_program_path_blocked(molab):
    assert_blocked(run_guard(shell(r"C:\tools\ngrok.exe http 8080", molab, tool="PowerShell")), "TOS-TUNNEL")


@pytest.mark.parametrize("program", ["php -r", "Invoke-WebRequest -Method Post -Uri", "some-new-client"])
def test_restart_endpoint_from_any_program_blocked(plain, program):
    assert_blocked(run_guard(shell(f'{program} "$URL/api/kernel/interrupt"', plain)), "KERNEL-RESTART")


def test_script_calling_scratchpad_is_not_its_payload(plain):
    put(plain / "client.py", "import subprocess\nsubprocess.Popen(cmd, start_new_session=True)\n")
    assert_allowed(run_guard(shell("python client.py --endpoint /api/kernel/scratchpad/run", plain)))
