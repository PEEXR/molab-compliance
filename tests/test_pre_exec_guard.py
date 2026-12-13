import json
import os
import subprocess
import sys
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
]

ALWAYS = [
    ("curl -X POST $URL/api/kernel/restart_session", "KERNEL-RESTART"),
    ("curl -X POST $URL/api/kernel/interrupt", "KERNEL-RESTART"),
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
