import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "skills" / "molab-compliance" / "scripts" / "pre_exec_guard.py"
HF = "hf_" + "Ab3" * 10
SK = "sk-" + "Xy9" * 10
NB = "import marimo\napp = marimo.App()\n\n@app.cell\ndef _():\n"


def run_guard(payload, cwd=None):
    data = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run([sys.executable, str(GUARD)], input=data.encode(), capture_output=True, cwd=cwd)


def shell(command, tool="Bash"):
    return {"session_id": "t", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": command}}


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


@pytest.mark.parametrize(
    "command,rule",
    [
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
        ("curl -X POST $URL/api/kernel/restart_session", "KERNEL-RESTART"),
        ("curl -X POST $URL/api/kernel/interrupt", "KERNEL-RESTART"),
        ("pkill -f train.py", "PROC-PKILL-SELF"),
        ("pkill -9 -f train.py", "PROC-PKILL-SELF"),
        ("bash read-file.sh /marimo/out.log", "WIN-PATHCONV"),
        (f"bash execute-code.sh 'os.environ[\"HF_TOKEN\"] = \"{HF}\"'", "TOS-SECRET"),
        (f"marimo pair execute --code \"key = '{SK}'\"", "TOS-SECRET"),
    ],
)
def test_shell_blocked(command, rule):
    assert_blocked(run_guard(shell(command)), rule)


def test_powershell_tool_is_guarded():
    result = run_guard(shell("ngrok http 2718", tool="PowerShell"))
    assert_blocked(result, "TOS-TUNNEL")
    assert "blocked this PowerShell call" in result.stderr.decode()


def test_multiple_reasons_are_reported():
    result = run_guard(shell("nohup ngrok http 2718"))
    stderr = result.stderr.decode()
    assert result.returncode == 2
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
        "python audit_project.py . --json",
        "bash execute-code.sh 'print(1)'",
        f"export HF_TOKEN={HF}",
    ],
)
def test_shell_allowed(command):
    assert_allowed(run_guard(shell(command)))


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


def test_write_alt_ui_outside_notebook_allowed(tmp_path):
    assert_allowed(run_guard(write(tmp_path / "ui.py", "import gradio as gr\n")))


def test_write_markdown_mentioning_tunnels_allowed(tmp_path):
    assert_allowed(run_guard(write(tmp_path / "notes.md", "Never use ngrok or nohup on molab.\n")))


def test_edit_existing_notebook_blocked(tmp_path):
    notebook = tmp_path / "nb.py"
    notebook.write_bytes((NB + "    x = 1\n").encode())
    assert_blocked(run_guard(edit(notebook, "import streamlit as st")), "TOS-ALT-UI")


def test_edit_non_notebook_allowed(tmp_path):
    script = tmp_path / "tool.py"
    script.write_bytes(b"x = 1\n")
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


def test_guard_runs_from_any_cwd(tmp_path):
    assert_blocked(run_guard(shell("ngrok http 1"), cwd=tmp_path), "TOS-TUNNEL")
    assert_allowed(run_guard(shell("git status"), cwd=tmp_path))
