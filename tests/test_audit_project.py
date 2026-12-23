import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "molab-compliance" / "scripts"
AUDIT = SCRIPTS / "audit_project.py"
sys.path.insert(0, str(SCRIPTS))

import audit_project as ap

HF = "hf_" + "Ab3" * 10
MT = "MARIMO_" + "TOKEN"
SK = "sk-" + "Xy9" * 10
NB = "import marimo\napp = marimo.App()\n\n@app.cell\ndef _():\n"


def rules(name, text, **kwargs):
    return {f["rule"] for f in ap.scan_source(name, text, **kwargs)}


def put(path, text):
    path.write_bytes(text.encode("utf-8"))


def run_audit(*args, cwd):
    return subprocess.run([sys.executable, str(AUDIT), *args], cwd=cwd, capture_output=True, text=True)


POSITIVES = [
    ("TOS-TUNNEL", "start.sh", "ngrok http 2718\n"),
    ("TOS-TUNNEL", "tun.py", "subprocess.run(['cloudflared', 'tunnel', '--url', url])\n"),
    ("TOS-TUNNEL", "lt.sh", "npx localtunnel --port 2718\n"),
    ("TOS-TUNNEL", "fwd.sh", "ssh -N -R 8080:localhost:2718 user@host\n"),
    ("TOS-TUNNEL", "fwd2.sh", "ssh -NL 8888:localhost:8888 user@host\n"),
    ("TOS-TUNNEL", "fwd3.sh", "ssh -fNR8080:localhost:2718 user@host\n"),
    ("TOS-TUNNEL", "fwd4.py", "subprocess.run(['ssh', '-R', '80:localhost:2718', 'serveo.net'])\n"),
    ("TOS-TUNNEL", "fwd5.sh", "ssh -i key.pem -D 1080 user@host\n"),
    ("TOS-TUNNEL", "bore.sh", "bore local 2718 --to bore.pub\n"),
    ("TOS-TUNNEL", "cfg.yml", "tunnel: serveo\n"),
    ("TOS-DETACH", "launch.sh", "nohup python train.py > log.txt 2>&1 &\n"),
    ("TOS-DETACH", "spawn.py", "subprocess.Popen(cmd, start_new_session=True)\n"),
    ("TOS-DETACH", "sched.sh", "crontab jobs.txt\n"),
    ("TOS-DETACH", "sched2.py", "subprocess.run(['crontab', 'jobs.txt'])\n"),
    ("TOS-DETACH", "worker.py", "t = threading.Thread(target=f, daemon=True)\n"),
    ("TOS-DETACH", "bg.sh", "./run.sh & disown\n"),
    ("TOS-DETACH", "sid.py", "subprocess.Popen(cmd, preexec_fn=os.setsid)\n"),
    ("TOS-ALT-UI", "ui.py", "import gradio as gr\n"),
    ("TOS-ALT-UI", "pyproject.toml", 'dependencies = ["streamlit>=1.0"]\n'),
    ("TOS-ALT-UI", "nodes.sh", "git clone https://github.com/x/ComfyUI\n"),
    ("TOS-ALT-UI", "tb.sh", "tensorboard --logdir runs\n"),
    ("TOS-ALT-UI", "tb2.py", "from tensorboard import program\n"),
    ("TOS-ALT-UI", "tb3.sh", "python -m tensorboard.main --logdir runs\n"),
    ("TOS-ALT-UI", "serve.py", "import uvicorn\nuvicorn.run(app)\n"),
    ("TOS-ALT-UI", "web.py", "from flask import Flask\napp = Flask(__name__)\napp.run(port=8000)\n"),
    ("TOS-ALT-UI", "files.sh", "python -m http.server 8000\n"),
    ("TOS-SECRET", "cfg.py", f'TOKEN = "{HF}"\n'),
    ("TOS-SECRET", "cfg2.py", f'client = OpenAI(api_key="{SK}")\n'),
    ("TOS-SECRET", "cfg3.py", 'MARIMO_TOKEN = "abc123"\n'),
    ("TOS-SECRET", "cfg4.py", "os.environ['MARIMO_TOKEN'] = 'abc123'\n"),
    ("TOS-SECRET", "cfg5.py", f"# token: {HF}\n"),
    ("TOS-KEEPALIVE", "ping.py", "while True:\n    requests.get(URL + '/api/kernel/status')\n    time.sleep(300)\n"),
    ("TOS-KEEPALIVE", "ping.sh", "while true; do curl -s $URL/api/kernel/status; sleep 600; done\n"),
    ("TOS-KEEPALIVE", "poke.sh", "while :; do\n  bash execute-code.sh 'x = 1'\n  sleep 900\ndone\n"),
    ("KERNEL-RUNCELL", "drive.py", "ctx.run_cell(cell_id)\n"),
    ("KERNEL-RESTART", "reset.sh", "curl -X POST $URL/api/kernel/restart_session\n"),
    ("KERNEL-RESTART", "stop.py", "requests.post(base + '/api/kernel/interrupt')\n"),
    ("WIN-PATHCONV", "read.sh", "bash read-file.sh /marimo/out.log\n"),
    ("WIN-PATHCONV", "pull.py", "subprocess.run(['bash', 'read-file.sh', '/marimo/out.log'])\n"),
    ("WIN-NONASCII", "send.sh", 'echo "done \u2713"\n'),
    ("WIN-NONASCII", "execute-code-wrapper.py", "print('\u2192 sent')\n"),
    ("PROC-PKILL-SELF", "kill.sh", "pkill -f train.py\n"),
    ("PROC-PKILL-SELF", "kill2.sh", "pkill -9 -f train.py\n"),
    ("PROC-PKILL-SELF", "kill.py", "subprocess.run('pkill -f train.py', shell=True)\n"),
    ("HF-SNAPSHOT", "dl.py", "path = snapshot_download(repo_id='x/y')\n"),
    ("PATH-RELATIVE", "train_run.py", "with open('data/out.json', 'w') as f:\n    pass\n"),
    ("PATH-RELATIVE", "stage1.py", "open(f'out/{i}.json')\n"),
    ("PATH-RELATIVE", "eval_runner.py", "import io\nio.open('cfg.yaml')\n"),
    ("GIT-UNPINNED", "setup.sh", "git clone https://github.com/x/y\ncd y\n"),
    ("GIT-UNPINNED", "setup.py", "subprocess.run(['git', 'clone', URL])\nsubprocess.run(['git', 'checkout', 'main'])\n"),
    ("GIT-UNPINNED", "setup2.sh", "git clone https://github.com/x/y\ngit -C y checkout previous\n"),
    ("GIT-UNPINNED", "setup3.sh", "git clone https://github.com/x/y\ngit -C y checkout revisionist\n"),
    ("GIT-UNPINNED", "setup4.sh", "git clone https://github.com/x/y\ngit -C y checkout -q main\n"),
    ("KERNEL-TIMED-EXEC", "watch.sh", "while true; do\n  bash execute-code.sh status.py || exit 3\n  sleep 900\ndone\n"),
    ("KERNEL-TIMED-EXEC", "pull.sh",
     'EXE="${EXE:-$HOME/skills/scripts/execute-code.sh}"\nsend() {\n  bash "$EXE" --url "$1" "$2"\n}\nwhile true; do\n'
     '  while read -r name url; do\n    send "$url" pull.py || break\n  done < boxes.txt\n  sleep 900\ndone\n'),
    ("KERNEL-TIMED-EXEC", "rest_poll.sh",
     'while true; do\n  curl -s -X POST -H "Marimo-Session-Id: $SID" $URL/api/kernel/scratchpad/run -d @status.json || exit 3\n'
     "  sleep 600\ndone\n"),
    ("KERNEL-TIMED-EXEC", "oneline.sh",
     'send() { bash execute-code.sh --url "$1" "$2"; }\nwhile true; do\n  send "$URL" pull.py || exit 3\n  sleep 900\ndone\n'),
    ("KERNEL-TIMED-EXEC", "poll.py",
     "def run(code):\n    requests.post(URL + '/api/kernel/execute', json={'code': code})\n\n"
     "while True:\n    run('x = 1')\n    if finished():\n        break\n    time.sleep(60)\n"),
    ("RESUME-NO-BANK", "run_eval.py", "for x in items:\n    evaluate(x)\n"),
    ("RESUME-NO-BANK", "train_run.py", "train()\n"),
    ("TOS-SERVER", "serve.sh", "llama-server -m model.gguf --port 8080\n"),
    ("TOS-ABUSE", "mine.sh", "./xmrig -o pool.example:3333\n"),
]

NEGATIVES = [
    ("TOS-TUNNEL", "a.sh", "ssh -i key.pem user@host ls\n"),
    ("TOS-TUNNEL", "b.sh", "ssh -l admin host uptime\n"),
    ("TOS-TUNNEL", "c.py", "observer = server_status()\n"),
    ("TOS-TUNNEL", "d.sh", "ssh host \"ls -lR /data\"\n"),
    ("TOS-TUNNEL", "e.sh", "ssh -p 2222 user@host 'cp -R a b'\n"),
    ("TOS-TUNNEL", "f.sh", "ssh -o \"ProxyCommand=ssh -W %h:%p bastion\" host uptime\n"),
    ("TOS-TUNNEL", "g.sh", "ssh-keygen -R github.com\n"),
    ("TOS-TUNNEL", "h.py", "# never expose the box with ngrok\n"),
    ("TOS-DETACH", "nb.py", NB + "    t = threading.Thread(target=f, daemon=True)\n"),
    ("TOS-DETACH", "a.toml", "cron = 'x'\n"),
    ("TOS-DETACH", "a.py", "subprocess.run(cmd, check=True)\n"),
    ("TOS-DETACH", "b.py", "# schedule with cron\n"),
    ("TOS-ALT-UI", "a.py", "import marimo as mo\nmo.ui.slider(1, 10)\n"),
    ("TOS-ALT-UI", "b.py", "app.run(cells)\n"),
    ("TOS-ALT-UI", "c.py", "from torch.utils.tensorboard import SummaryWriter\nw = SummaryWriter('runs')\n"),
    ("TOS-ALT-UI", "pyproject.toml", "dependencies = [\"tensorboard>=2.16\"]\n"),
    ("TOS-SECRET", "a.py", "token = os.environ['HF_TOKEN']\n"),
    ("TOS-SECRET", "b.py", "MARIMO_TOKEN = os.environ.get('MARIMO_TOKEN')\n"),
    ("TOS-SECRET", "c.py", 'name = "task-abcdefghijklmnopqrstuvwxyz"\n'),
    ("TOS-SECRET", "d.py", 'prefix = "hf_"\n'),
    ("TOS-SECRET", "e.sh", MT + '="$2" bash run.sh\n'),
    ("TOS-SECRET", "f.sh", MT + "='${TOKEN}' bash run.sh\n"),
    ("KERNEL-TIMED-EXEC", "wait_then_run.sh",
     "while true; do curl -s $URL/api/kernel/status | grep -q idle && break; sleep 30; done\nbash execute-code.sh job.py\n"),
    ("KERNEL-TIMED-EXEC", "tail.sh", "while true; do\n  bash read-file.sh --tail 5 out.log || exit 1\n  sleep 300\ndone\n"),
    ("KERNEL-TIMED-EXEC", "own_line_do.sh",
     "while true\ndo\n  curl -s $URL/api/kernel/status | grep -q idle && break\n  sleep 30\ndone\nbash execute-code.sh job.py\n"),
    ("KERNEL-TIMED-EXEC", "words.sh",
     "while true; do\n  # do not restart the kernel here\n  echo all done\n  bash read-file.sh --tail 5 out.log || break\n"
     "  sleep 60\ndone\nbash execute-code.sh job.py\n"),
    ("KERNEL-TIMED-EXEC", "token_wait.sh",
     'while true; do\n  curl -s -H "Authorization: Bearer $' + MT + '" $URL/api/kernel/status | grep -q idle && break\n'
     "  sleep 30\ndone\n"),
    ("KERNEL-TIMED-EXEC", "token_tail.sh",
     "while true; do\n  " + MT + "=$T bash read-file.sh --tail 5 out.log || exit 1\n  sleep 300\ndone\n"),
    ("KERNEL-TIMED-EXEC", "token_helper.py",
     "def token():\n    return os.environ['" + MT + "']\n\nwhile True:\n"
     "    s = requests.get(URL + '/api/kernel/status', headers={'Authorization': 'Bearer ' + token()}).json()\n"
     "    if s['state'] == 'idle':\n        break\n    time.sleep(30)\n"),
    ("KERNEL-TIMED-EXEC", "cells.py",
     NB + "    ctx.run_cell(cid)\n\n\n@app.cell\ndef _():\n    while True:\n        for _ in range(3):\n            step()\n"
     "        if finished():\n            break\n        time.sleep(60)\n"),
    ("TOS-KEEPALIVE", "wait.py", "while True:\n    s = requests.get(URL + '/api/kernel/status').json()\n    if s['status'] == 'idle':\n        break\n    time.sleep(30)\n"),
    ("TOS-KEEPALIVE", "loop.py", "while True:\n    step()\n    time.sleep(1)\n"),
    ("TOS-KEEPALIVE", "wait.sh", "while true; do curl -s $URL/api/kernel/status | grep -q idle && break; sleep 30; done\n"),
    ("KERNEL-RUNCELL", "a.py", "ctx.enqueue_command(ExecuteCellsCommand(cell_ids=[cid]))\n"),
    ("KERNEL-RESTART", "a.sh", "curl -s $URL/api/kernel/status\n"),
    ("WIN-PATHCONV", "a.sh", "export MSYS_NO_PATHCONV=1\nbash read-file.sh /marimo/out.log\n"),
    ("WIN-PATHCONV", "b.sh", "MSYS_NO_PATHCONV=1 bash read-file.sh /marimo/out.log\n"),
    ("WIN-PATHCONV", "a.py", "LOG = '/marimo/out.log'\n"),
    ("WIN-NONASCII", "a.py", "print('\u2713')\n"),
    ("WIN-NONASCII", "a.sh", "echo done\n"),
    ("PROC-PKILL-SELF", "a.sh", 'kill "$(cat run.pid)"\n'),
    ("PROC-PKILL-SELF", "b.sh", "pkill python\n"),
    ("HF-SNAPSHOT", "a.py", "hf_hub_download(repo_id='x/y', filename='a.bin')\n"),
    ("PATH-RELATIVE", "train_run.py", "ROOT = Path(__file__).resolve().parent\nopen(ROOT / 'out.json')\n"),
    ("PATH-RELATIVE", "helpers.py", "open('data.json')\n"),
    ("PATH-RELATIVE", "run_x.py", "open('/abs/out.json')\nopen('C:/data/x.json')\nopen(f'{root}/x.json')\n"),
    ("PATH-RELATIVE", "stage2.py", "def broken(:\n"),
    ("GIT-UNPINNED", "setup.sh", "git clone https://github.com/x/y\ngit -C y checkout 3f2a9c1d\n"),
    ("GIT-UNPINNED", "setup2.sh", "git clone \"$REPO\" y && cd y && git checkout \"$PINNED_SHA\"\n"),
    ("GIT-UNPINNED", "setup.py", "subprocess.run(['git', 'clone', URL])\nsubprocess.run(['git', 'checkout', COMMIT_SHA])\n"),
    ("GIT-UNPINNED", "setup3.py", "os.system(f'git clone {url} && git -C y reset --hard {sha}')\n"),
    ("GIT-UNPINNED", "setup4.py", "raise RuntimeError(f'git clone failed: {err}')\n"),
    ("GIT-UNPINNED", "setup5.py", "# !git clone https://github.com/x/y\n"),
    ("GIT-UNPINNED", "setup6.sh", "git clone https://github.com/x/y\ngit -C y checkout \"$commit_id\"\n"),
    ("GIT-UNPINNED", "setup7.py",
     "subprocess.run(['git', 'clone', '-q', URL, repo])\nsubprocess.run(['git', '-C', repo, 'checkout', '-q', REPO_SHA])\n"),
    ("GIT-UNPINNED", "setup8.sh", "git clone https://github.com/x/y\ngit -C y checkout --quiet 3f2a9c1d\n"),
    ("RESUME-NO-BANK", "run_eval.py", "from huggingface_hub import HfApi\napi = HfApi()\n"),
    ("RESUME-NO-BANK", "run_sync.py", "fs.put(local, 's3://bucket/out')\n"),
    ("RESUME-NO-BANK", "eval.py", "for x in items:\n    evaluate(x)\n"),
    ("RESUME-NO-BANK", "tools/tests/run_all.py", "for t in TESTS:\n    subprocess.run(t)\n"),
    ("TOS-SERVER", "a.sh", "ollama pull llama3\n"),
    ("TOS-ABUSE", "a.sh", "echo john smith\n"),
    ("PATH-RELATIVE", "tests/run_fixture.py", "open('fixture.json')\n"),
]


@pytest.mark.parametrize("rule,name,text", POSITIVES)
def test_rule_true_positive(rule, name, text):
    assert rule in rules(name, text)


@pytest.mark.parametrize("rule,name,text", NEGATIVES)
def test_rule_true_negative(rule, name, text):
    assert rule not in rules(name, text)


def test_every_rule_has_positive_and_negative_case():
    expected = set(ap.MESSAGES)
    assert {r for r, _, _ in POSITIVES} | {"WIN-CRLF"} == expected
    assert {r for r, _, _ in NEGATIVES} | {"WIN-CRLF"} == expected


@pytest.mark.parametrize(
    "name,data,flagged",
    [
        ("run.sh", b"echo hi\r\necho bye\r\n", True),
        ("notes.py", b"import marimo\r\n", True),
        ("cfg.json", b'{"host": "molab"}\r\n', False),
        ("run_job.py", b'"""Run on molab."""\r\n', True),
        ("plain.py", b"x = 1\r\n", False),
        ("run2.sh", b"echo hi\necho bye\n", False),
    ],
)
def test_win_crlf(tmp_path, name, data, flagged):
    (tmp_path / name).write_bytes(data)
    findings, _ = ap.audit(tmp_path)
    assert any(f["rule"] == "WIN-CRLF" for f in findings) is flagged


def test_finding_fields_and_line_numbers():
    [finding] = ap.scan_source("x.py", "a = 1\nb = 2\npath = snapshot_download(repo_id='x/y')\n")
    assert finding == {
        "rule": "HF-SNAPSHOT",
        "severity": "HIGH",
        "path": "x.py",
        "line": 3,
        "message": ap.MESSAGES["HF-SNAPSHOT"],
        "snippet": "path = snapshot_download(repo_id='x/y')",
    }


def test_secret_snippet_is_redacted():
    [finding] = ap.scan_source("cfg.py", f'TOKEN = "{HF}"\n')
    assert HF not in finding["snippet"]
    assert "<redacted>" in finding["snippet"]


def test_suppression_hides_matching_rule():
    assert "HF-SNAPSHOT" not in rules("a.py", "snapshot_download(repo_id='x')  # molab-ok: HF-SNAPSHOT\n")


def test_suppression_accepts_multiple_ids():
    text = "subprocess.run('pkill -f x', shell=True)  # molab-ok: HF-SNAPSHOT, PROC-PKILL-SELF\n"
    assert "PROC-PKILL-SELF" not in rules("a.py", text)


def test_suppression_with_other_rule_id_does_not_hide():
    assert "HF-SNAPSHOT" in rules("a.py", "snapshot_download(repo_id='x')  # molab-ok: PATH-RELATIVE\n")


def test_suppression_only_applies_to_its_line():
    text = "snapshot_download(repo_id='x')\nx = 1  # molab-ok: HF-SNAPSHOT\n"
    assert "HF-SNAPSHOT" in rules("a.py", text)


def test_tos_suppression_ignored_without_flag():
    text = "ngrok http 2718  # molab-ok: TOS-TUNNEL\n"
    assert "TOS-TUNNEL" in rules("a.sh", text)
    assert "TOS-TUNNEL" not in rules("a.sh", text, allow_tos_suppress=True)


def test_exit_code_levels():
    assert ap.exit_code([]) == 0
    assert ap.exit_code([{"severity": "MEDIUM"}]) == 0
    assert ap.exit_code([{"severity": "MEDIUM"}], strict=True) == 1
    assert ap.exit_code([{"severity": "HIGH"}, {"severity": "MEDIUM"}]) == 1
    assert ap.exit_code([{"severity": "CRITICAL"}, {"severity": "HIGH"}]) == 2


@pytest.fixture
def project(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    return proj


def test_cli_clean_project_exits_zero(project):
    put(project / "nb.py", NB + "    x = 1\n")
    result = run_audit(str(project), cwd=Path.cwd())
    assert result.returncode == 0, result.stdout + result.stderr
    assert "0 CRITICAL, 0 HIGH, 0 MEDIUM across 1 files -> exit 0" in result.stdout


def test_cli_medium_only_respects_strict(project):
    put(project / "setup.sh", "git clone https://github.com/x/y\n")
    assert run_audit(str(project), cwd=Path.cwd()).returncode == 0
    assert run_audit(str(project), "--strict", cwd=Path.cwd()).returncode == 1


def test_cli_high_exits_one(project):
    put(project / "dl.py", "snapshot_download(repo_id='x/y')\n")
    result = run_audit(str(project), cwd=Path.cwd())
    assert result.returncode == 1
    assert "HF-SNAPSHOT" in result.stdout and "dl.py:1" in result.stdout


def test_cli_critical_exits_two(project):
    put(project / "dl.py", "snapshot_download(repo_id='x/y')\n")
    put(project / "tunnel.sh", "ngrok http 2718\n")
    assert run_audit(str(project), cwd=Path.cwd()).returncode == 2


def test_cli_json_report(project):
    put(project / "tunnel.sh", "ngrok http 2718\n")
    put(project / "cfg.py", f'TOKEN = "{HF}"\n')
    result = run_audit(str(project), "--json", cwd=Path.cwd())
    report = json.loads(result.stdout)
    assert result.returncode == report["exit_code"] == 2
    assert report["counts"] == {"CRITICAL": 2, "HIGH": 0, "MEDIUM": 0}
    assert report["files_scanned"] == 2
    assert {(f["rule"], f["path"], f["line"]) for f in report["findings"]} == {
        ("TOS-TUNNEL", "tunnel.sh", 1),
        ("TOS-SECRET", "cfg.py", 1),
    }
    assert HF not in result.stdout


def test_cli_relative_path_argument(project):
    put(project / "tunnel.sh", "ngrok http 2718\n")
    result = run_audit("../proj", cwd=Path.cwd())
    assert result.returncode == 2


def test_cli_single_file_target(project):
    target = project / "dl.py"
    put(target, "snapshot_download(repo_id='x/y')\n")
    result = run_audit(str(target), "--json", cwd=Path.cwd())
    assert json.loads(result.stdout)["findings"][0]["path"] == "dl.py"
    assert result.returncode == 1


def test_cli_exclude_glob(project):
    (project / "vendor").mkdir()
    put(project / "vendor" / "tunnel.sh", "ngrok http 2718\n")
    put(project / "scratch_tunnel.sh", "ngrok http 2718\n")
    assert run_audit(str(project), cwd=Path.cwd()).returncode == 2
    result = run_audit(str(project), "--exclude", "vendor", "--exclude", "scratch_*", cwd=Path.cwd())
    assert result.returncode == 0, result.stdout


def test_cli_skips_default_dirs_and_unscanned_extensions(project):
    for skipped in ("node_modules", ".venv", ".git", "__pycache__", "dist", "build"):
        (project / skipped).mkdir()
        put(project / skipped / "tunnel.sh", "ngrok http 2718\n")
    put(project / "notes.md", "ngrok http 2718\n")
    result = run_audit(str(project), cwd=Path.cwd())
    assert result.returncode == 0, result.stdout


def test_cli_allow_tos_suppress_flag(project):
    put(project / "doc.yml", "example: ngrok  # molab-ok: TOS-TUNNEL\n")
    assert run_audit(str(project), cwd=Path.cwd()).returncode == 2
    assert run_audit(str(project), "--allow-tos-suppress", cwd=Path.cwd()).returncode == 0


def test_cli_missing_path_errors(project):
    result = run_audit(str(project / "nope"), cwd=Path.cwd())
    assert result.returncode == 64  # not 2, which means CRITICAL findings
    assert "path not found" in result.stderr


def test_self_audit_is_clean():
    result = run_audit(str(ROOT), "--exclude", "tests", cwd=ROOT)
    assert result.returncode == 0, result.stdout


def test_repo_has_no_crlf_in_scripts():
    offenders = [
        p.relative_to(ROOT).as_posix()
        for p in ROOT.rglob("*")
        if p.suffix in {".sh", ".py"} and ".git" not in p.parts and b"\r\n" in p.read_bytes()
    ]
    assert offenders == []


def test_nested_shell_loop_body_reaches_the_outer_done():
    text = "while true; do\n  for f in a b; do\n    echo $f\n  done\n  bash execute-code.sh x.py || exit 1\n  sleep 60\ndone\n"
    assert "KERNEL-TIMED-EXEC" in rules("loop.sh", text)


# --- audit findings: loop forms, Flask, secrets, output ---

AUDIT_POSITIVES = [
    ("TOS-KEEPALIVE", "paren.py", "while(True):\n    requests.get(URL + '/api/kernel/status')\n    time.sleep(60)\n"),
    ("TOS-KEEPALIVE", "quoted_exit.sh", "while true; do curl $U/api/kernel/status; echo 'no exit'; sleep 60; done\n"),
    ("TOS-KEEPALIVE", "after_cd.sh", "cd /tmp && while true; do curl -s $U/api/kernel/status; sleep 60; done\n"),
    ("KERNEL-TIMED-EXEC", "multiline_def.py",
     "def push(\n    code,\n):\n    requests.post(URL + '/api/kernel/execute', json={'code': code})\n\n"
     "while True:\n    push('x')\n    time.sleep(60)\n"),
    ("KERNEL-TIMED-EXEC", "method.py",
     "class W:\n    def push(self, c):\n        requests.post(URL + '/api/kernel/execute', json={'code': c})\n\n"
     "    def loop(self):\n        while True:\n            self.push('x')\n            time.sleep(60)\n"),
    ("KERNEL-TIMED-EXEC", "function_keyword.sh",
     'function push {\n  bash execute-code.sh "$1"\n}\nwhile true; do\n  push x.py || exit 1\n  sleep 60\ndone\n'),
    ("KERNEL-TIMED-EXEC", "dedented_string.py",
     "while True:\n    code = '''\nx = 1\n'''\n    requests.post(URL + '/api/kernel/execute', json={'code': code})\n"
     "    if finished():\n        break\n    time.sleep(60)\n"),
    ("KERNEL-TIMED-EXEC", "py_exec_var.py",
     "EXE = '/opt/skills/execute-code.sh'\nwhile True:\n    subprocess.run(['bash', EXE, 'job.py'])\n"
     "    if finished():\n        break\n    time.sleep(60)\n"),
    ("TOS-SECRET", "tok.sh", "export MARIMO_TOKEN=abcdef0123456789abcdef\n"),
    ("TOS-SECRET", "tok.json", '{"MARIMO_TOKEN": "abc123def456"}\n'),
    ("TOS-SECRET", "tok.yml", "env:\n  MARIMO_TOKEN: abcdef0123456789\n"),
    ("PROC-PKILL-SELF", "kill2.sh", "pkill --full train.py\n"),
    ("TOS-TUNNEL", "fwd6.sh", "ssh user@host -N -R 8080:localhost:80\n"),
]

AUDIT_NEGATIVES = [
    ("TOS-ALT-UI", "nb_flask.py",
     NB + '    mo.md("Unlike Flask, marimo is reactive")\n\nif __name__ == "__main__":\n    app.run()\n'),
    ("TOS-KEEPALIVE", "bg_done.sh", "while true; do sleep 1 & done\nwait\nbash execute-code.sh nb x\n"),
    ("KERNEL-TIMED-EXEC", "log_var.sh", "LOG=/tmp/execute-code.log\nwhile true; do\n  date >> $LOG\n  sleep 60\ndone\n"),
    ("KERNEL-TIMED-EXEC", "uv_run.sh",
     'run() { bash execute-code.sh "$1"; }\nwhile true; do\n  uv run check.py && break\n  sleep 60\ndone\n'),
    ("KERNEL-TIMED-EXEC", "wait_then_run_once.sh",
     'while true; do if [ "$(status)" = idle ]; then bash execute-code.sh nb x; break; fi; sleep 5; done\n'),
    ("KERNEL-TIMED-EXEC", "wait_then_run_once.py",
     "while True:\n    if status() == 'idle':\n        requests.post(URL + '/api/kernel/execute', json={'code': c})\n"
     "        break\n    time.sleep(5)\n"),
    ("TOS-SECRET", "sklearn.py", 'CSS = ".sk-toggleable__label-arrow:before {content: x}"\n'),
    ("TOS-SECRET", "placeholder.py", 'api_key = "sk-your-api-key-goes-here-xxxx"\n'),
    ("TOS-SECRET", "placeholder2.py", 'MARIMO_TOKEN = "<your-token>"\n'),
    ("TOS-SECRET", "placeholder3.py", 'MARIMO_TOKEN = "..."\n'),
    ("TOS-SECRET", "env_name.sh", "export MARIMO_TOKEN=$TOKEN\n"),
    ("WIN-PATHCONV", "clone.sh", "git clone https://github.com/marimo-team/marimo/\nls ~/src/marimo/docs\n"),
]


@pytest.mark.parametrize("rule,name,text", AUDIT_POSITIVES)
def test_audit_finding_positive(rule, name, text):
    assert rule in rules(name, text)


@pytest.mark.parametrize("rule,name,text", AUDIT_NEGATIVES)
def test_audit_finding_negative(rule, name, text):
    assert rule not in rules(name, text)


def test_flask_app_still_flagged_next_to_marimo_mention():
    assert "TOS-ALT-UI" in rules("web2.py", "# not marimo\nfrom flask import Flask\napp = Flask(__name__)\napp.run()\n")


def test_cli_non_ascii_file_name_on_cp1252_console(project):
    (project / "uni").mkdir()
    put(project / "uni" / "\u65e5\u672c.py", "ctx.run_cell(x)\n")
    result = subprocess.run(
        [sys.executable, str(AUDIT), str(project / "uni")],
        capture_output=True, env=dict(os.environ, PYTHONIOENCODING="cp1252"),
    )
    assert result.returncode == 1, result.stderr.decode(errors="replace")
    assert b"Traceback" not in result.stderr


def test_large_file_with_many_clones_is_not_quadratic():
    # This took minutes when each clone rescanned the rest of the file; it now takes well under a second.
    start = time.monotonic()
    rules("setup.sh", "bash execute-code.sh x\n" + "git clone x\n" * 5000)
    assert time.monotonic() - start < 15
