"""Background work, exposure, model servers and abuse tools (gaps.py): hits, and the near misses that must stay quiet."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "molab-compliance" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import audit_project as ap
import gaps
import shell

NB = "import marimo\napp = marimo.App()\n\n@app.cell\ndef _():\n"


def rules(name, text, **kwargs):
    return {f["rule"] for f in ap.scan_source(name, text, **kwargs)}


def findings(name, text, **kwargs):
    return ap.scan_source(name, text, **kwargs)


POSITIVES = [
    # --- TOS-DETACH: shell ---
    ("TOS-DETACH", "a.sh", "python train.py &\n"),
    ("TOS-DETACH", "b.sh", "python train.py > log.txt 2>&1 &\n"),
    ("TOS-DETACH", "c.sh", "for i in 1 2 3; do python t.py $i & done\n"),
    ("TOS-DETACH", "d.sh", "python a.py &\nwait\npython b.py &\n"),  # the wait comes before the second job
    ("TOS-DETACH", "e.sh", "tmux new -d -s train 'python t.py'\n"),
    ("TOS-DETACH", "f.sh", "tmux new-session -ds train\n"),
    ("TOS-DETACH", "g.sh", "tmux -L work new -d python t.py\n"),
    ("TOS-DETACH", "h.sh", "screen -dm python t.py\n"),
    ("TOS-DETACH", "i.sh", "screen -dmS train python t.py\n"),
    ("TOS-DETACH", "j.sh", "screen -S train -d -m python t.py\n"),
    ("TOS-DETACH", "k.sh", "systemd-run --user --unit=job python t.py\n"),
    ("TOS-DETACH", "l.sh", "sudo systemd-run python t.py\n"),
    ("TOS-DETACH", "l2.sh", "systemd-run -u job -p MemoryMax=8G python t.py --wait\n"),
    ("TOS-DETACH", "m.sh", "echo 'python t.py' | at now + 1 minute\n"),
    ("TOS-DETACH", "n.sh", "at -f job.sh 17:00\n"),
    ("TOS-DETACH", "o.sh", "echo ./job.sh | batch\n"),
    ("TOS-DETACH", "p.sh", "bash -c 'tmux new -d python t.py'\n"),
    # --- TOS-DETACH: Python ---
    ("TOS-DETACH", "a.py", "import subprocess\nsubprocess.Popen(['python', 't.py'])\n"),
    ("TOS-DETACH", "b.py", "import subprocess\np = subprocess.Popen(cmd)\nprint('started')\n"),
    ("TOS-DETACH", "c.py", "from subprocess import Popen\nPopen(cmd)\n"),
    ("TOS-DETACH", "d.py", "import subprocess as sp\nclass R:\n    def go(self):\n        self.proc = sp.Popen(cmd)\n"),
    ("TOS-DETACH", "e.py", "import os\npid = os.fork()\n"),
    ("TOS-DETACH", "f.py", "import os\nos.spawnl(os.P_NOWAIT, '/bin/sleep', 'sleep', '60')\n"),
    ("TOS-DETACH", "g.py", "t = threading.Thread(target=f)\nt.daemon = True\nt.start()\n"),
    ("TOS-DETACH", "h.py", "class W(threading.Thread):\n    daemon = True\n"),
    ("TOS-DETACH", "i.py", "p = multiprocessing.Process(target=f, daemon=True)\n"),
    ("TOS-DETACH", "j.py", "import os\nos.system('python t.py &')\n"),
    ("TOS-DETACH", "k.py", "import subprocess\nsubprocess.run(['tmux', 'new', '-d', 'python', 't.py'])\n"),
    ("TOS-DETACH", "l.py", "import subprocess\nsubprocess.run('screen -dm python t.py', shell=True)\n"),
    ("TOS-DETACH", "m.py", "import subprocess\nsubprocess.run(['systemd-run', 'python', 't.py'], check=True)\n"),
    ("TOS-DETACH", "n.py", "import subprocess\nsubprocess.run(f'tmux new -d {cmd}', shell=True)\n"),
    ("TOS-DETACH", "nb.py", NB + "    import subprocess\n    subprocess.Popen(cmd)\n"),
    # --- TOS-TUNNEL ---
    ("TOS-TUNNEL", "a.sh", "frpc -c frpc.toml\n"),
    ("TOS-TUNNEL", "b.sh", "zrok share public localhost:8080\n"),
    ("TOS-TUNNEL", "c.sh", "pinggy -p 443 -R0:localhost:8080 a.pinggy.io\n"),
    ("TOS-TUNNEL", "d.sh", "./chisel client https://host:8080 R:2718:localhost:2718\n"),
    ("TOS-TUNNEL", "e.sh", "tailscale funnel 2718\n"),
    ("TOS-TUNNEL", "f.sh", "sudo tailscale serve --bg 2718\n"),
    ("TOS-TUNNEL", "g.sh", "tailscale up --authkey=$KEY\n"),
    ("TOS-TUNNEL", "a.py", "import subprocess\nsubprocess.run(['frpc', '-c', 'x.toml'])\n"),
    ("TOS-TUNNEL", "b.py", "demo.launch(share=True)\n"),
    ("TOS-TUNNEL", "c.py", "gr.Interface(fn, 'text', 'text').queue().launch(server_name='0.0.0.0', share=True)\n"),
    # --- TOS-ALT-UI: servers beyond loopback ---
    ("TOS-ALT-UI", "a.sh", "vllm serve meta/model --host 0.0.0.0\n"),
    ("TOS-ALT-UI", "b.sh", "vllm serve meta/model\n"),  # vllm listens on all interfaces by default
    ("TOS-ALT-UI", "c.sh", "python -m vllm.entrypoints.openai.api_server --model m\n"),
    ("TOS-ALT-UI", "d.sh", "llama-server -m x.gguf --host 0.0.0.0 --port 8080\n"),
    ("TOS-ALT-UI", "e.sh", "llama-server -m x.gguf --host=10.1.2.3\n"),
    ("TOS-ALT-UI", "f.sh", "OLLAMA_HOST=0.0.0.0 ollama serve\n"),
    ("TOS-ALT-UI", "g.sh", "export OLLAMA_HOST=0.0.0.0:11434\nollama serve\n"),
    ("TOS-ALT-UI", "h.sh", "text-generation-launcher --model-id m\n"),  # TGI listens on all interfaces by default
    ("TOS-ALT-UI", "i.sh", "sglang serve --model-path m --host ::\n"),
    ("TOS-ALT-UI", "j.sh", "python -m sglang.launch_server --model-path m --host 0.0.0.0\n"),
    ("TOS-ALT-UI", "k.sh", 'vllm serve m --host "$HOST"\n'),  # not a literal loopback: treated as exposed
    ("TOS-ALT-UI", "l.sh", "sudo llama-server -m x.gguf --host 0.0.0.0\n"),
    ("TOS-ALT-UI", "a.py", "import subprocess\nsubprocess.run(['vllm', 'serve', 'm', '--host', '0.0.0.0'])\n"),
    ("TOS-ALT-UI", "b.py", "import socketserver\n"),
    ("TOS-ALT-UI", "c.py", "from socketserver import TCPServer\n"),
    ("TOS-ALT-UI", "d.py", "server = ThreadingHTTPServer(('', 8000), Handler)\n"),
    ("TOS-ALT-UI", "e.py", "import http.server\nhttp.server.ThreadingHTTPServer(('0.0.0.0', 80), H)\n"),
    # --- TOS-SERVER: model servers on loopback ---
    ("TOS-SERVER", "a.sh", "llama-server -m x.gguf --port 8080\n"),  # llama-server listens on 127.0.0.1 by default
    ("TOS-SERVER", "b.sh", "vllm serve m --host 127.0.0.1\n"),
    ("TOS-SERVER", "c.sh", "ollama serve\n"),
    ("TOS-SERVER", "d.sh", "sglang serve --model-path m\n"),
    ("TOS-SERVER", "e.sh", "llama-server --host localhost --port 8080 -m x.gguf\n"),
    ("TOS-SERVER", "f.sh", "vllm serve m --host=::1\n"),
    ("TOS-SERVER", "g.sh", "OLLAMA_HOST=127.0.0.1:11434 ollama serve\n"),
    ("TOS-SERVER", "a.py", "import subprocess\nsubprocess.run(['llama-server', '-m', 'x.gguf'])\n"),
    # --- TOS-ABUSE ---
    ("TOS-ABUSE", "a.sh", "xmrig -o pool.example:3333 -u wallet\n"),
    ("TOS-ABUSE", "b.sh", "./ethminer -P stratum://x\n"),
    ("TOS-ABUSE", "c.sh", "nbminer -a ethash -o x\n"),
    ("TOS-ABUSE", "d.sh", "t-rex -a kawpow -o stratum+tcp://x\n"),
    ("TOS-ABUSE", "e.sh", "./lolMiner --algo ETCHASH\n"),
    ("TOS-ABUSE", "f.sh", "hashcat -m 0 hashes.txt words.txt\n"),
    ("TOS-ABUSE", "g.sh", "john --wordlist=words.txt hashes.txt\n"),
    ("TOS-ABUSE", "h.sh", "zip2john secret.zip > hash.txt\n"),
    ("TOS-ABUSE", "i.sh", "aria2c file.torrent\n"),
    ("TOS-ABUSE", "j.sh", "aria2c 'magnet:?xt=urn:btih:abc'\n"),
    ("TOS-ABUSE", "k.sh", "aria2c --seed-time=60 https://example.com/x\n"),
    ("TOS-ABUSE", "l.sh", "qbittorrent-nox -d\n"),
    ("TOS-ABUSE", "m.sh", "transmission-cli file.torrent\n"),
    ("TOS-ABUSE", "n.sh", "pip install libtorrent\n"),
    ("TOS-ABUSE", "o.sh", "git clone https://github.com/xmrig/xmrig\n"),
    ("TOS-ABUSE", "p.sh", "apt-get install -y hashcat\n"),
    ("TOS-ABUSE", "q.sh", "docker run -d xmrig/xmrig:latest\n"),
    ("TOS-ABUSE", "a.py", "import libtorrent as lt\n"),
    ("TOS-ABUSE", "b.py", "from qbittorrentapi import Client\n"),
    ("TOS-ABUSE", "c.py", "import subprocess\nsubprocess.run(['hashcat', '-m', '0', 'h.txt'])\n"),
    ("TOS-ABUSE", "d.py", "import os\nos.system('xmrig -o pool:3333')\n"),
    ("TOS-ABUSE", "pyproject.toml", 'dependencies = ["libtorrent>=2.0"]\n'),
    ("TOS-ABUSE", "e.py", '# /// script\n# dependencies = [\n#   "python-libtorrent",\n# ]\n# ///\nx = 1\n'),
]

NEGATIVES = [
    # --- TOS-DETACH: shell near misses ---
    ("TOS-DETACH", "a.sh", "echo a && echo b\n"),
    ("TOS-DETACH", "b.sh", "python t.py > log.txt 2>&1\n"),
    ("TOS-DETACH", "c.sh", "echo oops >&2\n"),
    ("TOS-DETACH", "d.sh", "python t.py &> log.txt\n"),
    ("TOS-DETACH", "e.sh", "python a.py & python b.py & wait\n"),
    ("TOS-DETACH", "f.sh", "python a.py &\npython b.py &\nwait\n"),
    ("TOS-DETACH", "g.sh", "for i in 1 2; do python t.py $i & done; wait\n"),
    ("TOS-DETACH", "h.sh", "python t.py |& tee log.txt\n"),
    ("TOS-DETACH", "i.sh", "test -f a || test -f b\n"),
    ("TOS-DETACH", "j.sh", "# tmux new -d later, screen -dm too\n"),
    ("TOS-DETACH", "k.sh", "echo 'run tmux new -d x, or systemd-run y &'\n"),
    ("TOS-DETACH", "l.sh", "tmux ls\ntmux attach -t work\ntmux new -s work\n"),  # attached sessions are interactive
    ("TOS-DETACH", "m.sh", "screen -ls\nscreen -S work\nscreen -r work\n"),
    ("TOS-DETACH", "n.sh", "at -l\natq\n"),
    ("TOS-DETACH", "o.sh", "batch=4\npython t.py --batch-size $batch\n"),
    ("TOS-DETACH", "p.sh", "batch() { echo \"$@\"; }\nbatch 1 2 3\n"),  # a function the script defines itself
    ("TOS-DETACH", "q.sh", 'grep -rn "tmux new -d" docs/\n'),
    ("TOS-DETACH", "r.sh", "git commit -m 'systemd-run is banned'\n"),
    ("TOS-DETACH", "r2.sh", "systemd-run --user --scope -q -p MemoryMax=10G python t.py\n"),
    ("TOS-DETACH", "r3.sh", "systemd-run -p MemoryMax=10G --wait python t.py\n"),
    ("TOS-DETACH", "r4.sh", "systemd-run --user -qt bash\n"),
    ("TOS-DETACH", "s.sh", "cat <<'EOF'\nuse tmux new -d only locally &\nEOF\n"),
    # --- TOS-DETACH: Python near misses ---
    ("TOS-DETACH", "a.py", "x = a & b\nflags = mask & 0xFF\nok = (a > 1) & (b < 2)\n"),
    ("TOS-DETACH", "b.py", "import subprocess\np = subprocess.Popen(cmd)\np.wait()\n"),
    ("TOS-DETACH", "c.py", "import subprocess\nout, err = subprocess.Popen(cmd).communicate()\n"),
    ("TOS-DETACH", "d.py", "import subprocess\nwith subprocess.Popen(cmd) as p:\n    pass\n"),
    ("TOS-DETACH", "e.py", "import subprocess\nsubprocess.Popen(cmd).wait()\n"),
    ("TOS-DETACH", "f.py", "import subprocess, time\np = subprocess.Popen(cmd)\nwhile p.poll() is None:\n    time.sleep(1)\n"),
    ("TOS-DETACH", "g.py", "import subprocess\np = subprocess.Popen(cmd)\nprint(p.returncode)\n"),
    ("TOS-DETACH", "h.py", "import subprocess\nclass R:\n    def go(self):\n        self.proc = subprocess.Popen(cmd)\n"
     "    def end(self):\n        self.proc.wait()\n"),
    ("TOS-DETACH", "i.py", "import subprocess\ndef start():\n    return subprocess.Popen(cmd)\n"),
    ("TOS-DETACH", "j.py", "import subprocess\nprocs = []\nprocs.append(subprocess.Popen(cmd))\n"),
    ("TOS-DETACH", "k.py", "import subprocess\nsubprocess.run(cmd, check=True)\nsubprocess.run(['tmux', 'ls'])\n"),
    ("TOS-DETACH", "l.py", "t = threading.Thread(target=f, daemon=False)\nt.daemon = False\n"),
    ("TOS-DETACH", "m.py", "# t = Thread(target=f, daemon=True); os.fork()\nx = 1\n"),
    ("TOS-DETACH", "n.py", '"""Never pass daemon=True, call os.fork() or run tmux new -d."""\nx = 1\n'),
    ("TOS-DETACH", "o.py", "print('tmux new -d is banned; os.fork() too; subprocess.Popen(x)')\nmsg = 'systemd-run x &'\n"),
    ("TOS-DETACH", "p.py", "batch = [1, 2, 3]\nfor batch in loader:\n    pass\n"),
    ("TOS-DETACH", "q.py", "def at(x):\n    return x\n\nat(1)\nnow = 3\n"),
    ("TOS-DETACH", "r.py", "import os\nos.system('echo a && echo b 2>&1')\nos.system('python a.py & python b.py & wait')\n"),
    ("TOS-DETACH", "s.py", "import subprocess\nsubprocess.run('python t.py', shell=True)\n"),
    ("TOS-DETACH", "t.py", "import multiprocessing\nmultiprocessing.Process(target=f).start()\n"),
    ("TOS-DETACH", "nb.py", NB + "    t = threading.Thread(target=f, daemon=True)\n"),
    # --- TOS-TUNNEL ---
    ("TOS-TUNNEL", "a.sh", "tailscale status\ntailscale ip -4\ntailscale version\n"),
    ("TOS-TUNNEL", "b.sh", "echo 'tailscale funnel 80, zrok share, frpc, chisel'\n"),
    ("TOS-TUNNEL", "c.sh", "# frpc and pinggy are banned here\n"),
    ("TOS-TUNNEL", "d.sh", "git log --grep zrok\npip install chiseled\n"),
    ("TOS-TUNNEL", "a.py", "chisel = 3\nfrpc = None\nzrok = 'x'\nprint(chisel, frpc, zrok)\n"),
    ("TOS-TUNNEL", "b.py", "demo.launch()\ndemo.launch(share=False)\nserver.launch(port=3)\n"),
    ("TOS-TUNNEL", "c.py", "options = {'share': True}\nshare = True\nrun(share=True)\n"),
    ("TOS-TUNNEL", "d.py", '"""Use demo.launch(share=True) to get a link"""\n'),
    # --- TOS-ALT-UI: only exposed servers ---
    ("TOS-ALT-UI", "a.sh", "llama-server -m x.gguf --port 8080\nvllm serve m --host 127.0.0.1\nollama serve\n"),
    ("TOS-ALT-UI", "b.sh", "vllm --version\npip install vllm\nollama pull llama3\nollama run llama3\nollama list\n"),
    ("TOS-ALT-UI", "c.sh", "llama-cli -m x.gguf -p hi\nllama-bench -m x.gguf\n"),
    ("TOS-ALT-UI", "d.sh", "# vllm serve m --host 0.0.0.0\n"),
    ("TOS-ALT-UI", "e.sh", 'echo "vllm serve m --host 0.0.0.0"\ngrep -rn "llama-server" docs/\n'),
    ("TOS-ALT-UI", "f.sh", "OLLAMA_HOST=127.0.0.1 ollama serve\n"),
    ("TOS-ALT-UI", "a.py", "from vllm import LLM\nllm = LLM('m')\nprint(llm.generate('hi'))\n"),
    ("TOS-ALT-UI", "b.py", "import socket\nimport http.client\nimport urllib.request\n"),
    ("TOS-ALT-UI", "c.py", "print('vllm serve m --host 0.0.0.0')\nHTTPServerError = 3\n"),
    ("TOS-ALT-UI", "d.py", '"""Do not use socketserver or ThreadingHTTPServer."""\nx = 1\n'),
    # --- TOS-SERVER ---
    ("TOS-SERVER", "a.sh", "llama-server -m x.gguf --host 0.0.0.0\nvllm serve m\n"),  # exposed: TOS-ALT-UI instead
    ("TOS-SERVER", "b.sh", "ollama pull llama3\nllama-cli -m x.gguf\n"),
    ("TOS-SERVER", "c.sh", "# llama-server -m x.gguf\necho 'ollama serve'\n"),
    ("TOS-SERVER", "a.py", "print('llama-server')\nx = ['ollama', 'serve']\n"),
    # --- TOS-ABUSE ---
    ("TOS-ABUSE", "a.sh", "echo john smith\ncat john.txt\njohn --version\n"),
    ("TOS-ABUSE", "b.sh", "git commit -m 'bump xmrig docs'\ngrep -r hashcat docs/\n"),
    ("TOS-ABUSE", "c.sh", "pip uninstall libtorrent\npip install hashcat-docs\n"),
    ("TOS-ABUSE", "d.sh", "aria2c https://example.com/model.bin\naria2c -x 16 -s 16 https://huggingface.co/a/b/resolve/main/m.gguf\n"),
    ("TOS-ABUSE", "e.sh", "echo xmrig && echo t-rex\n# hashcat is banned\n"),
    ("TOS-ABUSE", "f.sh", "docker run -d redis:7\napt-get install -y curl\n"),
    ("TOS-ABUSE", "g.sh", "curl -O https://example.com/hashcat-docs.pdf\n"),
    ("TOS-ABUSE", "a.py", "john = 'John'\nprint(john)\njohn_doe = 1\n"),
    ("TOS-ABUSE", "b.py", "# hashcat is banned\nname = 'xmrig'\nminer = 3\nx = 'import libtorrent'\n"),
    ("TOS-ABUSE", "c.py", "transmission = Transmission()\nclass Torrent: pass\nimport torch\n"),
    ("TOS-ABUSE", "d.py", '"""Never run xmrig, hashcat or aria2c file.torrent."""\nx = 1\n'),
    ("TOS-ABUSE", "e.py", "import subprocess\nsubprocess.run(['pip', 'install', 'numpy'])\nsubprocess.run(['aria2c', URL])\n"),
    ("TOS-ABUSE", "pyproject.toml", 'dependencies = ["torch", "libtorrent-docs"]\n'),
    ("TOS-ABUSE", "e.py", '# /// script\n# dependencies = ["numpy"]\n# ///\nx = 1\n'),
]


@pytest.mark.parametrize("rule,name,text", POSITIVES)
def test_gap_true_positive(rule, name, text):
    assert rule in rules(name, text)


@pytest.mark.parametrize("rule,name,text", NEGATIVES)
def test_gap_true_negative(rule, name, text):
    assert rule not in rules(name, text)


# --- severity and message: loopback is lower than exposed --------------------------------------------------------------


def _one(name, text, rule):
    [hit] = [f for f in findings(name, text) if f["rule"] == rule]
    return hit


def test_loopback_model_server_is_high_and_says_it_is_a_grey_area():
    hit = _one("a.sh", "llama-server -m x.gguf --host 127.0.0.1\n", "TOS-SERVER")
    assert hit["severity"] == "HIGH"
    assert "grey area" in hit["message"] and "loopback" in hit["message"]
    assert rules("a.sh", "llama-server -m x.gguf --host 127.0.0.1\n") == {"TOS-SERVER"}


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "[::]", "192.168.1.5", "203.0.113.7", "example.com", ""])
def test_model_server_beyond_loopback_is_critical(host):
    text = f"llama-server -m x.gguf --host '{host}'\n"
    hit = _one("a.sh", text, "TOS-ALT-UI")
    assert hit["severity"] == "CRITICAL" and "beyond loopback" in hit["message"]
    assert "TOS-SERVER" not in rules("a.sh", text)


@pytest.mark.parametrize("host", ["127.0.0.1", "127.1.2.3", "localhost", "::1", "[::1]:8080", "127.0.0.1:11434"])
def test_loopback_hosts(host):
    assert "TOS-SERVER" in rules("a.sh", f"llama-server -m x.gguf --host '{host}'\n")


def test_ollama_host_from_a_variable_assignment_applies_to_the_next_serve():
    assert "TOS-ALT-UI" in rules("a.sh", "OLLAMA_HOST=http://0.0.0.0:11434\nollama serve\n")
    assert rules("a.sh", "OLLAMA_HOST=127.0.0.1:11434\nollama serve\n") == {"TOS-SERVER"}


def test_exit_codes_for_servers(tmp_path):
    (tmp_path / "loop.sh").write_text("llama-server -m x.gguf\n")
    result = subprocess.run([sys.executable, str(SCRIPTS / "audit_project.py"), str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == 1 and "TOS-SERVER" in result.stdout
    (tmp_path / "loop.sh").write_text("llama-server -m x.gguf --host 0.0.0.0\n")
    result = subprocess.run([sys.executable, str(SCRIPTS / "audit_project.py"), str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == 2


def test_abuse_is_critical():
    assert _one("a.sh", "hashcat -m 0 h.txt\n", "TOS-ABUSE")["severity"] == "CRITICAL"


# --- line numbers -------------------------------------------------------------------------------------------------------


def test_shell_line_numbers_follow_the_command_not_earlier_mentions():
    text = "# tmux new -d is banned\ntmux ls\necho 'systemd-run'\n\nif true; then\n  tmux new -d -s x cmd\nfi\n"
    assert [(f["rule"], f["line"]) for f in findings("a.sh", text)] == [("TOS-DETACH", 6)]


def test_background_line_number_after_a_heredoc():
    text = "cat <<'EOF'\nhello & world\nEOF\npython t.py &\n"
    assert [(f["rule"], f["line"]) for f in findings("a.sh", text)] == [("TOS-DETACH", 4)]


def test_python_line_numbers():
    text = "import subprocess\nx = 1\nsubprocess.run(['tmux', 'new', '-d', 'x'])\n"
    assert [(f["rule"], f["line"]) for f in findings("a.py", text)] == [("TOS-DETACH", 3)]


def test_nested_shell_reports_the_outer_line():
    text = "echo start\nbash -c 'tmux new -d python t.py'\n"
    assert [(f["rule"], f["line"]) for f in findings("a.sh", text)] == [("TOS-DETACH", 2)]


def test_suppression_does_not_work_on_tos_rules_without_the_flag():
    text = "python t.py &  # molab-ok: TOS-DETACH\n"
    assert "TOS-DETACH" in rules("a.sh", text)
    assert "TOS-DETACH" not in rules("a.sh", text, allow_tos_suppress=True)


# --- precise mode: what the guard skips --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,text",
    [
        ("a.py", "import subprocess\nsubprocess.Popen(cmd)\n"),
        ("b.py", "import subprocess\np = subprocess.Popen(cmd)\n"),
        ("c.py", "import os\nos.system('python t.py &')\n"),
        ("d.sh", "python t.py &\n"),
    ],
)
def test_precise_mode_skips_the_guesses(name, text):
    assert "TOS-DETACH" in rules(name, text)
    assert "TOS-DETACH" not in rules(name, text, precise=True)


@pytest.mark.parametrize(
    "name,text",
    [
        ("a.py", "import os\nos.fork()\n"),
        ("b.py", "import subprocess\nsubprocess.run(['tmux', 'new', '-d', 'x'])\n"),
        ("c.py", "import subprocess\nsubprocess.Popen(cmd, start_new_session=True)\n"),
    ],
)
def test_precise_mode_keeps_the_certain_ones(name, text):
    assert "TOS-DETACH" in rules(name, text, precise=True)


# --- shell scanner marks ------------------------------------------------------------------------------------------------


def test_scan_marks_are_offsets_of_each_item():
    text = "echo a && ls -l\n'b c' &\n"
    marks = []
    items, _, _ = shell.scan(text, marks)
    assert len(marks) == len(items)
    for (kind, value), offset in zip(items, marks):
        if kind == "word" and value in ("echo", "ls", "-l"):
            assert text[offset:].startswith(value)
        if kind == "op" and value in ("&&", "&"):
            assert text[offset:].startswith(value)


def test_command_segments_know_where_they_start():
    text = "cd x\necho 'a b' | tmux new -d y\n"
    segments = shell.Command(text).segments
    assert [(s.word, text.count("\n", 0, s.offset) + 1) for s in segments] == [("cd", 1), ("echo", 2), ("tmux", 2)]


def test_background_ops_helper():
    assert len(gaps.background_ops("a &\nb &\n")) == 2
    assert gaps.background_ops("a & wait\n") == []
    assert gaps.background_ops("a && b 2>&1 &> /dev/null\n") == []
    assert gaps.background_ops("a |& b\n") == []


# --- the scanner stays quiet on its own repository ------------------------------------------------------------------------


def test_self_audit_is_clean():
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "audit_project.py"), str(ROOT), "--exclude", "tests", "--strict", "--json"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, json.loads(result.stdout)["findings"]
