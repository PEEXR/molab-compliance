import http.client
import io
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "molab-compliance" / "scripts"))

import molab_watch as mw


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def read(self):
        return json.dumps(self.payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeServer:
    """Answers the three endpoints the watcher uses; records every request."""

    def __init__(self, state="idle", files=None, fail=None, sessions=None):
        self.state, self.files, self.fail, self.requests = state, files or {}, fail, []
        self.sessions = {"s-1": {"path": "notebook.py"}} if sessions is None else sessions

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        if self.fail:
            raise self.fail
        path = req.full_url.split("://", 1)[1].split("/", 1)[1]
        body = json.loads(req.data.decode()) if req.data else None
        if path == "api/sessions":
            return FakeResponse(self.sessions)
        if path == "api/kernel/status":
            return FakeResponse({"state": self.state})
        if path == "api/files/file_details":
            return FakeResponse({"contents": self.files.get(body["path"], "")})
        if path == "api/files/list_files":
            return FakeResponse({"files": [{"name": "runs", "isDirectory": True}, {"name": "log.txt", "isDirectory": False}]})
        raise AssertionError(f"unexpected endpoint {path}")


def run(args, server, token="tok", pick=()):
    out, err = io.StringIO(), io.StringIO()
    code = mw.main(["--url", "https://nb.example/", "--token", token, *pick, *args], opener=server, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


@pytest.mark.parametrize("state,code", [("idle", 0), ("running", 3), ("stopped", 4), ("unknown", 4)])
def test_status_exit_codes(state, code):
    server = FakeServer(state=state)
    got, out, _ = run(["status"], server)
    assert got == code and out.strip() == state


def test_status_sends_token_and_session_and_never_executes():
    server = FakeServer()
    run(["status"], server)
    status_req = server.requests[-1]
    assert status_req.get_header("Authorization") == "Bearer tok"
    assert status_req.get_header("Marimo-session-id") == "s-1"
    paths = [r.full_url for r in server.requests]
    assert all("/api/sessions" in p or "/api/kernel/status" in p for p in paths)
    assert not any("execute" in p or "scratchpad" in p or "/run" in p for p in paths)


def test_read_with_tail():
    server = FakeServer(files={"/work/log.txt": "a\nb\nc\nd\n"})
    code, out, _ = run(["read", "/work/log.txt", "--tail", "2"], server)
    assert code == 0 and out == "c\nd\n"
    assert server.requests[-1].get_method() == "POST"


def test_ls_marks_directories():
    code, out, _ = run(["ls", "/work"], FakeServer())
    assert code == 0 and out.splitlines() == ["d runs", "- log.txt"]


def test_gone_notebook_exits_4():
    gone = urllib.error.HTTPError("https://nb.example/api/sessions", 410, "Gone", {}, None)
    code, _, err = run(["status"], FakeServer(fail=gone))
    assert code == 4 and "410" in err


def test_unreachable_read_exits_1():
    code, _, err = run(["read", "/x"], FakeServer(fail=urllib.error.URLError("refused")))
    assert code == 1 and "could not reach" in err


def test_token_from_environment(monkeypatch):
    monkeypatch.setenv("MARIMO_TOKEN", "envtok")
    server = FakeServer()
    mw.main(["--url", "https://nb.example", "status"], opener=server, out=io.StringIO(), err=io.StringIO())
    assert server.requests[-1].get_header("Authorization") == "Bearer envtok"


TWO = {"s-1": {"path": "/marimo/a.py"}, "s-2": {"filename": "b.py"}}


def test_status_refuses_to_guess_between_sessions():
    code, out, err = run(["status"], FakeServer(sessions=TWO))
    assert code == 2 and out == ""
    assert "2 sessions on the server" in err and "s-1  /marimo/a.py" in err and "s-2  b.py" in err


def test_status_with_session_id_checks_it_exists():
    server = FakeServer(sessions=TWO)
    code, _, _ = run(["status"], server, pick=("--session", "s-2"))
    assert code == 0
    assert [r.full_url.rsplit("/api/", 1)[1] for r in server.requests] == ["sessions", "kernel/status"]
    assert server.requests[-1].get_header("Marimo-session-id") == "s-2"


def test_status_with_unknown_session_id_lists_sessions():
    code, out, err = run(["status"], FakeServer(sessions=TWO), pick=("--session", "nope"))
    assert code == 2 and out == ""
    assert "0 sessions matching --session 'nope'" in err and "s-1  /marimo/a.py" in err


@pytest.mark.parametrize("name,sid", [("/marimo/a.py", "s-1"), ("b.py", "s-2")])
def test_status_with_file_picks_the_matching_session(name, sid):
    server = FakeServer(sessions=TWO)
    assert run(["status"], server, pick=("--file", name))[0] == 0
    assert server.requests[-1].get_header("Marimo-session-id") == sid


def test_status_with_unknown_file_lists_sessions():
    code, _, err = run(["status"], FakeServer(sessions=TWO), pick=("--file", "c.py"))
    assert code == 2 and "0 sessions matching --file 'c.py'" in err


def test_status_with_no_sessions():
    code, _, err = run(["status"], FakeServer(sessions={}))
    assert code == 2 and "no active sessions" in err


def test_status_rejects_an_unexpected_sessions_shape():
    code, _, err = run(["status"], FakeServer(sessions=[{"id": "s-1"}]))
    assert code == 2 and "unexpected /api/sessions response" in err


def test_read_needs_no_session():
    server = FakeServer(sessions=TWO, files={"/w/log": "x\n"})
    assert run(["read", "/w/log"], server)[0] == 0
    assert not any("/api/sessions" in r.full_url for r in server.requests)


# --- token handling, odd responses, console encoding ---


class Raw:
    """An opener that answers every request with the same raw body, or raises."""

    def __init__(self, body=b"", fail=None):
        self.body, self.fail, self.requests = body, fail, []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        if self.fail:
            raise self.fail
        response = FakeResponse(None)
        response.read = lambda: self.body
        return response


def test_token_whitespace_is_stripped_and_never_echoed():
    server = FakeServer()
    code, _, _ = run(["status"], server, token="SECRETTOK\r\n")
    assert code == 0 and server.requests[-1].get_header("Authorization") == "Bearer SECRETTOK"
    leak = Raw(fail=ValueError("Invalid header value b'Bearer SECRETTOK'"))
    code, _, err = run(["--session", "s", "status"], leak)
    assert code == 4 and "SECRETTOK" not in err


def test_url_query_token_is_used_and_never_echoed():
    server, err = Raw(fail=urllib.error.URLError("refused")), io.StringIO()
    code = mw.main(["--url", "https://nb.example/?access_token=URLTOKEN", "read", "/x"], opener=server,
                   out=io.StringIO(), err=err)
    req = server.requests[0]
    assert code == 1
    assert req.full_url == "https://nb.example/api/files/file_details"
    assert req.get_header("Authorization") == "Bearer URLTOKEN"
    assert "URLTOKEN" not in err.getvalue() and "could not reach https://nb.example" in err.getvalue()


def test_token_not_forwarded_on_cross_host_redirect():
    handler = mw._SameHostRedirect()
    req = urllib.request.Request("https://nb.example/api/sessions", headers={"Authorization": "Bearer t"})
    other = handler.redirect_request(req, None, 302, "Found", {}, "https://elsewhere.example/x")
    same = handler.redirect_request(req, None, 302, "Found", {}, "https://nb.example/y")
    assert other.get_header("Authorization") is None
    assert same.get_header("Authorization") == "Bearer t"


def test_read_prints_characters_the_console_cannot_encode():
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    server = FakeServer(files={"/w/train.log": "epoch 1\n 50%|\u2588\u2588\u2588   | 5/10\n"})
    code = mw.main(["--url", "https://nb.example", "--token", "t", "read", "/w/train.log", "--tail", "1"],
                   opener=server, out=out, err=io.StringIO())
    out.flush()
    assert code == 0
    assert b"5/10" in out.buffer.getvalue()


@pytest.mark.parametrize(
    "args,opener,code,message",
    [
        (["--session", "s", "status"], Raw(b'"idle"'), 4, "unexpected /api/kernel/status"),
        (["--session", "s", "status"], Raw(fail=http.client.IncompleteRead(b"")), 4, "could not reach"),
        (["--session", "s", "status"], Raw(b"<html>login</html>"), 4, "did not return JSON"),
        (["read", "/x"], Raw(b'{"contents": ["a"]}'), 1, "unexpected /api/files/file_details"),
        (["ls", "/x"], Raw(b'["a.txt"]'), 1, "unexpected /api/files/list_files"),
    ],
)
def test_odd_responses_give_documented_exit_codes(args, opener, code, message):
    out, err = io.StringIO(), io.StringIO()
    assert mw.main(["--url", "https://nb.example", "--token", "t", *args], opener=opener, out=out, err=err) == code
    assert message in err.getvalue()


def test_ls_accepts_plain_names():
    code, out, _ = run(["ls", "/x"], Raw(b'{"files": ["a.txt"]}'))
    assert code == 0 and out == "- a.txt\n"
