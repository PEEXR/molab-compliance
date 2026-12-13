"""Watch a molab notebook without touching its kernel.

    python molab_watch.py --url URL [--session ID | --file NAME] status
                                     exit 0 only when idle; 3 running; 4 gone (HTTP 410), unreachable or any other
                                     state; 2 when the session is ambiguous or not found
    python molab_watch.py --url URL read PATH [--tail N]
    python molab_watch.py --url URL ls PATH

The token comes from MARIMO_TOKEN in the environment (keeps it off the command line), --token, or an access_token
in the URL's query. It is sent only to the --url host (not on a redirect elsewhere) and never printed.
`status` needs a session: the only one on the server, or the one chosen with --session (an id from /api/sessions)
or --file (the notebook's path or filename). With several sessions and no choice it stops and lists them, like
marimo-pair's execute-code.sh, rather than guess.

Every call here is answered by the marimo server itself (the kernel status endpoint and the file-explorer API), so
it is safe while a long cell runs. A scratchpad call (execute-code.sh, marimo pair execute) is not: it queues behind
the running cell, the stream ends after about a minute of silence, and the server then interrupts the kernel, which
stops the cell. Run `status` before any scratchpad call and send code only when it says idle.
Standard library only.
"""
import argparse
import http.client
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

EXIT_IDLE, EXIT_BUSY, EXIT_GONE, EXIT_USAGE = 0, 3, 4, 2
TIMEOUT = 15
SENSITIVE_HEADERS = ("Authorization", "Marimo-session-id")


class SessionError(Exception):
    pass


class ResponseError(Exception):
    """The server answered, but not with what the marimo API returns."""


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but never carry the token to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            for name in SENSITIVE_HEADERS:
                new.remove_header(name)
        return new


def _open(req, timeout):
    return urllib.request.build_opener(_SameHostRedirect()).open(req, timeout=timeout)


class Server:
    def __init__(self, url, token=None, opener=None, session=None, file=None):
        parts = urllib.parse.urlsplit(url.strip())
        query_token = urllib.parse.parse_qs(parts.query).get("access_token", [None])[0]
        token = token or query_token
        # The query (which may carry the token) and any user:password@ never go into the base URL or messages.
        host = parts.hostname or ""
        try:
            port = f":{parts.port}" if parts.port else ""
        except ValueError:
            port = ""
        netloc = host + port if "@" in parts.netloc else parts.netloc
        self.base = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path.rstrip("/"), "", ""))
        self.display = f"{parts.scheme}://{host}{port}" if parts.scheme else host + port
        self.token = token.strip() if token else None  # a trailing newline from a token file is not part of it
        self.opener = opener or _open
        self.wanted = session
        self._session = None
        self.file = file

    def _request(self, path, body=None, session=False):
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if session:
            headers["Marimo-Session-Id"] = self.session_id()
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method="POST" if data else "GET")
        with self.opener(req, timeout=TIMEOUT) as resp:
            raw = resp.read()
        try:
            return json.loads(raw.decode("utf-8") or "null")
        except (ValueError, UnicodeDecodeError):
            raise ResponseError(f"{path} did not return JSON: is --url the notebook server, and the token right?")

    def session_id(self):
        """GET /api/sessions returns an object keyed by session id, each value carrying the notebook's `path` or
        `filename` (the shape marimo-pair's execute-code.sh reads)."""
        if self._session is not None:
            return self._session
        try:
            sessions = self._request("/api/sessions") or {}
        except urllib.error.HTTPError as exc:
            if self.wanted and exc.code == 404:  # a server without the listing: trust the id given
                self._session = self.wanted
                return self._session
            raise
        if not isinstance(sessions, dict):
            if self.wanted:
                self._session = self.wanted
                return self._session
            raise SessionError(f"unexpected /api/sessions response ({type(sessions).__name__}); pass --session ID")

        def label(sid):
            value = sessions[sid] if isinstance(sessions[sid], dict) else {}
            return f"{sid}  {value.get('path') or value.get('filename') or ''}".rstrip()

        ids = list(sessions)
        if self.wanted:
            ids = [s for s in ids if s == self.wanted]
        elif self.file:
            ids = [s for s in ids if isinstance(sessions[s], dict)
                   and self.file in (sessions[s].get("path"), sessions[s].get("filename"))]
        if len(ids) == 1:
            self._session = ids[0]
            return self._session
        if not sessions:
            raise SessionError("no active sessions: is the notebook open in the browser?")
        if self.wanted:
            what = f"matching --session {self.wanted!r}"
        else:
            what = f"matching --file {self.file!r}" if self.file else "on the server"
        listing = "\n".join("  " + label(s) for s in sessions)
        raise SessionError(f"{len(ids)} sessions {what}; choose one with --session or --file:\n{listing}")

    def status(self):
        body = self._request("/api/kernel/status", session=True)
        if body is None:
            return "unknown"
        if not isinstance(body, dict):
            raise ResponseError(f"unexpected /api/kernel/status response ({type(body).__name__})")
        state = body.get("state")
        return state if isinstance(state, str) else "unknown"

    def read(self, path):
        body = self._request("/api/files/file_details", {"path": path})
        contents = body.get("contents") if isinstance(body, dict) else None
        if body is not None and not isinstance(body, dict) or contents is not None and not isinstance(contents, str):
            raise ResponseError("unexpected /api/files/file_details response")
        return contents or ""

    def ls(self, path):
        body = self._request("/api/files/list_files", {"path": path})
        files = body.get("files") if isinstance(body, dict) else None
        if body is not None and not isinstance(body, dict) or files is not None and not isinstance(files, list):
            raise ResponseError("unexpected /api/files/list_files response")
        lines = []
        for f in files or []:
            if isinstance(f, dict):
                lines.append(("d " if f.get("isDirectory") else "- ") + str(f.get("name", "")))
            else:
                lines.append("- " + str(f))
        return lines


def _write(stream, text):
    """Print text the console cannot encode (a tqdm bar on cp1252) with escapes instead of failing."""
    try:
        stream.write(text + "\n")
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "ascii"
        stream.write((text + "\n").encode(encoding, "backslashreplace").decode(encoding))


def main(argv=None, opener=None, out=sys.stdout, err=sys.stderr):
    parser = argparse.ArgumentParser(description="Watch a molab notebook without touching its kernel.")
    parser.add_argument("--url", required=True)
    parser.add_argument("--token", default=os.environ.get("MARIMO_TOKEN"))
    pick = parser.add_mutually_exclusive_group()
    pick.add_argument("--session", help="session id from /api/sessions (status only)")
    pick.add_argument("--file", help="choose the session by the notebook's path or filename (status only)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="kernel state: exit 0 idle, 3 busy, 4 gone")
    read = sub.add_parser("read", help="print a file from the notebook's disk")
    read.add_argument("path")
    read.add_argument("--tail", type=int, default=0, help="only the last N lines")
    ls = sub.add_parser("ls", help="list a directory on the notebook's disk")
    ls.add_argument("path")
    args = parser.parse_args(argv)
    server = Server(args.url, args.token, opener, session=args.session, file=args.file)
    failed = EXIT_GONE if args.command == "status" else 1  # status: anything but a clear answer means "send nothing"
    try:
        if args.command == "status":
            text = server.status()
            code = EXIT_IDLE if text == "idle" else EXIT_BUSY if text == "running" else EXIT_GONE
        elif args.command == "read":
            lines = server.read(args.path).splitlines()
            text, code = "\n".join(lines[-args.tail:] if args.tail > 0 else lines), 0
        else:
            text, code = "\n".join(server.ls(args.path)), 0
    except SessionError as exc:
        _write(err, str(exc))
        return EXIT_USAGE
    except urllib.error.HTTPError as exc:
        if exc.code == 410:
            _write(err, "notebook is gone (HTTP 410, sandbox terminated): resume from your off-box store")
            return EXIT_GONE
        _write(err, f"HTTP {exc.code} from {server.display}")
        return failed
    except ResponseError as exc:
        _write(err, f"{server.display}: {exc}")
        return failed
    except urllib.error.URLError as exc:
        _write(err, f"could not reach {server.display}: {exc.reason}")
        return failed
    except (OSError, http.client.HTTPException) as exc:
        _write(err, f"could not reach {server.display}: {type(exc).__name__}")
        return failed
    except ValueError:  # never echo it: http.client puts header values (the token) in these messages
        _write(err, f"invalid request to {server.display}: check --url and the token")
        return failed
    except Exception as exc:
        if args.command != "status":
            raise
        _write(err, f"unexpected error from {server.display} ({type(exc).__name__})")
        return failed
    _write(out, text)
    return code


if __name__ == "__main__":
    sys.exit(main())
