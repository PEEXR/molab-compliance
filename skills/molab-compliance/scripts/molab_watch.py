"""Watch a molab notebook without touching its kernel.

    python molab_watch.py --url URL [--session ID | --file NAME] status
                                     exit 0 only when idle; 3 running; 4 gone (HTTP 410), unreachable or any other
                                     state; 2 when the session is ambiguous or not found
    python molab_watch.py --url URL read PATH [--tail N]
    python molab_watch.py --url URL ls PATH

The token comes from MARIMO_TOKEN in the environment (keeps it off the command line), or --token.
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
import json
import os
import sys
import urllib.error
import urllib.request

EXIT_IDLE, EXIT_BUSY, EXIT_GONE, EXIT_USAGE = 0, 3, 4, 2
TIMEOUT = 15


class SessionError(Exception):
    pass


class Server:
    def __init__(self, url, token=None, opener=None, session=None, file=None):
        self.base = url.rstrip("/")
        self.token = token
        self.opener = opener or urllib.request.urlopen
        self._session = session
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
            return json.loads(resp.read().decode("utf-8") or "null")

    def session_id(self):
        """GET /api/sessions returns an object keyed by session id, each value carrying the notebook's `path` or
        `filename` (the shape marimo-pair's execute-code.sh reads)."""
        if self._session is not None:
            return self._session
        sessions = self._request("/api/sessions") or {}
        if not isinstance(sessions, dict):
            raise SessionError(f"unexpected /api/sessions response ({type(sessions).__name__}); pass --session ID")

        def label(sid):
            value = sessions[sid] if isinstance(sessions[sid], dict) else {}
            return f"{sid}  {value.get('path') or value.get('filename') or ''}".rstrip()

        ids = list(sessions)
        if self.file:
            ids = [s for s in ids if isinstance(sessions[s], dict)
                   and self.file in (sessions[s].get("path"), sessions[s].get("filename"))]
        if len(ids) == 1:
            self._session = ids[0]
            return self._session
        if not sessions:
            raise SessionError("no active sessions: is the notebook open in the browser?")
        what = f"matching --file {self.file!r}" if self.file else "on the server"
        listing = "\n".join("  " + label(s) for s in sessions)
        raise SessionError(f"{len(ids)} sessions {what}; choose one with --session or --file:\n{listing}")

    def status(self):
        return (self._request("/api/kernel/status", session=True) or {}).get("state", "unknown")

    def read(self, path):
        return (self._request("/api/files/file_details", {"path": path}) or {}).get("contents") or ""

    def ls(self, path):
        files = (self._request("/api/files/list_files", {"path": path}) or {}).get("files") or []
        return [("d " if f.get("isDirectory") else "- ") + str(f.get("name", "")) for f in files]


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
    try:
        if args.command == "status":
            state = server.status()
            print(state, file=out)
            if state == "idle":
                return EXIT_IDLE
            return EXIT_BUSY if state == "running" else EXIT_GONE  # anything else: do not send code
        if args.command == "read":
            lines = server.read(args.path).splitlines()
            print("\n".join(lines[-args.tail:] if args.tail > 0 else lines), file=out)
            return 0
        print("\n".join(server.ls(args.path)), file=out)
        return 0
    except SessionError as exc:
        print(exc, file=err)
        return EXIT_USAGE
    except urllib.error.HTTPError as exc:
        if exc.code == 410:
            print("notebook is gone (HTTP 410, sandbox terminated): resume from your off-box store", file=err)
            return EXIT_GONE
        print(f"HTTP {exc.code} from {server.base}", file=err)
        return EXIT_GONE if args.command == "status" else 1
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"could not reach {server.base}: {exc}", file=err)
        return EXIT_GONE if args.command == "status" else 1


if __name__ == "__main__":
    sys.exit(main())
