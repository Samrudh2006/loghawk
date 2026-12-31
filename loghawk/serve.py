"""Local preview server for a run directory."""
from __future__ import annotations

import functools
import http.server
import os
import socketserver
import sys
import threading
import webbrowser

from .atomic_io import open_atomic


def prepare(run_dir: str) -> str:
    """The page to advertise for this run directory, building it if it is missing.

    Measured: `loghawk triage --out run` writes queue.md, run.json and tickets/, and
    `serve` advertised /dashboard.html, which nothing had written - the URL 404'd and
    the server's root was a bare directory listing. The dashboard is built from
    run.json here, so one command after a triage run gives a page to read.
    """
    dashboard = os.path.join(run_dir, "dashboard.html")
    if os.path.exists(dashboard):
        return "dashboard.html"
    try:
        from . import report

        html = report.build(run_dir)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("loghawk: no dashboard.html in %s and it could not be built (%s); "
              "serving the directory as it is" % (run_dir, exc), file=sys.stderr)
        return ""
    with open_atomic(dashboard, "w", encoding="utf-8") as handle:
        handle.write(html)
    print("built dashboard.html from run.json in %s" % run_dir)
    return "dashboard.html"


def _handler_for(run_dir: str, page: str):
    """A file handler whose root is the page this run advertises.

    Measured: with dashboard.html built, http://localhost:PORT/ still answered with
    "Directory listing for /" - a visitor who typed the address the server was
    listening on got an index of run.json and tickets/ instead of the dashboard.
    """

    class Handler(http.server.SimpleHTTPRequestHandler):
        def _redirect(self) -> bool:
            if page and self.path in ("/", ""):
                self.send_response(302)
                self.send_header("Location", "/" + page)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return True
            return False

        def do_GET(self):  # noqa: N802 - the name http.server calls
            if self._redirect():
                return
            super().do_GET()

        def do_HEAD(self):  # noqa: N802
            if self._redirect():
                return
            super().do_HEAD()

    return functools.partial(Handler, directory=run_dir)


def run(run_dir: str, port: int = 8000, open_browser: bool = False) -> None:
    run_dir = os.path.abspath(run_dir)
    page = prepare(run_dir)
    handler = _handler_for(run_dir, page)
    with socketserver.TCPServer(("", port), handler) as httpd:
        url = ("http://localhost:%d/%s" % (port, page)) if page else ("http://localhost:%d/" % port)
        print("serving %s at %s" % (run_dir, url))
        if open_browser:
            threading.Timer(0.6, lambda: webbrowser.open(url)).start()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nstopped")
