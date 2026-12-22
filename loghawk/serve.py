"""Local preview server for a run directory."""
from __future__ import annotations

import functools
import http.server
import os
import socketserver
import threading
import webbrowser


def run(run_dir: str, port: int = 8000, open_browser: bool = False) -> None:
    run_dir = os.path.abspath(run_dir)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=run_dir)
    with socketserver.TCPServer(("", port), handler) as httpd:
        url = "http://localhost:%d/dashboard.html" % port
        print("serving %s at %s" % (run_dir, url))
        if open_browser:
            threading.Timer(0.6, lambda: webbrowser.open(url)).start()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nstopped")
