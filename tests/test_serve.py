"""`loghawk serve` has to serve a page, not a directory listing.

Measured on a fresh run: `loghawk triage --out run` writes queue.md, run.json and
tickets/, and `serve` advertised http://localhost:PORT/dashboard.html - a file
nothing had written. The URL 404'd and the server's root was a bare directory
listing, so the one command the docstring promises ("serve a run and its dashboard
locally") needed a second command nobody was told about.
"""
import os
import shutil
import socketserver
import threading
import unittest
import urllib.error
import urllib.request

from loghawk import cli, serve
from temp_root import directory as temp_dir  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPTURE = os.path.join(ROOT, "samples", "openssh-sample.txt")


class Prepare(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.run_dir = os.path.join(self.dir, "run")
        code = cli.main(["triage", "--input", CAPTURE, "--out", self.run_dir])
        self.assertEqual(0, code)

    def test_a_fresh_run_gets_a_dashboard_to_serve(self):
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "dashboard.html")))
        self.assertEqual("dashboard.html", serve.prepare(self.run_dir))
        page = os.path.join(self.run_dir, "dashboard.html")
        self.assertTrue(os.path.exists(page))
        with open(page, encoding="utf-8") as handle:
            html = handle.read()
        self.assertIn("INC-0001", html)

    def test_an_existing_dashboard_is_not_rebuilt(self):
        page = os.path.join(self.run_dir, "dashboard.html")
        with open(page, "w", encoding="utf-8") as handle:
            handle.write("sentinel")
        self.assertEqual("dashboard.html", serve.prepare(self.run_dir))
        with open(page, encoding="utf-8") as handle:
            self.assertEqual("sentinel", handle.read())

    def test_a_directory_without_a_run_says_so_instead_of_serving_nothing(self):
        empty = os.path.join(self.dir, "empty")
        os.makedirs(empty)
        self.assertEqual("", serve.prepare(empty))


class Root(unittest.TestCase):
    """The address the server listens on has to open the dashboard, not a file index."""

    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.run_dir = os.path.join(self.dir, "run")
        self.assertEqual(0, cli.main(["triage", "--input", CAPTURE, "--out", self.run_dir]))
        self.page = serve.prepare(self.run_dir)
        self.httpd = socketserver.TCPServer(("127.0.0.1", 0), serve._handler_for(self.run_dir, self.page))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def test_root_redirects_to_the_dashboard(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        opener = urllib.request.build_opener(NoRedirect)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            opener.open("http://127.0.0.1:%d/" % self.port, timeout=10)
        self.assertEqual(302, caught.exception.code)
        self.assertEqual("/dashboard.html", caught.exception.headers["Location"])

    def test_root_reaches_the_run_and_not_a_listing(self):
        body = urllib.request.urlopen("http://127.0.0.1:%d/" % self.port, timeout=10).read().decode()
        self.assertNotIn("Directory listing", body)
        self.assertIn("INC-0001", body)


if __name__ == "__main__":
    unittest.main()
