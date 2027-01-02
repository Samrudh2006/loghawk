"""Posting a finished run to a case queue, and what the command does when it is refused.

Each test runs the real command against a real local HTTP server, so what is asserted is the
process's exit code and its output, not an internal function's return value. The token is
never on the command line: these tests set it in the environment, as a user would, and check
that it appears in neither stream.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from loghawk.cli import main
from temp_root import directory as temp_dir  # noqa: E402

FAILURE = "Dec 10 06:55:%02d h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
TOKEN = "soc_ing_test-token-not-a-real-one"
REVISION = "a" * 40


class Recorder:
    """A queue that answers with whatever the test says, and remembers what it was sent."""

    def __init__(self, status=201, body=None):
        self.status = status
        self.body = body if body is not None else {"case_id": "case-1", "duplicate": False}
        self.requests = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                recorder.requests.append({
                    "path": self.path,
                    "authorization": self.headers.get("authorization"),
                    "body": json.loads(self.rfile.read(length) or b"{}"),
                })
                payload = json.dumps(recorder.body).encode()
                self.send_response(recorder.status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d/api/ingest" % self.server.server_address[1]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class PostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir()
        self.log = os.path.join(self.tmp, "auth.log")
        # The repository's own sample, so the posted report is a real one with alerts in it.
        sample = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "samples", "openssh-sample.txt")
        with open(sample, encoding="utf-8") as handle:
            payload = handle.read()
        with open(self.log, "w", encoding="utf-8") as handle:
            handle.write(payload)
        self.out = os.path.join(self.tmp, "run")
        self.saved = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def triage(self, url, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["triage", "--input", self.log, "--format", "sshd", "--out", self.out,
                         "--post", url, "--post-revision", REVISION, *extra])
        return code, out.getvalue(), err.getvalue()

    def test_a_run_the_queue_accepts_is_reported_and_exits_zero(self):
        with Recorder(201, {"case_id": "case-1", "duplicate": False}) as queue:
            os.environ["LOGHAWK_INGEST_TOKEN"] = TOKEN
            code, out, err = self.triage(queue.url)
        self.assertEqual(code, 0, err)
        self.assertIn("posted to the queue: case case-1", out)
        sent = queue.requests[0]
        self.assertEqual(sent["authorization"], "Bearer " + TOKEN)
        body = sent["body"]
        self.assertEqual(body["engine"], "loghawk")
        self.assertEqual(body["revision"], REVISION)
        self.assertTrue(body["alert_id"].startswith("loghawk-"))
        self.assertEqual(body["title"], "LogHawk: auth.log")
        # The report is the run the command just wrote, not a summary of it.
        with open(os.path.join(self.out, "run.json"), encoding="utf-8") as handle:
            written = json.load(handle)
        self.assertEqual(body["report"], written)
        self.assertTrue(body["report"]["alerts"], "this log fires alerts, so the report carries them")
        self.assertNotIn(TOKEN, out + err)

    def test_a_duplicate_post_says_so_and_does_not_claim_a_new_case(self):
        with Recorder(200, {"case_id": "case-1", "duplicate": True}) as queue:
            os.environ["LOGHAWK_INGEST_TOKEN"] = TOKEN
            code, out, err = self.triage(queue.url)
        self.assertEqual(code, 0, err)
        self.assertIn("already in the queue: case case-1", out)
        self.assertNotIn("posted to the queue", out)

    def test_a_refused_post_fails_the_run_and_prints_the_queues_reason(self):
        detail = "A LogHawk alert needs stats.alerts, stats.incidents and stats.events"
        with Recorder(422, {"detail": detail}) as queue:
            os.environ["LOGHAWK_INGEST_TOKEN"] = TOKEN
            code, out, err = self.triage(queue.url)
        self.assertEqual(code, 3, "a refused post has to be visible in the exit code")
        self.assertIn(detail, err)
        self.assertIn("refused this run", err)
        self.assertNotIn("posted to the queue", out)
        self.assertNotIn(TOKEN, out + err)

    def test_no_token_means_no_post_and_a_clear_refusal(self):
        os.environ.pop("LOGHAWK_INGEST_TOKEN", None)
        with Recorder() as queue:
            code, out, err = self.triage(queue.url)
        # 3, not 2: the invocation was correct and the environment did not supply the
        # instrument. 1 would accuse the code and 2 would tell every wrapper the command
        # line was wrong, sending a reader after a mistake that does not exist.
        self.assertEqual(code, 3)
        self.assertIn("LOGHAWK_INGEST_TOKEN", err)
        self.assertEqual(queue.requests, [], "nothing should be sent without a token")

    def test_a_revision_that_is_not_a_commit_is_refused_before_sending(self):
        os.environ["LOGHAWK_INGEST_TOKEN"] = TOKEN
        with Recorder() as queue:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["triage", "--input", self.log, "--format", "sshd", "--out", self.out,
                             "--post", queue.url, "--post-revision", "HEAD"])
        self.assertEqual(code, 2)
        self.assertIn("not a 40-character commit hash", err.getvalue())
        self.assertEqual(queue.requests, [])

    def test_the_same_log_twice_is_the_same_alert_id(self):
        from loghawk.ingest import input_alert_id
        self.assertEqual(input_alert_id([self.log]), input_alert_id([self.log]))
        other = os.path.join(self.tmp, "other.log")
        with open(other, "w", encoding="utf-8") as handle:
            handle.write(FAILURE % 9)
        self.assertNotEqual(input_alert_id([self.log]), input_alert_id([other]))


if __name__ == "__main__":
    unittest.main()
