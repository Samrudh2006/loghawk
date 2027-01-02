"""The dataset fetch must survive a bad minute at the host, and not a bad URL.

The failure that prompted this: the ci run on 2026-12-26 22:51 died with
"OSError: [Errno 101] Network is unreachable" fetching the CSIC mirror, on the
same commit that had passed five hours earlier. A transport fault is worth
another attempt; a 404 is not, and retrying it only delays the report.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import unittest
import urllib.error
from temp_root import directory as temp_dir  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
_spec = importlib.util.spec_from_file_location("fetch", os.path.join(ROOT, "datasets", "fetch.py"))
fetch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fetch)


class _Response:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class RetryingTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.delays = []
        self._real_urlopen = fetch.urllib.request.urlopen
        self._real_sleep = fetch.time.sleep
        fetch.time.sleep = lambda seconds: self.delays.append(seconds)

    def tearDown(self):
        fetch.urllib.request.urlopen = self._real_urlopen
        fetch.time.sleep = self._real_sleep

    def _fail_then(self, failures, payload=b"dataset bytes"):
        def fake_urlopen(request, timeout=None):
            self.calls.append(request.full_url)
            if len(self.calls) <= failures:
                raise urllib.error.URLError(OSError(101, "Network is unreachable"))
            return _Response(payload)
        fetch.urllib.request.urlopen = fake_urlopen

    def test_a_transient_fault_is_retried_and_the_third_attempt_wins(self):
        self._fail_then(2)
        dest = os.path.join(self.tmpdir(), "csic.txt")
        size = fetch.download("https://example.invalid/csic.txt", dest)
        self.assertEqual(len(self.calls), 3)
        # The policy is tuned, not fixed: assert what it has to be true of, so a
        # longer backoff does not fail a test that is really about the retry.
        self.assertEqual(self.delays, list(fetch.RETRY_DELAYS[:2]))
        self.assertEqual(self.delays, sorted(self.delays))
        self.assertGreaterEqual(sum(fetch.RETRY_DELAYS), 60, "the backoff must outlast a short outage")
        self.assertEqual(size, len(b"dataset bytes"))

    def test_three_faults_in_a_row_fail_loudly_with_the_url_and_the_error(self):
        self._fail_then(5)
        dest = os.path.join(self.tmpdir(), "csic.txt")
        with self.assertRaises(SystemExit) as caught:
            fetch.download("https://example.invalid/csic.txt", dest)
        message = str(caught.exception)
        self.assertEqual(len(self.calls), fetch.RETRY_ATTEMPTS)
        self.assertIn("https://example.invalid/csic.txt", message)
        self.assertIn("Network is unreachable", message)

    def test_a_404_is_not_retried(self):
        def fake_urlopen(request, timeout=None):
            self.calls.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
        fetch.urllib.request.urlopen = fake_urlopen
        dest = os.path.join(self.tmpdir(), "csic.txt")
        with self.assertRaises(urllib.error.HTTPError):
            fetch.download("https://example.invalid/missing.txt", dest)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.delays, [])

    def test_a_503_is_retried(self):
        def fake_urlopen(request, timeout=None):
            self.calls.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, 503, "Service Unavailable", {}, None)
        fetch.urllib.request.urlopen = fake_urlopen
        with self.assertRaises(SystemExit):
            fetch.download("https://example.invalid/busy.txt", os.path.join(self.tmpdir(), "busy.txt"))
        self.assertEqual(len(self.calls), fetch.RETRY_ATTEMPTS)


    def test_a_dead_host_falls_back_to_the_archived_copy(self):
        """ita.ee.lbl.gov resolves and refuses connections; the archived copy of the
        same file carries the manifest's hash, so the fallback changes nothing but
        the URL."""
        nasa = "https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz"
        self.assertIn(nasa, fetch.MIRRORS, "the pinned NASA capture has no fallback")
        self.assertTrue(fetch.MIRRORS[nasa], "the pinned NASA capture lists no mirror")
        self.assertIsInstance(fetch.MIRRORS[nasa], list,
                              "every mirror is a list tried in order, so a second one can be tried")

        def fake_urlopen(request, timeout=None):
            self.calls.append(request.full_url)
            if request.full_url == nasa:
                raise urllib.error.URLError(OSError(101, "Network is unreachable"))
            return _Response(b"archived bytes")
        fetch.urllib.request.urlopen = fake_urlopen
        size = fetch.download(nasa, os.path.join(self.tmpdir(), "nasa.gz"))
        self.assertEqual(size, len(b"archived bytes"))
        self.assertEqual(self.calls.count(nasa), fetch.RETRY_ATTEMPTS)
        self.assertEqual(self.calls[-1], fetch.MIRRORS[nasa][0])

    def test_no_fallback_means_the_failure_is_the_answer(self):
        self._fail_then(9)
        with self.assertRaises(SystemExit):
            fetch.download("https://example.invalid/no-mirror.txt", os.path.join(self.tmpdir(), "x"))
        self.assertEqual(len(self.calls), fetch.RETRY_ATTEMPTS)

    def tmpdir(self):
        import tempfile
        return temp_dir("fetch-test-")


if __name__ == "__main__":
    unittest.main(verbosity=2)
