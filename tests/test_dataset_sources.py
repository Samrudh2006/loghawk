"""A dead dataset has to be reported as dead, not as reachable.

datasets/check_sources.py asks each pinned URL whether it is still there. The
classification is the whole point: a 200 is ok, a URL with a recorded mirror is
mirrored, anything else is gone - and a transport fault must not be mistaken for
a live source.
"""
from __future__ import annotations

import importlib.util
import os
import unittest
import urllib.error
from temp_root import directory as temp_dir  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
_spec = importlib.util.spec_from_file_location(
    "check_sources", os.path.join(ROOT, "datasets", "check_sources.py"))
check_sources = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_sources)


class _Response:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self._real = check_sources.urllib.request.urlopen

    def tearDown(self):
        check_sources.urllib.request.urlopen = self._real

    def test_a_200_is_a_live_source(self):
        check_sources.urllib.request.urlopen = lambda request, timeout=None: _Response(200)
        self.assertEqual(check_sources.probe("https://example.invalid/a", 1), (200, ""))

    def test_a_404_is_reported_with_its_code(self):
        def raise_404(request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
        check_sources.urllib.request.urlopen = raise_404
        status, detail = check_sources.probe("https://example.invalid/b", 1)
        self.assertEqual(status, 404)
        self.assertIn("Not Found", detail)

    def test_an_unreachable_host_is_zero_and_not_a_pass(self):
        def refuse(request, timeout=None):
            raise urllib.error.URLError(OSError(101, "Network is unreachable"))
        check_sources.urllib.request.urlopen = refuse
        status, detail = check_sources.probe("https://example.invalid/c", 1)
        self.assertEqual(status, 0)
        self.assertIn("Network is unreachable", detail)


class EvtxBaselineArchives(unittest.TestCase):
    """The benign Windows corpus is where the published false-positive rate comes from."""

    def test_every_archive_carries_a_hash_and_a_size(self):
        from datasets import fetch
        self.assertEqual(2, len(fetch.EVTX_BASELINE_ARCHIVES))
        for name, rel, digest, size in fetch.EVTX_BASELINE_ARCHIVES:
            self.assertTrue(name.endswith(".tgz"), name)
            self.assertIn(name, rel, rel)
            self.assertRegex(digest, r"^[0-9a-f]{64}$", name)
            self.assertGreater(size, 1000000, name)

    def test_a_changed_archive_is_reported_and_a_missing_one_is_named(self):
        import os, tempfile, shutil
        from datasets import fetch
        directory = temp_dir()
        self.addCleanup(shutil.rmtree, directory, True)
        problems = fetch.verify_evtx_baseline(directory)
        self.assertEqual(2, len(problems))
        self.assertTrue(all("missing" in problem for problem in problems), problems)
        name, rel, _digest, _size = fetch.EVTX_BASELINE_ARCHIVES[0]
        os.makedirs(os.path.dirname(os.path.join(directory, rel)), exist_ok=True)
        with open(os.path.join(directory, rel), "wb") as handle:
            handle.write(b"not the archive")
        problems = fetch.verify_evtx_baseline(directory)
        self.assertEqual(2, len(problems), problems)
        changed = [problem for problem in problems if name in problem][0]
        self.assertIn("sha256", changed)
        self.assertIn("pinned archive", changed)
        self.assertTrue(any("missing" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main(verbosity=2)
