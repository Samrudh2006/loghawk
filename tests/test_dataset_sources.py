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


if __name__ == "__main__":
    unittest.main(verbosity=2)
