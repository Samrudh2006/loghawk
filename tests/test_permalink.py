"""A link to one incident must open that incident, in a browser, from cold.

The dashboard reads `location.hash` and opens the matching detail. Nothing
drove that path: a link could stop working and every test here would stay
green, because the only thing that exercises it is a browser loading the page
with a fragment already on the URL.

Each case therefore starts a fresh browser process on a `file://` URL, so the
page is loaded from cold every time. Loading the page again from the page
itself would be a same-document navigation - the fragment changes, nothing
reloads, and the assertion passes without the load path ever running. A new
process cannot carry one, which is the guarantee about:blank would give.

Prerequisite: a Chrome binary. The test names it and skips when it is absent
rather than passing quietly.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from loghawk import cli

CHROME = shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium")


class Permalink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        sample = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "loghawk", "demo", "openssh-sample.txt")
        run = os.path.join(cls.tmp.name, "run")
        cls.dashboard = os.path.join(cls.tmp.name, "dashboard.html")
        cli.main(["triage", "--input", sample, "--out", run])
        cli.main(["report", "--run", run, "--out", cls.dashboard])
        cls.html = open(cls.dashboard, encoding="utf-8").read()
        ids = re.findall(r'<tr class="inc" data-id="([^"]+)"', cls.html)
        assert ids, "the dashboard carries no incident rows to link to"
        cls.incident = ids[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _dom(self, fragment):
        """The DOM a browser holds after loading the dashboard with this fragment."""
        if not CHROME:
            self.skipTest("no Chrome binary (google-chrome, google-chrome-stable or chromium) on PATH")
        url = "file://" + self.dashboard + ("#" + fragment if fragment else "")
        # One fresh process per case: a same-document navigation cannot survive
        # into it, so what the assertion sees came from a cold load.
        result = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                                 "--virtual-time-budget=2000", "--dump-dom", url],
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr[-800:])
        return result.stdout

    def _open_ids(self, dom):
        return set(re.findall(r'<section class="detail open" id="detail-([^"]+)"', dom))

    def test_the_link_opens_the_incident_it_names(self):
        dom = self._dom(self.incident)
        self.assertEqual({self.incident}, self._open_ids(dom),
                         "loading #%s must open exactly that detail" % self.incident)

    def test_a_link_to_no_incident_opens_nothing(self):
        self.assertEqual(set(), self._open_ids(self._dom("INC-9999")))

    def test_the_page_with_no_fragment_opens_nothing(self):
        self.assertEqual(set(), self._open_ids(self._dom("")))

    def test_the_page_writes_the_link_when_a_row_is_opened(self):
        self.assertIn("location.hash = id", self.html,
                      "clicking a row must put the incident in the URL, or there is no link to share")
