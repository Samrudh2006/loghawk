"""The landing page's primary button has to land on a console that is running.

"Use now" pointed at "#tool", an anchor on the landing page itself, so a click scrolled and
nothing ran. A reader then had to guess which of several controls starts the tool, and the
page's whole claim is that the engine runs in the tab. The console has had a documented
?sample= entry point since it was written; this holds the button to it.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class LandingEntryPoint(unittest.TestCase):
    def page(self, name):
        with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
            return handle.read()

    def test_the_primary_button_opens_a_console_that_runs(self):
        index = self.page("index.html")
        found = re.search(r'<a class="btn" href="([^"]+)">Use now</a>', index)
        self.assertIsNotNone(found, "the landing page has no Use now button")
        href = found.group(1)
        self.assertIn("console.html", href, "Use now must open the console, not an anchor")
        self.assertRegex(href, r"[?&]run=1\b", "Use now must ask the console to run on arrival")

    def test_no_primary_button_still_points_at_a_local_anchor(self):
        index = self.page("index.html")
        for href in re.findall(r'<a class="btn[^"]*" href="([^"]+)"', index):
            self.assertFalse(href.startswith("#"),
                             "a primary button that only scrolls: %r" % href)

    def test_the_console_handles_the_run_flag(self):
        console = self.page("console.html")
        self.assertIn('params.has("run")', console,
                      "console.html does not read the run flag the landing page sends")
        self.assertIn("await loadSample()", console)

    def test_an_unknown_sample_name_is_reported_not_silently_defaulted(self):
        console = self.page("console.html")
        self.assertIn("No sample called", console,
                      "an unrecognised ?sample= must say so instead of running the default quietly")
        self.assertIn("sampleNames()", console, "it must list the samples it does have")

    def test_an_unknown_incident_id_is_reported(self):
        console = self.page("console.html")
        self.assertIn("No incident", console,
                      "an unrecognised ?open= must say so instead of doing nothing")

    def test_the_page_lists_its_samples_in_its_own_text(self):
        """A visitor without a bad link should still see what the page can run."""
        console = self.page("console.html")
        self.assertIn('id="sampleList"', console)
        self.assertIn("fillSampleList", console)
        self.assertIn("Samples in this page", console)

    def test_the_measured_panel_says_it_is_not_from_this_run(self):
        console = self.page("console.html")
        self.assertIn("not from this run", console)


if __name__ == "__main__":
    unittest.main()
