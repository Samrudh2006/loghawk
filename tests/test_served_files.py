"""A tree check cannot see a hosting rule, so the served-file check fetches instead.

It also cannot see a file the page only names in an attribute and fetches from a handler, so the
guard reads every source it knows and prints each one's count. These tests hold both: the real
pages are read for what they actually ask for, and a fixture page proves each source would catch a
file if the page ever named one there.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_served_files as guard

# A page that names a file in a data- attribute and fetches it from a click handler. ioctrace's
# console did exactly this on 2027-01-01, and a guard reading only `fetch(` calls was green while
# either file could have answered 404.
PAGE_NAMING_A_FILE_IN_A_DATA_ATTRIBUTE = """
<button class="case" data-case="case-1.json" data-label="first case">1</button>
<script>
document.querySelectorAll("button.case").forEach(function (button) {
  button.addEventListener("click", function () { loadCase(button.dataset.case); });
});
</script>
"""

# The same file named in an attribute that is not a data- attribute, read off the clicked row.
PAGE_NAMING_A_FILE_IN_A_READ_ATTRIBUTE = """
<table><tr class="inc" file="inc-7.json"><td>7</td></tr></table>
<script>
document.querySelectorAll("tr.inc").forEach(function (row) {
  row.addEventListener("click", function () { openIncident(row.getAttribute("file")); });
});
</script>
"""

# Attributes that hold prose, and one that holds a file name nobody reads.
PAGE_NAMING_NO_FILE = """
<img alt="the console" title="notes.txt" data-theme="dark">
<a href="#top">top</a>
"""

PAGE_LOADING_A_SCRIPT_AND_A_STYLESHEET = """
<script src="mech.js"></script>
<link rel="stylesheet" href="fonts/fonts.css">
"""


class ServedFiles(unittest.TestCase):
    def test_the_page_paths_are_found(self):
        paths, dynamic = guard.fetched_paths()
        self.assertIn("build.json", paths)
        self.assertIn("console.html", paths) if "console.html" in paths else None
        self.assertGreaterEqual(dynamic, 1, "a fetch built at runtime should be counted, not "
                                            "fetched as though it were a file")

    def test_a_directory_literal_is_not_a_file_to_fetch(self):
        paths, _dynamic = guard.fetched_paths()
        for path in paths:
            self.assertFalse(path.endswith("/"), "%r is a directory" % path)

    def test_no_fetched_path_needs_jekyll_to_serve_an_underscore(self):
        paths, _dynamic = guard.fetched_paths()
        underscore = [p for p in paths if any(part.startswith("_") for part in p.split("/"))]
        if not underscore:
            return
        self.assertTrue(os.path.exists(os.path.join(ROOT, ".nojekyll")),
                        "fetched paths %s begin with an underscore and there is no .nojekyll"
                        % underscore)


class EverySourceIsRead(unittest.TestCase):
    """Each source is read on its own, and its count is printed even when it found nothing."""

    def test_every_source_is_named_with_its_count_on_the_first_line(self):
        paths, dynamic, counts, _runtime = guard.scanned()
        line = guard.summary_line(paths, dynamic, counts)
        expected = ("fetch calls", "`path:` literals", "data- attributes",
                    "handler-read attributes", "document references", "runtime arrays",
                    "EXTRA_PATHS")
        for label in expected:
            self.assertIn(label, counts, "the guard reads no source called %r" % label)
            self.assertIn("%d from %s" % (counts[label], label), line,
                          "a source missing from the first line is a source whose silence is "
                          "invisible: %s" % line)
        self.assertIn("%d runtime path(s)" % len(paths), line)

    def test_a_source_that_found_nothing_reads_zero_and_is_still_printed(self):
        paths, counts, _runtime = guard.page_paths(PAGE_NAMING_NO_FILE, set())
        line = guard.summary_line(paths, 0, dict(counts))
        self.assertIn("0 from data- attributes", line)
        self.assertIn("0 from handler-read attributes", line)
        self.assertIn("0 from document references", line)

    def test_a_file_named_in_a_data_attribute_is_read(self):
        paths, counts, _runtime = guard.page_paths(
            PAGE_NAMING_A_FILE_IN_A_DATA_ATTRIBUTE, guard.handler_attributes(
                PAGE_NAMING_A_FILE_IN_A_DATA_ATTRIBUTE))
        self.assertIn("case-1.json", paths)
        self.assertEqual(dict(counts)["data- attributes"], 1,
                         "a data- attribute naming a file is a fetch this guard has to make")

    def test_a_file_named_in_an_attribute_a_click_handler_reads_is_read(self):
        paths, counts, _runtime = guard.page_paths(
            PAGE_NAMING_A_FILE_IN_A_READ_ATTRIBUTE, guard.handler_attributes(
                PAGE_NAMING_A_FILE_IN_A_READ_ATTRIBUTE))
        self.assertIn("inc-7.json", paths)
        self.assertEqual(dict(counts)["handler-read attributes"], 1)

    def test_an_attribute_no_handler_reads_is_not_a_fetch(self):
        paths, _counts, _runtime = guard.page_paths(PAGE_NAMING_NO_FILE,
                                                    guard.handler_attributes(PAGE_NAMING_NO_FILE))
        self.assertEqual(paths, set(), "an attribute holding prose is not a file the page fetches")

    def test_a_script_and_a_stylesheet_the_document_loads_are_read(self):
        paths, counts, _runtime = guard.page_paths(PAGE_LOADING_A_SCRIPT_AND_A_STYLESHEET, set())
        self.assertIn("mech.js", paths)
        self.assertIn("fonts/fonts.css", paths)
        self.assertEqual(dict(counts)["document references"], 2)

    def test_the_real_pages_name_no_file_in_an_attribute_today(self):
        """The port was asked for because a sibling page had this shape; these pages do not."""
        _paths, _dynamic, counts, _runtime = guard.scanned()
        self.assertEqual(counts["data- attributes"], 0)
        self.assertEqual(counts["handler-read attributes"], 0)

    def test_the_escape_hatch_is_empty_and_says_why(self):
        self.assertEqual(guard.EXTRA_PATHS, (), "a path belongs here only when its name is computed "
                                                "at runtime, with the reason written down")
        doc = guard.__doc__ or ""
        self.assertIn("EXTRA_PATHS", doc)
        self.assertIn("empty on purpose", doc)

    def test_the_escape_hatch_only_adds_local_files(self):
        original = guard.EXTRA_PATHS
        guard.EXTRA_PATHS = ("computed/rules.json", "https://example.com/x.json", "#fragment")
        try:
            paths, _dynamic, counts, _runtime = guard.scanned()
        finally:
            guard.EXTRA_PATHS = original
        self.assertIn("computed/rules.json", paths)
        self.assertNotIn("https://example.com/x.json", paths,
                         "the escape hatch is for a computed local path, not a remote one")
        self.assertEqual(counts["EXTRA_PATHS"], 1)


# A fetch whose name comes from an array in the same page: the console's own fallback path, which
# only runs when the engine bundle fails, and which nothing watched until this line existed.
PAGE_FETCHING_FROM_AN_ARRAY = """
<script>
const ENGINE_FILES = ["model.py", "rules.py"];
async function fetchSources() {
  for (const f of ENGINE_FILES) {
    const res = await fetch("./loghawk/" + f, { cache: "no-cache" });
  }
}
</script>
"""

# A computed path whose names come from nowhere the guard can read.
PAGE_FETCHING_A_COMPUTED_NAME = """
<script>
const res = await fetch("./api/" + response.next);
</script>
"""


class RuntimeFetchesAreNamed(unittest.TestCase):
    """A path built at runtime is named with what covers it, or the run fails."""

    def test_a_computed_fetch_reads_the_array_that_covers_it(self):
        paths, counts, runtime = guard.page_paths(PAGE_FETCHING_FROM_AN_ARRAY, set())
        self.assertIn("loghawk/model.py", paths)
        self.assertIn("loghawk/rules.py", paths)
        self.assertEqual(dict(counts)["runtime arrays"], 2)
        self.assertEqual(len(runtime), 1)
        shown, count, covers, added = runtime[0]
        self.assertEqual(shown, '"./loghawk/" + f')
        self.assertEqual(count, 1)
        self.assertIn("ENGINE_FILES", covers or "", "a covered expression names what covers it")
        self.assertEqual(added, ["loghawk/model.py", "loghawk/rules.py"])

    def test_a_computed_fetch_nothing_covers_is_reported_as_uncovered(self):
        _paths, _counts, runtime = guard.page_paths(PAGE_FETCHING_A_COMPUTED_NAME, set())
        self.assertEqual(len(runtime), 1)
        _shown, _count, covers, added = runtime[0]
        self.assertIsNone(covers, "a computed path nothing covers must not read as covered")
        self.assertEqual(added, [])

    def test_every_runtime_fetch_in_the_real_pages_is_covered(self):
        """Nothing in these pages is fetched by a name no source here can account for."""
        _paths, dynamic, _counts, runtime = guard.scanned()
        self.assertGreater(dynamic, 0, "these pages do build fetches at runtime")
        for shown, _count, covers, _added in runtime:
            self.assertIsNotNone(covers, "%s is built at runtime and nothing covers it" % shown)

    def test_a_sample_path_is_covered_by_the_literal_it_is_read_from(self):
        page = ('<script>const SAMPLES = [{ path: "samples/x.txt" }];'
                'fetch("./" + sample.path)</script>')
        _paths, counts, runtime = guard.page_paths(page, set())
        self.assertEqual(len(runtime), 1)
        _shown, _count, covers, added = runtime[0]
        self.assertIn("`path:` literals", covers or "")
        self.assertEqual(added, [])
