"""The HDFS recall analysis has to be a measurement, not a page of assertions.

It reads the corpus, so the test skips when the corpus is not downloaded rather
than failing on a machine that has not run the fetch - and it still runs the
analysis's own --check where the data is present, which is what keeps the
committed file honest.
"""
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

DATA = os.path.join(ROOT, "datasets", "raw", "hdfs")
HAVE_CORPUS = os.path.isdir(DATA) and bool(os.listdir(DATA))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


analyse = load("analyse_hdfs_recall", os.path.join(ROOT, "scripts", "analyse_hdfs_recall.py"))
render = load("render_hdfs_recall", os.path.join(ROOT, "scripts", "render_hdfs_recall.py"))


class HdfsRecallTests(unittest.TestCase):
    @unittest.skipUnless(HAVE_CORPUS, "the HDFS corpus is not downloaded")
    def test_check_mode_accepts_the_committed_measurement(self):
        self.assertEqual(0, analyse.main(["--check"]))

    def test_the_page_is_what_the_measurement_renders(self):
        with open(os.path.join(ROOT, "results", "hdfs-recall.json"), encoding="utf-8") as handle:
            document = json.load(handle)
        with open(os.path.join(ROOT, "docs", "HDFS-RECALL.md"), encoding="utf-8") as handle:
            page = handle.read()
        self.assertEqual(render.render(document), page)

    def test_a_changed_number_changes_the_page(self):
        with open(os.path.join(ROOT, "results", "hdfs-recall.json"), encoding="utf-8") as handle:
            document = json.load(handle)
        changed = json.loads(json.dumps(document))
        changed["published"]["test"]["f1"] = 0.999
        self.assertNotEqual(render.render(changed), render.render(document))

    def test_the_sequence_model_is_reported_even_though_it_lost(self):
        with open(os.path.join(ROOT, "results", "hdfs-recall.json"), encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertIn("sequence_model", document)
        self.assertIsNotNone(document["sequence_model"]["best_test_f1"])
        self.assertIn("sequence-aware model was tried", render.render(document))


if __name__ == "__main__":
    unittest.main()
