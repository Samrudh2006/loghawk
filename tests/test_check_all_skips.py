"""A skip is its own outcome, and it has to say why.

The sweep prints the number of guards that examined the repository. If a guard that
cannot find its corpus were counted as a pass, the printed ratio would be true on the
machine with the corpus and a lie everywhere else; if a guard could skip silently, the
sweep could not tell a missing dataset from a guard that stopped working.
"""
import importlib.util
import os
import subprocess
import sys
import unittest
from loghawk.testing import run_main  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def check_all():
    path = os.path.join(ROOT, "scripts", "check_all.py")
    spec = importlib.util.spec_from_file_location("check_all", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def result(returncode, stdout=""):
    return subprocess.CompletedProcess(args=["guard"], returncode=returncode,
                                       stdout=stdout, stderr="")


class SkipTests(unittest.TestCase):
    def test_a_guard_that_skips_gives_its_reason(self):
        module = check_all()
        self.assertEqual("the corpus is not here",
                         module._skip_reason(result(3, "skip the corpus is not here\n")))

    def test_a_pass_is_not_a_skip(self):
        module = check_all()
        self.assertIsNone(module._skip_reason(result(0, "ok everything matches\n")))

    def test_a_skip_without_a_reason_is_not_accepted_silently(self):
        module = check_all()
        self.assertIn("no reason given", module._skip_reason(result(3, "nothing to say\n")))

    def test_a_failure_is_not_a_skip(self):
        module = check_all()
        self.assertIsNone(module._skip_reason(result(1, "FAIL the page is stale\n")))

    def test_the_run_floor_is_below_the_guard_floor(self):
        module = check_all()
        self.assertLess(module._run_floor(), module._guard_floor(),
                        "every guard cannot be required to run on a machine with no corpora")


class SliceTests(unittest.TestCase):
    """A slice of the gate must say it is a slice, not print a floor it never checked.

    check_all.py takes longer than one command may run on a small machine, so the
    sweep is run in ranges. The risk is that a range prints the same "guards: N of M"
    line a full run prints, and a partial sweep reads as the gate passing.
    """

    def test_a_slice_reports_itself_and_does_not_claim_the_floor(self):
        module = check_all()
        out = []

        class Capture(list):
            def write(self, text):
                out.append(text)

        saved = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = Capture(), Capture()
        try:
            code, out, err = run_main(module, ["--from", "0", "--to", "1"])
        finally:
            sys.stdout, sys.stderr = saved
        text = "".join(out)
        self.assertEqual(0, code, text)
        self.assertIn("partial run", text)
        self.assertNotIn("ran and passed,", text,
                         "a slice printed the full-run floor line")


if __name__ == "__main__":
    unittest.main()


class AnEnumeratedGuardThatCannotDecide(unittest.TestCase):
    """A guard the wider enumeration picked up, which needs data it does not have, is a skip.

    The gate now runs every script that declares --check, so a guard that exits 3 for a missing
    corpus is more likely than before. It has to be reported as a skip with its reason: a wider
    enumeration that turned "did not look" into "looked and found nothing" would be worse than the
    narrow one it replaced.
    """

    def setUp(self):
        from temp_root import directory as temp_dir
        self.root = temp_dir("gate-skip")
        os.makedirs(os.path.join(self.root, "scripts"))
        with open(os.path.join(self.root, "scripts", "needs_data.py"), "w",
                  encoding="utf-8") as handle:
            handle.write("import sys\n"
                         "if '--check' in sys.argv:\n"
                         "    print('skip the corpus is not here')\n"
                         "    sys.exit(3)\n"
                         "print('ok')\n")

    def tearDown(self):
        # The run's root is removed once, by temp_root, rather than per case: a case that removes
        # its own directory is a case that can remove another's.
        pass

    def test_it_is_a_skip_with_its_reason_and_not_a_pass(self):
        module = check_all()
        module.ROOT = self.root
        module.GUARD_DIRS = [os.path.join(self.root, "scripts")]
        # The register audit imports guards by name from the repository it is pointed at; this
        # case is about how an enumerated guard's outcome is reported, not about the register.
        from unittest import mock
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(module, "_audit_register", return_value=0).start()
        # Both heal the tree by importing the audit from the repository they are pointed at.
        mock.patch.object(module, "_heal_killed_audit", return_value=None).start()
        mock.patch.object(module, "undo_a_killed_audit", return_value=0).start()
        names = [os.path.basename(path) for path, _extra in module.guards()]
        self.assertIn("needs_data.py", names, "the enumeration has to have picked it up")
        import contextlib
        import io
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            code = module.run_all(verbose=True, start=0, end=1)
        text = buffer.getvalue()
        self.assertEqual(0, code, text)
        self.assertIn("skip", text)
        self.assertIn("the corpus is not here", text)
        self.assertNotIn("ok   ", text, "a guard that could not look was printed as a pass")


class TheGateEnumeratesByCapability(unittest.TestCase):
    """A generator with a --check that is named neither check_*, render_* nor build_* was invisible.

    bundle_engine.py --check ran in CI and in nobody's local gate, so a stale engine bundle was
    green locally, red in CI, and a pin elsewhere named a commit whose own tree disagreed with the
    file it mounts.
    """

    def test_the_engine_bundle_check_is_in_the_gate(self):
        module = check_all()
        names = [os.path.basename(path) for path, _extra in module.guards()]
        self.assertIn("bundle_engine.py", names,
                      "a stale engine bundle has to be a red here before it is a surprise elsewhere")
        self.assertIn("stamp_build.py", names)
        self.assertIn("stamp_facts.py", names)

    def test_every_guard_in_the_gate_is_run_with_a_flag_it_accepts(self):
        module = check_all()
        for path, extra in module.guards():
            if not extra:
                continue
            source = open(path, encoding="utf-8").read()
            for flag in extra:
                self.assertIn(flag, source, "%s is run with %s it does not declare"
                              % (os.path.basename(path), flag))
