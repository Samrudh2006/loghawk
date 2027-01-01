"""A waiver names the script that runs the check, so the waiver can be checked.

check_checks_are_invoked.py waives a script whose --check is run by something the
static scan cannot see - a subprocess by path, or a caller in another file. The
waiver's reason is then a claim: "check_published_analyses.py runs it". Nothing
verified that claim, so a refactor that dropped the call would leave the waiver
looking true while the check went unrun, which is the same fault as a guard nobody
runs, one level up.

This test holds each waiver to its caller: the named script must still name the
waived script, so removing the call fails here rather than being discovered by a
number nobody recomputed.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.check_checks_are_invoked import WAIVERS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Waiver -> [(caller, the text in the caller that proves it runs this script)].
# check_published_analyses.py does not name its generators: it reads the output
# each one declares and runs that owner's --check, so the proof there is the line
# that runs a declared owner rather than the owner's name. An entry with an empty
# list is a waiver that claims no caller, and it has to say why in WAIVERS.
RUNS_A_DECLARED_OWNER = 'subprocess.run([sys.executable, owner, "--check"]'
CALLERS = {
    "scripts/score_linux.py": [("scripts/check_published_analyses.py", RUNS_A_DECLARED_OWNER)],
    "scripts/import_sigma.py": [("scripts/check_published_analyses.py", RUNS_A_DECLARED_OWNER)],
    "scripts/size_sigma_channels.py": [("scripts/check_published_analyses.py", RUNS_A_DECLARED_OWNER)],
    "scripts/measure_sigma_fields.py": [("scripts/check_published_analyses.py", RUNS_A_DECLARED_OWNER)],
    "scripts/verify_sigma_import.py": [("scripts/check_published_analyses.py", RUNS_A_DECLARED_OWNER)],
    "scripts/analyse_hdfs_recall.py": [("scripts/check_published_analyses.py", RUNS_A_DECLARED_OWNER)],
    # check_unseen_numbers.py holds the published unseen figures to eval/unseen.json
    # rather than re-running the 85-second measurement, so the proof is the file it
    # reads, not the script it does not run.
    "scripts/measure_unseen.py": [("scripts/check_unseen_numbers.py", "eval/unseen.json")],
    # commit.sh runs the repair between staging and check_staged, by path, which the static
    # scan cannot see; the proof is the line in that script that runs it.
    "scripts/index_repair.py": [("scripts/commit.sh", "scripts/index_repair.py")],
    "scripts/check_test_count.py": [],
    "scripts/check_all.py": [],
    # The three benches are waived for the opposite reason: their --check
    # re-measures wall time, which cannot pass on a loaded box. No caller runs
    # them; other guards hold their published numbers instead.
    "scripts/bench_many_files.py": [],
    "scripts/bench_matcher.py": [],
    "scripts/bench_weblog_ts.py": [],
}


class Waivers(unittest.TestCase):
    def test_every_waiver_is_accounted_for(self):
        """A new waiver has to say who runs it, or this test cannot hold it."""
        self.assertEqual(sorted(WAIVERS), sorted(CALLERS),
                         "every waiver needs an entry in CALLERS, even if the entry is empty")

    def test_each_named_caller_still_names_the_waived_script(self):
        for waived, callers in sorted(CALLERS.items()):
            if not callers:
                continue
            name = os.path.basename(waived)
            for caller, needle in callers:
                path = os.path.join(ROOT, caller)
                self.assertTrue(os.path.exists(path), "%s does not exist" % caller)
                text = open(path, encoding="utf-8").read()
                self.assertIn(needle, text,
                              "%s is waived because %s runs it, but %s no longer carries %r"
                              % (waived, caller, caller, needle))

    def test_a_waiver_without_a_caller_says_so_in_its_reason(self):
        """The empty entries are claims too: the script must run some other way."""
        for waived, callers in sorted(CALLERS.items()):
            if callers:
                continue
            reason = WAIVERS[waived]
            self.assertGreater(len(reason), 20, "%s is waived with no reason" % waived)
            self.assertTrue(any(word in reason for word in
                                ("runner", "itself", "re-runs", "directly", "benchmark",
                                 "holds the published")),
                            "%s is waived with no caller and no explanation: %r" % (waived, reason))


if __name__ == "__main__":
    unittest.main()
