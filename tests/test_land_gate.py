"""The sharded gate: a record belongs to one tree, and a shard that did not run is undecided.

Both are the properties that make sharding safe rather than a way to run part of the gate and
call it whole. The fleet's record has the second one as the clause that gets quietly skipped.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import scripts.land_gate as gate
from temp_root import directory as temp_dir  # noqa: E402


class Shards(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.addCleanup(__import__("shutil").rmtree, self.dir, True)
        self.previous = gate.RECORDS
        gate.RECORDS = self.dir
        self.addCleanup(setattr, gate, "RECORDS", self.previous)

    def write(self, key, shard, code=0, **extra):
        os.makedirs(os.path.join(self.dir, key), exist_ok=True)
        with open(gate.record_path(key, shard), "w", encoding="utf-8") as handle:
            json.dump(dict({"tree_key": key, "shard": shard, "code": code}, **extra), handle)

    def test_a_record_from_another_tree_is_not_reused(self):
        self.write("aaaa", "suite")
        self.assertIsNone(gate.recorded("bbbb", "suite"))

    def test_a_record_for_this_tree_is_reused(self):
        self.write("aaaa", "suite", failed=["the test suite"])
        record = gate.recorded("aaaa", "suite")
        self.assertEqual(["the test suite"], record["failed"])

    def test_a_shard_that_never_ran_has_no_record(self):
        self.assertIsNone(gate.recorded("aaaa", "guards-1"))

    def test_the_front_plan_names_the_suite_and_the_front_guards(self):
        plan = gate.shard_plan(front=True)
        names = [name for name, _command in plan]
        self.assertIn("front-guards", names)
        self.assertEqual(len(gate.FRONT_GUARDS) + 1, len(plan))
        self.assertTrue(any("pytest" in command for _name, command in plan))

    def test_the_full_plan_covers_every_guard_in_two_shards_and_the_suite(self):
        plan = gate.shard_plan(front=False)
        names = [name for name, _command in plan]
        self.assertEqual(["guards-0", "guards-1", "suite"], names)
        first = plan[0][1]
        second = plan[1][1]
        self.assertEqual(str(gate.guard_count() // 2), first[first.index("--to") + 1])
        self.assertEqual(str(gate.guard_count() // 2), second[second.index("--from") + 1])
