"""Build hook: put the rules inside the wheel.

The repository keeps its rules at ``rules/`` because the console bundle, the CI
checks and the generated pages all read them there. A wheel has no parent
directory to hang a sibling ``rules/`` off, so the build copies them into
``loghawk/rules/``, which is the second place ``loghawk.cli`` looks when it
resolves its default rule directory. One copy in git, one copy in the wheel,
and ``scripts/check_rule_count.py`` keeps the published count honest.
"""
import os
import shutil

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildPy(build_py):
    def run(self):
        super().run()
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
        dst = os.path.join(self.build_lib, "loghawk", "rules")
        os.makedirs(dst, exist_ok=True)
        for name in sorted(os.listdir(src)):
            if name.endswith(".json"):
                shutil.copy2(os.path.join(src, name), os.path.join(dst, name))


setup(cmdclass={"build_py": BuildPy})
