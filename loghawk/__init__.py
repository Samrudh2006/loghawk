"""LogHawk - a SOC log triage engine.

The version lives here and nowhere else: ``pyproject.toml`` reads it through
``[tool.setuptools.dynamic]``, ``loghawk --version`` prints it, and every run
stamps it into the metadata it writes, so a wheel cannot claim a version the
code does not have.
"""

__version__ = "1.0.0"
