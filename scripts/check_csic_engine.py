#!/usr/bin/env python3
"""The CSIC figure the page quotes must be the number the engine produces too.

eval/suites.py scores CSIC one request at a time and cannot fire a rule with a
window, so the published recall is a per-event number. scripts/measure_csic_engine.py
runs the same capture through the engine in request order, with deduplication off
(dedupe is an alert-volume control, and one alert per hour per host would hide the
detections this is looking for). This check re-runs that pass and fails when the
recorded measurement is stale or when the two code paths disagree on the recall.
"""

import os
import runpy
import sys

sys.argv = ["measure_csic_engine.py", "--check"]
runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "measure_csic_engine.py"),
               run_name="__main__")
