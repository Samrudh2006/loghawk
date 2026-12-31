"""Run a guard inside a test without letting its verdict into the log.

A case whose proof is "the guard printed FAIL" prints a line a reader cannot tell from a
real failure. Two lanes read another repo's planted failure as a production fault within
the hour, so the rule is: a case captures the guard's output and asserts on the words it
expects. This module is that capture, in one place, so a new case does not have to
remember the shape.
"""
from __future__ import annotations

import contextlib
import io


@contextlib.contextmanager
def captured():
    """(stdout, stderr) buffers with the guard's output redirected into them."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


def run_main(module, argv=None):
    """(code, stdout, stderr) for module.main(argv), with nothing printed to the log.

    A guard whose main() takes no arguments is called with none: passing an empty list to it
    is a TypeError, not a usage error, and it is the caller's job to know which shape it has.
    """
    with captured() as (out, err):
        if argv is None:
            code = module.main()
        else:
            try:
                code = module.main(argv)
            except TypeError:
                if argv:
                    raise
                code = module.main()
    return code, out.getvalue(), err.getvalue()
