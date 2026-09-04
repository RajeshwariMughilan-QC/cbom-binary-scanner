"""X1 — knowledge base and signature compiler (Phase 4).

Detection profiles are plain Python data, not YAML with embedded algebraic
expression strings — see docs/x1-knowledge-base.md for why: a YAML value
can't hold "2**255 - 19" as anything other than a string, and evaluating
that string back into an integer would need ``eval()``, which this
project's own security standard rules out ("no eval, no pickle, no
shell=True" — see docs/decisions/). Python source *is* the algebraic
expression, checked in as code, which is both more traceable and avoids
the anti-pattern entirely.
"""

from __future__ import annotations
