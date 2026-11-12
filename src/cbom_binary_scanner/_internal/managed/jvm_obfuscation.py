"""Identifier-renaming obfuscation in a jar (ProGuard, R8, Allatori, DashO, Zelix).

Renaming collapses class names to short lower-case identifiers (`a`, `b`, `aa`, `a1`). It cannot
rename platform APIs, so `Cipher.getInstance("AES/CBC/PKCS5Padding")` still resolves; what it
hides is the application's own structure -- a hand-written cipher, or a crypto wrapper whose
name would have said what it does. So it is reported as a coverage gap, never as a finding.

Heuristic and thresholds from QDrishti's `binary_scan/obfuscation.py` (same company, internal):
at least 8 classes, and at least 30% of them with a 1-2 character lower-case simple name.
Requiring lower case keeps legitimate short PascalCase names (`Db`, `Io`, `Ui`) out.
String encryption is already reported separately, as `unresolvedCryptoCalls`.
"""

from __future__ import annotations

MIN_CLASSES = 8
MIN_RENAMED_RATIO = 0.30


def looks_renamed(internal_name: str) -> bool:
    simple = internal_name.rsplit("/", 1)[-1].rsplit("$", 1)[-1]  # inner-class marker ignored
    if not simple or len(simple) > 2 or not simple.isalnum() or not simple.isascii():
        return False
    return simple == simple.lower() and not simple[0].isdigit()


def renaming_detail(class_names: list[str]) -> str | None:
    """A coverage detail when the classes look renamed, else None."""
    if len(class_names) < MIN_CLASSES:
        return None
    renamed = sum(1 for name in class_names if looks_renamed(name))
    ratio = renamed / len(class_names)
    if ratio < MIN_RENAMED_RATIO:
        return None
    return (
        f"identifier renaming: {renamed} of {len(class_names)} classes "
        f"({round(ratio * 100)}%) have 1-2 character names; platform crypto API calls "
        f"still resolve, application-level crypto code may be unrecognisable"
    )
