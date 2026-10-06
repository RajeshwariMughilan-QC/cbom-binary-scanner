"""Shared fixtures.  Unit tests use synthetic ground truth; data tests need `make build` (they skip, loudly, if inputs are absent)."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scorer.ground_truth import GroundTruthRecord, Finding  # noqa: E402
from scorer.matcher import Matcher, ToolFinding, ToolOutput  # noqa: E402
from scorer.vocabulary import Vocabulary  # noqa: E402


@pytest.fixture(scope="session")
def base_dir() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def vocab() -> Vocabulary:
    return Vocabulary()


@pytest.fixture()
def matcher(vocab):
    return Matcher(vocab)


def gt(findings=(), must_not_report=(), also_present=(), libraries=(), weaknesses=(), negative=None, categories=("native-constants",), typ="small-app", iid="t/1", split="public", group="g"):
    fs = []
    for f in findings:
        alg, usage = (f[0], f[1]) if isinstance(f, tuple) else (f, "called")
        params = f[2] if isinstance(f, tuple) and len(f) > 2 else {}
        fs.append(Finding(algorithm=alg, family="?", usage=usage, confidence="certain", evidence="test", category="native-api", params=params))
    return GroundTruthRecord(input_id=iid, sha256="0" * 64, type=typ, split=split, libraries=list(libraries), derivation="synthetic", findings=fs,
                             must_not_report=list(must_not_report), categories=list(categories), group=group,
                             negative=bool(negative) if negative is not None else not fs, also_present=list(also_present), weaknesses=list(weaknesses))


def out(*names, libs=(), weak=()):
    fl = []
    for n in names:
        if isinstance(n, tuple):
            fl.append(ToolFinding(name=n[0], params=n[1] if len(n) > 1 else {}, usage=n[2] if len(n) > 2 else None))
        else:
            fl.append(ToolFinding(name=n))
    return ToolOutput(findings=fl, libraries=list(libs), weaknesses=list(weak))


@pytest.fixture()
def mk():
    return gt, out
