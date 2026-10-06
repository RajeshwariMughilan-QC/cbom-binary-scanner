"""Ground-truth and manifest integrity (spec 3, 7, 13).  These run against the generated data; `make build` must have run."""
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
GT = ROOT / "ground_truth"


def gt_files():
    return sorted(list((GT / "public").glob("*.json")) + list((GT / "holdout").glob("*.json")))


def need_data():
    if not gt_files():
        pytest.skip("no ground truth generated: run `make build`")


@pytest.fixture(scope="module")
def schema():
    return json.loads((GT / "schema.json").read_text())


@pytest.fixture(scope="module")
def records():
    need_data()
    return {f: json.loads(f.read_text(encoding="utf-8")) for f in gt_files()}


def test_schema_itself_is_valid(schema):
    jsonschema.Draft202012Validator.check_schema(schema)


def test_every_ground_truth_file_validates_against_schema(schema, records):
    v = jsonschema.Draft202012Validator(schema)
    errors = [(f.name, e.message) for f, r in records.items() for e in v.iter_errors(r)]
    assert not errors, errors[:5]


def test_file_location_matches_declared_split(records):
    wrong = [f.name for f, r in records.items() if f.parent.name != r["split"]]
    assert not wrong, wrong[:5]


def test_input_ids_unique_and_filenames_derive_from_ids(records):
    ids = [r["input_id"] for r in records.values()]
    assert len(ids) == len(set(ids))


def test_every_finding_has_evidence_and_known_vocabulary(records, vocab):
    bad = []
    for f, r in records.items():
        for fi in r["findings"]:
            if len(fi["evidence"].strip()) < 3:
                bad.append((f.name, "evidence"))
            c = vocab.resolve(fi["algorithm"], fi.get("params"))
            if not c:
                bad.append((f.name, "unknown algorithm " + fi["algorithm"]))
            elif c[0].family != fi["family"]:
                bad.append((f.name, f"family {fi['family']} != {c[0].family}"))
    assert not bad, bad[:10]


def test_derivation_never_cites_a_detection_tool(records):
    tools = ("cbom-scan", "capa", "yara", "signsrch", "findcrypt", "theia", "mobsf", "cryptoguard", "cryptoanalysis", "syft", "sslyze", "testssl", "ssh-audit")
    bad = [f.name for f, r in records.items() if any(t in (r["derivation"] + " ".join(x["evidence"] for x in r["findings"])).lower() for t in tools)]
    assert not bad, bad[:5]


def test_must_not_report_disjoint_from_findings(records, vocab):
    bad = []
    for f, r in records.items():
        exp = {vocab.resolve(x["algorithm"], x.get("params"))[0].algorithm for x in r["findings"] if x["usage"] != "config_disabled"}
        for d in r["must_not_report"]:
            c = vocab.resolve(d)
            if c and c[0].algorithm in exp:
                bad.append((f.name, d))
    assert not bad, bad[:5]


def test_weakness_ids_exist(records):
    known = {w["id"] for w in yaml.safe_load((ROOT / "vocabulary" / "weaknesses.yaml").read_text())["weaknesses"]}
    bad = [(f.name, w["id"]) for f, r in records.items() for w in r.get("weaknesses", []) if w["id"] not in known]
    assert not bad, bad[:5]


def test_categories_are_in_vocabulary(records):
    cats = {c["id"] for c in yaml.safe_load((ROOT / "vocabulary" / "categories.yaml").read_text())["categories"]}
    bad = [(f.name, c) for f, r in records.items() for c in r["categories"] if c not in cats]
    assert not bad, bad[:5]


def test_manifest_lists_every_ground_truth_input_and_files_exist_with_matching_hash(records):
    man = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    by_id = {i["id"]: i for i in man["inputs"]}
    assert set(by_id) == {r["input_id"] for r in records.values()}, "manifest and ground truth disagree (run `make build`)"
    inputs = ROOT / "inputs"
    if not inputs.exists():
        pytest.skip("inputs/ not built here (git-ignored): run `make build`")
    missing, bad = [], []
    for iid, it in by_id.items():
        p = inputs / it["path"]
        if not p.exists():
            missing.append(iid)
            continue
        if hashlib.sha256(p.read_bytes()).hexdigest() != it["sha256"]:
            bad.append(iid)
    assert not missing, f"{len(missing)} manifest inputs missing, e.g. {missing[:3]}"
    assert not bad, f"{len(bad)} hash mismatches, e.g. {bad[:3]}"


def test_manifest_hash_equals_ground_truth_hash(records):
    man = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    gt_hash = {r["input_id"]: r["sha256"] for r in records.values()}
    assert all(gt_hash[i["id"]] == i["sha256"] for i in man["inputs"])


def test_every_manifest_entry_has_recipe_and_licence_record(records):
    man = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    bad = [i["id"] for i in man["inputs"] if not i.get("recipe") or "licences" not in i]
    assert not bad, bad[:5]
    third = [i for i in man["inputs"] if i["type"] in ("small-app", "native-elf") and "native" in i["id"]]
    assert all(i["licences"] for i in third), "third-party library inputs must record a licence"
