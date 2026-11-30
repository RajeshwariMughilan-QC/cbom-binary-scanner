"""CSV export: two files per input, every component a row, misses as rows, columns from schema.json."""
import csv
import json

from adapters.base import RawResult
from scorer.csv_export import COLUMNS, export_run
from scorer.scoring import safe

IID = "jvm/java11/h090_hard_field_sig.class"      # expects SHA-256 and RSA[padding=PKCS1]


def _store(run, tool, stdout):
    (run / tool).mkdir(parents=True, exist_ok=True)
    (run / tool / (safe(IID) + ".raw.json")).write_text(json.dumps(RawResult(input_path=IID, stdout=stdout).to_json()), encoding="utf-8")


def _rows(path):
    with path.open(encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def test_two_csvs_per_input_with_status_and_misses(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "inputs.json").write_text(json.dumps([IID]))
    ours = {"components": [
        {"bom-ref": "a1", "type": "cryptographic-asset", "name": "SHA-256",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}, "oid": "2.16.840.1.101.3.4.2.1"},
         "evidence": {"occurrences": [{"location": "x.class!/BenchApp", "symbol": "s", "additionalContext": "tier=call_site; method=jvm-bytecode:signature"}]},
         "properties": [{"name": "cbom:usage", "value": "called"}, {"name": "cbom:reached", "value": "yes"},
                        {"name": "cbom:call_site", "value": json.dumps({"caller": "BenchApp.main", "api": "Signature.getInstance"})},
                        {"name": "cbom:some_new_property", "value": "kept"}]},
        {"bom-ref": "a2", "type": "cryptographic-asset", "name": "MD5", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {}}}]}
    _store(run, "bin-analyzer", json.dumps({"native_cbom": ours, "cbom": {"components": []}}))
    _store(run, "qdrishti-binary", json.dumps({"components": [
        {"type": "cryptographic-asset", "name": "RSA-SHA256", "bom-ref": "q1", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}},
         "properties": [{"name": "detection:method", "value": "bytecode"}, {"name": "first_seen_file", "value": "x.class"}]}]}))
    out = export_run(run, splits=("public", "holdout"))
    d = next((out / "inputs").glob("*/" + safe(IID)))
    ours_rows, qd_rows = _rows(d / "bin-analyzer.csv"), _rows(d / "qdrishti-binary.csv")
    assert list(ours_rows[0].keys()) == COLUMNS["bin-analyzer"] == list(qd_rows[0].keys())     # same simple columns for both
    by = {r["algorithm"]: r for r in ours_rows if r["status"] != "missed"}
    assert by["SHA-256"]["status"] == "correct" and by["SHA-256"]["reached"] == "yes" and by["SHA-256"]["caller"] == "BenchApp.main"
    assert by["SHA-256"]["oid"] == "2.16.840.1.101.3.4.2.1"
    assert by["SHA-256"]["key_size"] == "NA" and by["SHA-256"]["offset"] == "NA"      # a hash has no key; a Java class has no offset
    assert by["SHA-256"]["cert_issuer"] == "NA" and by["SHA-256"]["family"] == "-"     # family applies, scanner did not say
    assert by["MD5"]["status"] == "false-positive"
    assert [r["expected_algorithm"] for r in ours_rows if r["status"] == "missed"] == ["RSA[padding=PKCS1]"]
    assert qd_rows[0]["status"] == "correct" and qd_rows[0]["detected_by"] == "bytecode" and "RSA" in qd_rows[0]["expected_algorithm"]
    assert qd_rows[0]["family"] == "-" and qd_rows[0]["reached"] == "-"                # applies, QDrishti does not report it
    side = _rows(out / "side_by_side.csv")
    st = {r["expected"]: (r["bin-analyzer status"], r["qdrishti-binary status"]) for r in side}
    assert st["SHA-256"] == ("correct", "correct") and st["RSA[padding=PKCS1]"] == ("missed", "correct")
    summ = {r["scanner"]: r for r in _rows(out / "summary.csv")}
    assert summ["bin-analyzer"]["correct"] == "1" and summ["bin-analyzer"]["false_positives"] == "1" and summ["qdrishti-binary"]["missed"] == "0"
