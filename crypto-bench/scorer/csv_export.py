"""Per-input CSVs for the two scanners, plus a summary and a side-by-side table.

    python runner.py csv [run]          (also written by every `runner.py benchmark` / `rescore`)

results/<run>/csv/
    inputs/<type>/<input>/bin-analyzer.csv       one row per component of our detailed CBOM, then one row per missed expected finding
    inputs/<type>/<input>/qdrishti-binary.csv    one row per component of QDrishti's CBOM, then one row per missed expected finding
    summary.csv                                  one row per input and scanner: counts from the matcher
    side_by_side.csv                             one row per expected finding: what each scanner did with it

Column lists come from ground_truth/schema.json ($defs csv_common_columns, bin_analyzer_row, qdrishti_row).
Row status values: $defs csv_status.  The matcher (scorer/matcher.py) stays the authority for the numbers in
summary.csv; the per-row status explains them row by row.  Files are UTF-8 with a BOM so Excel opens them as UTF-8.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .ground_truth import GroundTruthRecord
from .matcher import IMPLIED_BY, Matcher, ToolOutput, _label
from .scoring import load_ground_truth, safe
from .vocabulary import Canon, Vocabulary

ROOT = Path(__file__).resolve().parent.parent
SCANNERS = ("bin-analyzer", "qdrishti-binary")
LEGACY_DIRS = {"bin-analyzer": ("cbom-scan",)}      # the same scanner, stored by the earlier local-checkout adapter
SEP = " | "

_schema = json.loads((ROOT / "ground_truth" / "schema.json").read_text(encoding="utf-8"))["$defs"]
SIMPLE = _schema["csv_columns"]["const"]
COLUMNS = {"bin-analyzer": SIMPLE, "qdrishti-binary": SIMPLE}
STATUS_RANK = ["correct", "correct-less-detail", "correct-family-only", "wrong-parameters", "ignored-library-content",
               "false-positive", "unmapped-name", "not-an-algorithm"]


def _cell(v: Any) -> str:
    if v is None or v == "" or v == [] or v == {}:
        return "NA"
    if isinstance(v, (list, tuple)) and len(v) == 1:
        v = v[0]
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        return SEP.join(_cell(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, sort_keys=True)
    return str(v)


def _props_list(comp: Dict[str, Any]) -> List[Tuple[str, str]]:
    return [(p["name"], p.get("value", "")) for p in comp.get("properties", []) if "name" in p]


def _context(add: str) -> Dict[str, str]:
    """`k=v; k=v` additionalContext of our CBOM occurrences"""
    out = {}
    for part in (add or "").split("; "):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


# ------------------------------------------------------------------------------------------------ component -> columns
def bin_analyzer_columns(comp: Dict[str, Any]) -> Dict[str, Any]:
    cp = comp.get("cryptoProperties") or {}
    ap = cp.get("algorithmProperties") or {}
    cert = cp.get("certificateProperties") or {}
    mat = cp.get("relatedCryptoMaterialProperties") or {}
    proto = cp.get("protocolProperties") or {}
    occ = (comp.get("evidence") or {}).get("occurrences") or []
    first = occ[0] if occ else {}
    ctx = _context(first.get("additionalContext", ""))
    props = _props_list(comp)
    used = set()

    def prop(name, many=False):
        vals = [v for n, v in props if n == name]
        if vals:
            used.add(name)
        return vals if many else (vals[0] if vals else None)

    psi = ap.get("parameterSetIdentifier")
    call_sites = []
    for v in prop("cbom:call_site", many=True):
        try:
            call_sites.append(json.loads(v))
        except ValueError:
            call_sites.append(v)
    row = {
        "name": comp.get("name"), "asset_type": cp.get("assetType") or comp.get("type"),
        "family": ap.get("algorithmFamily"), "primitive": ap.get("primitive"), "parameter_set": psi,
        "key_bits": int(psi) if psi and str(psi).isdigit() else None,
        "mode": ap.get("mode"), "padding": ap.get("padding"), "curve": ap.get("curve"), "oid": cp.get("oid"),
        "classical_security_level": ap.get("classicalSecurityLevel"), "nist_quantum_level": ap.get("nistQuantumSecurityLevel"),
        "crypto_functions": ap.get("cryptoFunctions"),
        "usage": prop("cbom:usage"), "usage_basis": prop("cbom:usage_basis"), "reached": prop("cbom:reached"),
        "confidence": prop("cbom:confidence"), "confidence_basis": prop("cbom:confidence_basis"),
        "location": first.get("location"), "symbol": first.get("symbol"), "line": first.get("line"), "offset": first.get("offset"),
        "method": ctx.get("method"), "tier": ctx.get("tier"), "producer_module": ctx.get("producer_module"),
        "occurrence_count": len(occ),
        "occurrences": [f"{o.get('location', '')}{'@' + str(o['offset']) if o.get('offset') is not None else ''}"
                        f"{' ' + o['symbol'] if o.get('symbol') else ''}" for o in occ],
        "call_site_count": len(call_sites) or None, "call_sites": call_sites or None,
        "parameter_summary": prop("cbom:parameter_summary", many=True) or None,
        "certificate_subject": cert.get("subjectName"), "certificate_issuer": cert.get("issuerName"), "certificate_not_after": cert.get("notValidAfter"),
        "certificate_signature_algorithm": prop("cbom:certificate_signature_algorithm"),
        "certificate_key_algorithm": prop("cbom:certificate_key_algorithm"), "certificate_key_bits": prop("cbom:certificate_key_size_bits"),
        "certificate_self_signed": prop("cbom:certificate_self_signed"), "certificate_purpose": prop("cbom:certificate_purpose"),
        "material_type": mat.get("type"), "material_size_bits": mat.get("size"), "material_format": mat.get("format"),
        "protocol_type": proto.get("type"), "protocol_version": proto.get("version"),
        "protocol_cipher_suites": [c.get("name", c) if isinstance(c, dict) else c for c in proto.get("cipherSuites") or []] or None,
        "protocol_weaknesses": prop("cbom:protocol_weaknesses"),
        "harvest_now_decrypt_later": prop("cbom:harvest_now_decrypt_later"), "migration_replacement": prop("cbom:migration_replacement"),
        "library_version": comp.get("version") if comp.get("type") == "library" else None, "purl": comp.get("purl"),
        "bom_ref": comp.get("bom-ref"),
    }
    rest = [(n, v) for n, v in props if n not in used]
    row["other_properties"] = {n: v for n, v in rest} if rest else None
    return row


QD_PROP_COLUMNS = {
    "mode": ("cbom:crypto:mode",), "padding": ("cbom:crypto:padding",), "curve": ("cbom:crypto:curve",), "hash_function": ("cbom:crypto:hashFunction",),
    "key_size": ("key_size",), "oid": ("cbom:oid", "oid_value"), "operation": ("operation", "cbom:crypto:operations"), "finding_type": ("finding_type",),
    "quantum_safe": ("quantum_safe", "qdrishti:quantum_safe"), "cnsa_2_0_approved": ("cnsa_2.0_approved",), "deprecated": ("deprecated",),
    "detection_method": ("detection:method",), "evidence_basis": ("cbom:evidence:basis",), "call_site_count": ("cbom:evidence:callSiteCount",),
    "observed_via": ("cbom:crypto:observedVia",), "implementation_context": ("implementation_context",),
    "discovery_confidence": ("roadmap:discovery_confidence",), "location": ("first_seen_file", "crypto:location"), "line": ("first_seen_line",),
    "library_ecosystem": ("crypto:ecosystem",), "library_provider_class": ("crypto:providerClass",), "library_detected_in": ("crypto:detected_in",),
}


def qdrishti_columns(comp: Dict[str, Any]) -> Dict[str, Any]:
    cp = comp.get("cryptoProperties") or {}
    ap = cp.get("algorithmProperties") or {}
    occ = (comp.get("evidence") or {}).get("occurrences") or []
    props = _props_list(comp)
    used = set()
    row: Dict[str, Any] = {"name": comp.get("name"), "component_type": comp.get("type"), "asset_type": cp.get("assetType"),
                           "primitive": ap.get("primitive"), "parameter_set": ap.get("parameterSetIdentifier"),
                           "crypto_functions": ap.get("cryptoFunctions"), "occurrence_count": len(occ),
                           "occurrences": [f"{o.get('location', '')}: {o.get('additionalContext', '')}".strip(": ") for o in occ],
                           "library_version": comp.get("version") if comp.get("type") == "library" else None,
                           "purl": comp.get("purl"), "bom_ref": comp.get("bom-ref")}
    for col, names in QD_PROP_COLUMNS.items():
        vals = [v for n, v in props if n in names]
        if vals:
            used.update(names)
            row[col] = vals[0] if len(set(vals)) == 1 else vals
    if row.get("mode") is None and ap.get("mode"):
        row["mode"] = ap["mode"]
    if row.get("oid") is None and cp.get("oid"):
        row["oid"] = cp["oid"]
    if row.get("location") is None and occ:
        row["location"] = occ[0].get("location")
    rest = [(n, v) for n, v in props if n not in used]
    row["other_properties"] = {n: v for n, v in rest} if rest else None
    return row


ALIAS = {"note": "status_detail"}     # per-input CSV column -> row key


def _first(*vals):
    for v in vals:
        if v not in (None, "", [], {}):
            return v
    return None


def _sites(c: Dict[str, Any], key: str):
    vals = [s.get(key) for s in (c.get("call_sites") or []) if isinstance(s, dict) and s.get(key) not in (None, "", {}, [])]
    return vals or None


def simple_bin_analyzer(c: Dict[str, Any], comp: Dict[str, Any]) -> Dict[str, Any]:
    """our component -> the superset columns"""
    cp = comp.get("cryptoProperties") or {}
    cert = cp.get("certificateProperties") or {}
    occ = ((comp.get("evidence") or {}).get("occurrences") or [{}])[0]
    ctx = _context(occ.get("additionalContext", ""))
    is_lib = comp.get("type") == "library"
    other = dict(c.get("other_properties") or {})
    return {"algorithm": c.get("name"), "family": c.get("family"), "primitive": c.get("primitive"), "key_size": c.get("key_bits") or c.get("parameter_set"),
            "mode": c.get("mode"), "padding": c.get("padding"), "curve": c.get("curve"), "oid": c.get("oid"), "crypto_functions": c.get("crypto_functions"),
            "classical_security_level": c.get("classical_security_level"), "quantum_security_level": c.get("nist_quantum_level"),
            "usage": c.get("usage"), "usage_basis": c.get("usage_basis"), "confidence": c.get("confidence"), "confidence_basis": c.get("confidence_basis"),
            "location": c.get("location"), "symbol": c.get("symbol"), "line": c.get("line"), "offset": c.get("offset"),
            "section": ctx.get("section"), "address": ctx.get("address"), "detected_by": c.get("method"), "tier": c.get("tier"),
            "producer_module": c.get("producer_module"), "occurrence_count": c.get("occurrence_count"),
            "call_site_count": c.get("call_site_count"), "caller": _sites(c, "caller"), "api": _sites(c, "api"), "call_address": _sites(c, "address"),
            "call_operation": _sites(c, "operation"), "call_parameters": _sites(c, "parameters"), "rule": _sites(c, "rule"),
            "reached": c.get("reached") or _sites(c, "reached"), "reached_basis": _sites(c, "reached_basis"), "parameter_summary": c.get("parameter_summary"),
            "cert_subject": cert.get("subjectName"), "cert_issuer": cert.get("issuerName"), "cert_serial": cert.get("serialNumber"),
            "cert_valid_from": cert.get("notValidBefore"), "cert_valid_to": cert.get("notValidAfter"),
            "cert_signature_algorithm": c.get("certificate_signature_algorithm"), "cert_key_algorithm": c.get("certificate_key_algorithm"),
            "cert_key_size": c.get("certificate_key_bits"), "cert_self_signed": c.get("certificate_self_signed"), "cert_purpose": c.get("certificate_purpose"),
            "key_type": c.get("material_type"), "key_size_bits": c.get("material_size_bits"), "key_format": c.get("material_format"),
            "protocol": c.get("protocol_type"), "protocol_version": c.get("protocol_version"), "cipher_suites": c.get("protocol_cipher_suites"),
            "protocol_weaknesses": c.get("protocol_weaknesses"), "disabled_features": other.pop("cbom:protocol_disabled_features", None),
            "harvest_now_decrypt_later": c.get("harvest_now_decrypt_later"), "migration_replacement": c.get("migration_replacement"),
            "composite_with": other.pop("cbom:composite_with", None), "referenced_by": other.pop("cbom:referenced_by", None),
            "library_version": comp.get("version") if is_lib else None, "purl": comp.get("purl"),
            "other_fields": other or None}


QD_EXTRA = {"iterations": "cbom:crypto:iterations", "memory_cost": "cbom:crypto:memoryCost", "parallelism": "cbom:crypto:parallelism",
            "iv_source": "cbom:crypto:ivSource", "salt_source": "cbom:crypto:saltSource", "primitive": "cbom:crypto:primitive"}


def simple_qdrishti(c: Dict[str, Any], comp: Dict[str, Any]) -> Dict[str, Any]:
    """QDrishti's component -> the same superset columns"""
    ps = c.get("parameter_set")
    other = dict(c.get("other_properties") or {})
    row = {"algorithm": c.get("name"), "primitive": c.get("primitive"),
           "key_size": c.get("key_size") or (ps if ps and str(ps).isdigit() else None),
           "mode": c.get("mode"), "padding": c.get("padding"), "curve": c.get("curve"), "hash": c.get("hash_function"), "oid": c.get("oid"),
           "crypto_functions": c.get("crypto_functions"), "quantum_safe": c.get("quantum_safe"), "cnsa_2_0_approved": c.get("cnsa_2_0_approved"),
           "deprecated": c.get("deprecated"), "operation": c.get("operation"), "finding_type": c.get("finding_type"),
           "confidence": c.get("discovery_confidence"), "evidence_basis": c.get("evidence_basis"),
           "observed_via": c.get("observed_via") or c.get("implementation_context"),
           "location": c.get("location"), "line": c.get("line"), "detected_by": c.get("detection_method"), "occurrence_count": c.get("occurrence_count"),
           "call_site_count": c.get("call_site_count"), "library_version": c.get("library_version"), "purl": c.get("purl")}
    for col, prop in QD_EXTRA.items():
        if prop in other:
            val = other.pop(prop)
            row[col] = row.get(col) or val
    if ps and not str(ps).isdigit() and ps != c.get("name"):
        other["parameterSetIdentifier"] = ps
    for k in ("library_ecosystem", "library_provider_class", "library_detected_in"):
        if c.get(k):
            other[k] = c[k]
    row["other_fields"] = other or None
    return row


# ------------------------------------------------------------------------------------------------ NA vs "-"
# "-"  = the field applies to this finding but the scanner did not report it
# "NA" = the field does not apply to this finding (decided from the finding and the input, never from the scanner)
MANAGED_TYPES = {"jvm", "android", "dotnet", "python", "javascript", "php", "ruby"}
MANAGED_TAGS = {"jvm", "jar", "pyc", "net48", "net6.0", "net8.0"}
FILE_TYPES = {"cert", "key", "keystore", "config"}
CERT_COLS = {"cert_subject", "cert_issuer", "cert_serial", "cert_valid_from", "cert_valid_to", "cert_signature_algorithm",
             "cert_key_algorithm", "cert_key_size", "cert_self_signed", "cert_purpose"}
KEY_COLS = {"key_type", "key_size_bits", "key_format"}
PROTO_COLS = {"protocol", "protocol_version", "cipher_suites", "protocol_weaknesses", "disabled_features"}
LIB_COLS = {"library_version", "purl"}
ALG_COLS = {"family", "primitive", "key_size", "mode", "padding", "curve", "hash", "oid", "crypto_functions", "classical_security_level",
            "quantum_security_level", "quantum_safe", "cnsa_2_0_approved", "deprecated", "iterations", "memory_cost", "parallelism",
            "iv_source", "salt_source", "harvest_now_decrypt_later", "migration_replacement", "composite_with", "referenced_by"}
CALL_COLS = {"call_site_count", "caller", "api", "call_address", "call_operation", "call_parameters", "rule", "reached", "reached_basis",
             "parameter_summary"}
NATIVE_WHERE = {"offset", "section", "address"}
KDF_COLS = {"iterations", "memory_cost", "parallelism", "salt_source"}
EC_WORDS = ("EC", "ED25519", "ED448", "X25519", "X448", "CURVE", "SM2", "BRAINPOOL", "SECP", "P-256", "P-384", "P-521")


def input_kind(gt: GroundTruthRecord) -> str:
    if gt.type in FILE_TYPES:
        return "file"
    if gt.type == "container":
        return "mixed"
    if gt.type in MANAGED_TYPES or (gt.type == "negative" and set(gt.tags) & MANAGED_TAGS):
        return "managed"
    return "native"


def applies(col: str, row: Dict[str, Any], kind: str) -> bool:
    asset = row.get("_asset") or "algorithm"
    prim = (row.get("_prim") or "").lower()
    name = (row.get("_alg") or "").upper()
    if col in LIB_COLS:
        return asset == "library"
    if col in CERT_COLS:
        return asset == "certificate"
    if col in KEY_COLS:
        return asset == "related-crypto-material"
    if col in PROTO_COLS:
        return asset == "protocol"
    if col in CALL_COLS:
        return asset == "algorithm" and kind in ("native", "managed", "mixed")
    if col in NATIVE_WHERE:
        return kind in ("native", "mixed")
    if col == "line":
        return kind in ("managed", "file", "mixed")
    if col == "symbol":
        return kind != "file"
    if col in ALG_COLS:
        if asset != "algorithm":
            return col == "oid"
        if not prim:
            return True                       # nothing known about the algorithm: every algorithm field may apply
        if col in ("mode", "iv_source"):
            return prim in ("block-cipher", "ae", "stream-cipher") and (col == "iv_source" or prim != "stream-cipher")
        if col == "padding":
            return prim == "block-cipher" or "RSA" in name
        if col == "curve":
            return prim == "curve" or any(w in name for w in EC_WORDS)
        if col == "hash":
            return prim in ("mac", "kdf", "signature") or any(w in name for w in ("HMAC", "PBKDF", "HKDF"))
        if col == "key_size":
            return prim not in ("hash", "rng", "xof")
        if col in KDF_COLS:
            return prim in ("kdf", "password-hash") or any(w in name for w in ("PBKDF", "ARGON", "SCRYPT", "BCRYPT"))
        return True
    return True


def _cell_for(col: str, row: Dict[str, Any], kind: str) -> str:
    v = row.get(ALIAS[col]) if col in ALIAS and col not in row else row.get(col)
    if v is None or v == "" or v == [] or v == {}:
        if row.get("status") in ("missed", "not-in-scope", "scanner-error", "scanner-timeout") and col not in ("status", "expected_algorithm", "note"):
            return "-" if applies(col, row, kind) else "NA"
        return "-" if applies(col, row, kind) else "NA"
    return _cell(v)


# ------------------------------------------------------------------------------------------------ status of one row
class RowJudge:
    """Labels one component's findings against the answer key, with the matcher's rules (decoys, also_present, levels)."""

    def __init__(self, gt: GroundTruthRecord, matcher: Matcher, vocab: Vocabulary):
        self.gt, self.m, self.vocab = gt, matcher, vocab
        self.exp, soft = matcher._expected_items(gt)
        self.exp_fam = {e.canon.family for e in self.exp}
        self.by_label = {}
        for f in gt.findings:
            cs = vocab.resolve(f.algorithm, f.params)
            if cs:
                self.by_label.setdefault(_label(cs[0]), f)
        self.decoys: List[Tuple[Canon, str]] = [(cs[0], d) for d in gt.must_not_report for cs in [vocab.resolve(d)] if cs]
        self.decoys += [(i.canon, f"{_label(i.canon)} (disabled in config)") for i in soft if i.usage == "config_disabled"]
        self.nonsec = [i.canon for i in soft if i.usage == "non_security"]
        self.also = [cs[0] for a in gt.also_present for cs in [vocab.resolve(a)] if cs]

    def _hits_decoy(self, t: Canon, d: Canon) -> bool:
        if t.algorithm == d.algorithm:
            return not d.params or all(t.pdict.get(k) == v for k, v in d.params)
        return d.algorithm == d.family and t.family == d.family

    def _is_also(self, t: Canon) -> bool:
        implied = IMPLIED_BY.get(t.id) or IMPLIED_BY.get(t.family)
        if implied and any(a.family in implied for a in self.also):
            return True
        return any(t.algorithm == a.algorithm or (a.algorithm == a.family and t.family == a.family)
                   or (t.algorithm == t.family and t.family == a.family) for a in self.also)

    def judge_canon(self, c: Canon) -> Tuple[str, str, Optional[str]]:
        """status of one resolved algorithm: (status, detail, expected label it answers or None)"""
        for d, lab in self.decoys:
            if self._hits_decoy(c, d):
                return "must-not-report-hit", f"{_label(c)} hit decoy '{lab}'", None
        best: Tuple[str, str, Optional[str]] = ("false-positive", f"{_label(c)} is not expected here", None)
        for e in self.exp:
            st = {"exact": "correct", "coarse": "correct-less-detail", "conflict": "wrong-parameters"}.get(self.m._l3_relation(c, e.canon))
            if st and STATUS_RANK.index(st) < STATUS_RANK.index(best[0]):
                det = {"correct": "matches", "correct-less-detail": "right algorithm, some expected parameters not reported:",
                       "wrong-parameters": "right algorithm, a parameter differs from"}[st]
                best = (st, f"{_label(c)} {det} {_label(e.canon)}", _label(e.canon))
        if best[0] == "false-positive":
            if self.m._generic_l2(c) and c.family in self.exp_fam:
                best = ("correct-family-only", f"family {c.family} is expected; no finer algorithm reported", None)
            elif self._is_also(c) or any(c.algorithm == n.algorithm for n in self.nonsec):
                best = ("ignored-library-content", f"{_label(c)} is really there but not scored (also_present / non-security)", None)
        return best

    def judge(self, findings) -> Tuple[str, str, List[Tuple[str, str]]]:
        """-> (row status, detail, [(expected label, status)]) over every algorithm the row's findings resolve to"""
        if not findings:
            return "not-an-algorithm", "nothing the answer key scores (key material without algorithm, runtime-provided, ...)", []
        results = []
        for f in findings:
            cs = self.vocab.resolve(f.name, f.params)
            if not cs:
                results.append(("unmapped-name", f"{f.name!r} is not in the vocabulary", None))
            results += [self.judge_canon(c) for c in cs]
        hit = [r for r in results if r[0] == "must-not-report-hit"]
        if hit:
            return hit[0][0], SEP.join(dict.fromkeys(r[1] for r in hit)), []
        results.sort(key=lambda r: STATUS_RANK.index(r[0]))
        matches = [(r[2], r[0]) for r in results if r[2]]
        return results[0][0], SEP.join(dict.fromkeys(r[1] for r in results)), matches


# ------------------------------------------------------------------------------------------------ one input, one scanner
def _expected_cols(f) -> Dict[str, Any]:
    if f is None:
        return {}
    return {"expected_algorithm": f.algorithm, "expected_params": f.params or None, "expected_usage": f.usage,
            "expected_importance": f.importance, "expected_evidence": f.evidence}


def _base(gt: GroundTruthRecord, scanner: str) -> Dict[str, Any]:
    return {"input_id": gt.input_id, "input_type": gt.type, "layers": gt.layers, "hiding": gt.hiding, "scanner": scanner}


def _component_findings(adapter, comp, doc_comps, scanner, vocab) -> List:
    from adapters.base import RawResult
    if scanner == "bin-analyzer":
        stdout = json.dumps({"native_cbom": {"components": [comp]}})
    else:   # QDrishti certificates point at their algorithm / key components by bom-ref: carry those along
        cp = comp.get("cryptoProperties") or {}
        refs = set((cp.get("certificateProperties") or {}).values()) | {(cp.get("relatedCryptoMaterialProperties") or {}).get("algorithmRef")}
        stdout = json.dumps({"components": [comp] + [c for c in doc_comps if c.get("bom-ref") in refs and c is not comp]})
    return adapter.normalise(RawResult(input_path="", stdout=stdout), vocab).findings


def rows_for(gt: GroundTruthRecord, scanner: str, adapter, raw_path: Optional[Path], matcher: Matcher, vocab: Vocabulary):
    """-> (rows, summary dict, {expected label: status}) for one input and one scanner"""
    from adapters.base import RawResult
    rows: List[Dict[str, Any]] = []
    judge = RowJudge(gt, matcher, vocab)
    exp_labels = {_label(e.canon): e for e in judge.exp}
    summary: Dict[str, Any] = {**_base(gt, scanner), "split": gt.split, "expected": len(exp_labels)}
    if raw_path is None:
        summary["run_status"] = "not-in-scope"
        for lab in exp_labels:
            rows.append({**_base(gt, scanner), "row_kind": "expected", "status": "not-in-scope",
                         "status_detail": "the scanner does not claim this input kind / was not run on it", **_expected_cols(judge.by_label.get(lab)), "expected_algorithm": lab})
        return rows, summary, {lab: "not-in-scope" for lab in exp_labels}
    if isinstance(raw_path, RawResult):        # a result in memory (scan_folder.py)
        raw = raw_path
    else:
        rd = json.loads(raw_path.read_text(encoding="utf-8"))
        raw = RawResult(**{k: v for k, v in rd.items() if k in RawResult.__dataclass_fields__})
    summary["duration_s"] = raw.duration_s
    if not raw.ok:
        st = "scanner-timeout" if raw.timeout else "scanner-error"
        summary["run_status"] = st
        rows.append({**_base(gt, scanner), "row_kind": "error", "status": st, "status_detail": (raw.error or raw.skipped or "timeout")[:500]})
        for lab in exp_labels:
            rows.append({**_base(gt, scanner), "row_kind": "expected", "status": "missed", "status_detail": f"scanner failed ({st})",
                         **_expected_cols(judge.by_label.get(lab)), "expected_algorithm": lab})
        return rows, summary, {lab: st for lab in exp_labels}
    summary["run_status"] = "ok"
    if scanner == "bin-analyzer":
        from adapters.bin_analyzer import native_cbom
        doc = native_cbom(raw) or {"components": []}
        to_cols = lambda c: simple_bin_analyzer(bin_analyzer_columns(c), c)
    else:
        doc = json.loads(raw.stdout) if raw.stdout.strip() else {"components": []}
        to_cols = lambda c: simple_qdrishti(qdrishti_columns(c), c)
    comps = doc.get("components") or []
    out: ToolOutput = adapter.normalise(raw, vocab)
    res = matcher.match(gt, out)
    missed = set(res.missed)
    per_expected: Dict[str, str] = {}
    for comp in comps:
        cols = to_cols(comp)
        cols["_asset"] = (comp.get("cryptoProperties") or {}).get("assetType") or comp.get("type")
        if comp.get("type") == "library" and not comp.get("cryptoProperties"):
            names = {l["name"].lower().replace(" ", "") for l in gt.libraries}
            ok = (comp.get("name") or "").lower().replace(" ", "") in names
            rows.append({**_base(gt, scanner), "row_kind": "library", "status": "library",
                         "status_detail": "expected library" if ok else "library not in the answer key", **cols})
            continue
        st, det, matches = judge.judge(_component_findings(adapter, comp, comps, scanner, vocab))
        labels = list(dict.fromkeys(m for m, _ in matches))
        exp_rows = [judge.by_label.get(m) for m in labels]
        row = {**_base(gt, scanner), "row_kind": "finding", "status": st, "status_detail": det, "expected_match": labels or None,
               "expected_algorithm": labels or None, "expected_params": [f.params for f in exp_rows if f and f.params] or None,
               "expected_usage": [f.usage for f in exp_rows if f], "expected_importance": [f.importance for f in exp_rows if f],
               "expected_evidence": [f.evidence for f in exp_rows if f], **cols}
        rows.append(row)
        for m, mst in matches:
            old = per_expected.get(m)
            if old is None or STATUS_RANK.index(mst) < STATUS_RANK.index(old):
                per_expected[m] = mst
    for lab in sorted(exp_labels):
        if lab in missed and per_expected.get(lab) not in ("correct-less-detail", "wrong-parameters", "correct"):
            rows.append({**_base(gt, scanner), "row_kind": "expected", "status": "missed", "status_detail": "expected, not reported",
                         "expected_match": lab, **_expected_cols(judge.by_label.get(lab)), "expected_algorithm": lab})
        per_expected.setdefault(lab, "missed")
        if lab in missed and per_expected[lab] == "correct":
            per_expected[lab] = "correct-less-detail"
    summary.update({"rows_reported": sum(1 for r in rows if r["row_kind"] == "finding"),
                    "correct": res.tp_params, "missed": res.fn_params, "false_positives": res.fp_params, "decoy_hits": res.decoy_hits,
                    "family_found": res.tp_family, "family_missed": res.fn_family, "algorithm_found": res.tp_algorithm,
                    "algorithm_missed": res.fn_algorithm, "algorithm_false_positives": res.fp_algorithm,
                    "unmapped_names": SEP.join(res.unmapped), "libraries_expected": res.lib_expected, "libraries_found": res.lib_name_ok})
    return rows, summary, per_expected


def _algorithm_facts(row: Dict[str, Any], vocab: Vocabulary) -> None:
    """name and primitive used to decide which algorithm fields apply (reported name, else the expected one)"""
    name = row.get("algorithm") or row.get("expected_match") or row.get("expected_algorithm")
    if isinstance(name, list):
        name = name[0] if name else None
    name = str(name or "")
    row["_alg"] = name
    prim = row.get("primitive")
    if not prim and name:
        cs = vocab.resolve(name.split("[")[0])
        prim = cs[0].primitive if cs else None
    row["_prim"] = prim


def rows_without_answer_key(scanner: str, raw) -> List[Dict[str, Any]]:
    """rows for a file that has no answer key (any folder): every finding, status found / library / no-findings / error"""
    if not raw.ok:
        st = "scanner-timeout" if raw.timeout else "scanner-error"
        return [{"status": st, "status_detail": (raw.error or raw.skipped or "timeout")[:500], "expected_algorithm": "NA"}]
    if scanner == "bin-analyzer":
        from adapters.bin_analyzer import native_cbom
        doc = native_cbom(raw) or {"components": []}
        to_cols = lambda c: simple_bin_analyzer(bin_analyzer_columns(c), c)
    else:
        doc = json.loads(raw.stdout) if raw.stdout.strip() else {"components": []}
        to_cols = lambda c: simple_qdrishti(qdrishti_columns(c), c)
    rows = []
    for comp in doc.get("components") or []:
        cols = to_cols(comp)
        cols["_asset"] = (comp.get("cryptoProperties") or {}).get("assetType") or comp.get("type")
        rows.append({"status": "library" if cols["_asset"] == "library" else "found", **cols})
    rows = rows or [{"status": "no-findings", "status_detail": "the scanner reported nothing for this file"}]
    for r in rows:
        r["expected_algorithm"] = "NA"          # no answer key for this file
    return rows


def _write(path: Path, columns: List[str], rows: List[Dict[str, Any]], kind: Optional[str] = None):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            if kind is None:
                w.writerow({c: _cell(r.get(c)) for c in columns})
            else:
                w.writerow({c: _cell_for(c, r, kind) for c in columns})


SUMMARY_COLUMNS = ["input_id", "input_type", "layers", "hiding", "split", "scanner", "run_status", "duration_s", "expected", "correct", "missed",
                   "false_positives", "decoy_hits", "family_found", "family_missed", "algorithm_found", "algorithm_missed",
                   "algorithm_false_positives", "rows_reported", "unmapped_names", "libraries_expected", "libraries_found"]


def export_run(run_dir: Path, splits=("public", "holdout")) -> Path:
    from adapters import all_adapters
    vocab = Vocabulary()
    matcher = Matcher(vocab)
    gts = load_ground_truth(ROOT, splits)
    ids_file = run_dir / "inputs.json"
    ids = json.loads(ids_file.read_text(encoding="utf-8")) if ids_file.exists() else sorted(gts)
    ads = {a.name: a for a in all_adapters()}
    dirs = {}
    for s in SCANNERS:
        for d in (s,) + LEGACY_DIRS.get(s, ()):
            if (run_dir / d).is_dir():
                dirs[s] = run_dir / d
                break
    out = run_dir / "csv"
    summary_rows, side = [], []
    for iid in ids:
        gt = gts.get(iid)
        if gt is None:
            continue
        per_scanner = {}
        for s in SCANNERS:
            p = dirs[s] / (safe(iid) + ".raw.json") if s in dirs else None
            # ads.get: an adapter left out of this checkout (the server bundle has no QDrishti adapter) -> not-in-scope
            rows, summ, per_exp = rows_for(gt, s, ads.get(s), p if s in ads and p and p.exists() else None, matcher, vocab)
            for r in rows:
                _algorithm_facts(r, vocab)
            _write(out / "inputs" / gt.type / safe(iid) / f"{s}.csv", COLUMNS[s], rows, kind=input_kind(gt))
            summary_rows.append(summ)
            per_scanner[s] = per_exp
        judge = RowJudge(gt, matcher, vocab)
        for e in judge.exp:
            lab = _label(e.canon)
            f = judge.by_label.get(lab)
            side.append({"input_id": iid, "input_type": gt.type, "layers": gt.layers, "hiding": gt.hiding, "expected": lab,
                         **_expected_cols(f), **{f"{s} status": per_scanner[s].get(lab, "missed") for s in SCANNERS}})
        if gt.negative or gt.must_not_report:
            side.append({"input_id": iid, "input_type": gt.type, "layers": gt.layers, "hiding": gt.hiding,
                         "expected": "(nothing beyond the list above; decoys: " + ", ".join(gt.must_not_report) + ")" if gt.must_not_report else "(no crypto)",
                         **{f"{s} status": next((f"{r['decoy_hits']} decoy hit(s), {r['false_positives']} false positive(s)" for r in summary_rows[-2:]
                                                 if r["scanner"] == s and r.get("run_status") == "ok"), "") for s in SCANNERS}})
    _write(out / "summary.csv", SUMMARY_COLUMNS, summary_rows)
    _write(out / "side_by_side.csv", ["input_id", "input_type", "layers", "hiding", "expected", "expected_algorithm", "expected_params",
                                      "expected_usage", "expected_importance", "expected_evidence"] + [f"{s} status" for s in SCANNERS], side)
    return out
