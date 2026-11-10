"""Scan every file under a directory with cbom-scan, one CBOM per file.

    python scripts/scan_dir.py <input_dir> [--out output001] [--jobs 4] [--full] [--timeout 600]

For each file it writes, mirroring the input tree under the output directory:

    <out>/<relative path>.cbom.json     simplified CBOM: the fields needed to review a finding
    <out>/<relative path>.cdx.json      the complete CycloneDX 1.7 document (only with --full)

plus <out>/summary.csv (one row per finding) and <out>/index.json (one entry per file, with status).
Re-running skips files whose simplified CBOM already exists, so an interrupted scan just continues.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from cbom_binary_scanner._internal.jsonfmt import dumps_spaced  # noqa: E402


def scanner_cmd() -> list[str]:
    venv = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    py = str(venv) if venv.exists() else sys.executable
    return [py, "-m", "cbom_binary_scanner._internal.cli"]


def _props(c: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in c.get("properties", []) if "name" in p}


def _json_props(holder: dict[str, Any], name: str) -> list[dict[str, Any]]:
    """Every property `name` (repeatable, JSON-valued): the --ghidra pass's parameters and runs."""
    return [json.loads(p["value"]) for p in holder.get("properties", []) if p.get("name") == name]


def _call_site(s: dict[str, Any]) -> dict[str, Any]:
    """A call site, compact: api, caller, address, and `field: value(s) unit` per parameter."""
    out = {k: s[k] for k in ("api", "operation", "caller", "address") if s.get(k)}
    for field, p in (s.get("parameters") or {}).items():
        text = " | ".join(str(v) for v in p["values"]) + (f" {p['unit']}" if p.get("unit") else "")
        out[field] = text if p.get("exact") else f"{text} (candidates)"
    return out


def _context(o: dict[str, Any]) -> dict[str, str]:
    """Parse `additionalContext` (`key=value; key=value`): how it was found and how it is used."""
    out = {}
    for part in (o.get("additionalContext") or "").split("; "):
        key, sep, value = part.partition("=")
        if sep:
            out[key] = value
    return out


def _occurrence(o: dict[str, Any]) -> dict[str, Any]:
    """One occurrence: location, how it was found, and whether it is called or only linked."""
    ctx = _context(o)
    rec = {
        "location": o.get("location"),
        "section": ctx.get("section"),
        "offset": None if o.get("offset") is None else hex(o["offset"]),
        "address": ctx.get("address"),
        "symbol": o.get("symbol"),
        "line": o.get("line"),
        "found_by": ctx.get("tier"),
        "method": ctx.get("method"),
        "confidence": ctx.get("confidence"),
        "usage": ctx.get("usage"),
        "usage_basis": ctx.get("usage_basis"),
        "referenced_by": ctx.get("referenced_by"),
    }
    # Said outright rather than left for the reader to infer from missing fields.
    if not any(rec[k] for k in ("offset", "address", "symbol", "line")):
        rec["precision"] = "file only: the evidence has no position inside the file"
    return {k: v for k, v in rec.items() if v not in (None, "")}


def simplify(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """One flat record per crypto asset; empty fields are dropped."""
    out = []
    for c in doc.get("components", []):
        cp = c.get("cryptoProperties") or {}
        at = cp.get("assetType")
        if not at:
            continue
        props = _props(c)
        rec: dict[str, Any] = {
            "name": c.get("name"),
            "type": at,
            "confidence": props.get("cbom:confidence"),
            "confidence_basis": props.get("cbom:confidence_basis"),
            "usage": props.get("cbom:usage"),
            "usage_basis": props.get("cbom:usage_basis"),
        }
        if at == "algorithm":
            ap = cp.get("algorithmProperties", {})
            rec.update(
                family=ap.get("algorithmFamily"),
                primitive=ap.get("primitive"),
                mode=ap.get("mode"),
                padding=ap.get("padding"),
                curve=ap.get("curve"),
                parameter_set=ap.get("parameterSetIdentifier"),
            )
        elif at == "protocol":
            pp = cp.get("protocolProperties", {})
            rec.update(
                protocol=pp.get("type"),
                version=pp.get("version"),
                cipher_suites=[s.get("name") for s in pp.get("cipherSuites", []) if s.get("name")]
                or None,
            )
        elif at == "certificate":
            cert = cp.get("certificateProperties", {})
            rec.update(
                subject=cert.get("subjectName"),
                issuer=cert.get("issuerName"),
                not_after=cert.get("notValidAfter"),
                signature_algorithm=props.get("cbom:certificate_signature_algorithm"),
                key_algorithm=props.get("cbom:certificate_key_algorithm"),
                key_size_bits=props.get("cbom:certificate_key_size_bits"),
            )
        elif at == "related-crypto-material":
            rp = cp.get("relatedCryptoMaterialProperties", {})
            rec.update(
                material=rp.get("type"),
                format=rp.get("format"),
                size_bits=rp.get("size"),
                algorithm=props.get("cbom:algorithm"),
            )
        if props.get("cbom:protocol_weaknesses"):
            rec["weaknesses"] = props["cbom:protocol_weaknesses"]
        rec["occurrences"] = [
            _occurrence(o) for o in (c.get("evidence") or {}).get("occurrences", [])
        ] or None
        rec["parameters"] = props.get("cbom:parameter_summary")
        rec["call_sites"] = [_call_site(s) for s in _json_props(c, "cbom:call_site")] or None
        out.append({k: v for k, v in rec.items() if v not in (None, "", [])})
    return out


def _where(o: dict[str, Any]) -> str:
    """An occurrence on one line for the CSV: symbol @ offset (section) [usage]."""
    at = " @ ".join(x for x in (o.get("symbol"), o.get("offset")) if x) or o.get("location", "")
    return (
        f"{at} ({o['section']}) [{o.get('usage', '?')}]"
        if o.get("section")
        else f"{at} [{o.get('usage', '?')}]"
    )


def scan_one(
    src: Path, base: Path, out_dir: Path, full: bool, timeout: int, extra: list[str]
) -> dict[str, Any]:
    rel = src.relative_to(base)
    simple_p = out_dir / (str(rel) + ".cbom.json")
    if simple_p.exists():
        return {
            "file": str(rel),
            "status": "cached",
            "findings": len(json.loads(simple_p.read_text(encoding="utf-8"))["findings"]),
        }
    t0 = time.time()
    try:
        r = subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
            [*scanner_cmd(), str(src), "-q", *extra], capture_output=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"file": str(rel), "status": "timeout", "seconds": timeout}
    secs = round(time.time() - t0, 1)
    if r.returncode != 0:
        return {
            "file": str(rel),
            "status": "error",
            "seconds": secs,
            "message": r.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or "",
        }
    doc = json.loads(r.stdout.decode("utf-8"))
    findings = simplify(doc)
    simple_p.parent.mkdir(parents=True, exist_ok=True)
    if full:
        (out_dir / (str(rel) + ".cdx.json")).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    meta = doc.get("metadata") or {}
    record: dict[str, Any] = {"file": str(rel), "scanned_seconds": secs, "findings": findings}
    # The --ghidra pass, when it ran: per-binary run, parameters no component matched, and
    # crypto calls no rule interprets (with raw arguments).
    for key, name in (
        ("parameter_runs", "cbom:parameter_run"),
        ("unmatched_call_sites", "cbom:unmatched_call_site"),
        ("unclassified_crypto_calls", "cbom:unclassified_crypto_call"),
    ):
        if items := _json_props(meta, name):
            record[key] = items
    simple_p.write_text(
        dumps_spaced(record, "findings", indent=1, sort_keys=False), encoding="utf-8"
    )
    return {"file": str(rel), "status": "ok", "seconds": secs, "findings": len(findings)}


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("input_dir", type=Path)
    ap.add_argument("--out", type=Path, default=Path("output001"))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument(
        "--full", action="store_true", help="also keep the complete CycloneDX document per file"
    )
    ap.add_argument("--timeout", type=int, default=600, help="seconds per file")
    ap.add_argument(
        "--ghidra", action="store_true", help="pass --ghidra: call-site parameters (slow, cached)"
    )
    ap.add_argument("--ghidra-home", help="passed to cbom-scan")
    ap.add_argument("--ghidra-java", help="passed to cbom-scan")
    ap.add_argument("--ghidra-timeout", type=int, default=7200, help="seconds per binary in Ghidra")
    a = ap.parse_args()
    extra: list[str] = []
    if a.ghidra:
        extra = ["--ghidra", "--ghidra-timeout", str(a.ghidra_timeout)]
        extra += ["--ghidra-home", a.ghidra_home] if a.ghidra_home else []
        extra += ["--ghidra-java", a.ghidra_java] if a.ghidra_java else []
        a.timeout = max(a.timeout, a.ghidra_timeout + 600)  # the scan includes the Ghidra run
    base, out_dir = a.input_dir.resolve(), a.out.resolve()
    files = sorted(p for p in base.rglob("*") if p.is_file() and out_dir not in p.parents)
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"{len(files)} files under {base} -> {out_dir}  (jobs {a.jobs})", flush=True)
    results: list[dict[str, Any]] = []
    t0 = time.time()
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        futs = {ex.submit(scan_one, f, base, out_dir, a.full, a.timeout, extra): f for f in files}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            try:
                res = fut.result()
            except Exception as e:  # one bad file must not stop the scan
                res = {
                    "file": str(futs[fut].relative_to(base)),
                    "status": "error",
                    "message": f"{type(e).__name__}: {e}",
                }
            results.append(res)
            n = sum(1 for x in results if x["status"] in ("error", "timeout"))
            print(
                f"\r  [{i}/{len(files)}] {res['status']:7} {res['file'][-70:]:70}"
                f"  failures {n}  elapsed {time.time() - t0:.0f}s",
                end="",
                flush=True,
            )
    print()
    results.sort(key=lambda x: x["file"])
    (out_dir / "index.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    cols = [
        "file",
        "name",
        "type",
        "family",
        "primitive",
        "mode",
        "padding",
        "curve",
        "parameter_set",
        "protocol",
        "version",
        "key_algorithm",
        "key_size_bits",
        "signature_algorithm",
        "material",
        "size_bits",
        "confidence",
        "usage",
        "usage_basis",
        "confidence_basis",
        "parameters",
        "where",
        "weaknesses",
    ]
    with open(out_dir / "summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for res in results:
            p = out_dir / (res["file"] + ".cbom.json")
            if p.exists():
                for f in json.loads(p.read_text(encoding="utf-8"))["findings"]:
                    where = " | ".join(_where(o) for o in f.get("occurrences", []))
                    w.writerow({"file": res["file"], "where": where, **f})
    by = {
        s: sum(1 for x in results if x["status"] == s) for s in ("ok", "cached", "error", "timeout")
    }
    print(
        f"done: {by}  findings {sum(x.get('findings', 0) for x in results)}"
        f"  ->  {out_dir}\\summary.csv"
    )


if __name__ == "__main__":
    main()
