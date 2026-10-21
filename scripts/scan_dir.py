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


def scanner_cmd() -> list[str]:
    venv = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    py = str(venv) if venv.exists() else sys.executable
    return [py, "-m", "cbom_binary_scanner._internal.cli"]


def _props(c: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in c.get("properties", []) if "name" in p}


def simplify(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """One flat record per crypto asset; empty fields are dropped."""
    out = []
    for c in doc.get("components", []):
        cp = c.get("cryptoProperties") or {}
        at = cp.get("assetType")
        if not at:
            continue
        props = _props(c)
        rec: dict[str, Any] = {"name": c.get("name"), "type": at, "confidence": props.get("cbom:confidence")}
        if at == "algorithm":
            ap = cp.get("algorithmProperties", {})
            rec.update(family=ap.get("algorithmFamily"), primitive=ap.get("primitive"), mode=ap.get("mode"),
                       padding=ap.get("padding"), curve=ap.get("curve"), parameter_set=ap.get("parameterSetIdentifier"))
        elif at == "protocol":
            pp = cp.get("protocolProperties", {})
            rec.update(protocol=pp.get("type"), version=pp.get("version"),
                       cipher_suites=[s.get("name") for s in pp.get("cipherSuites", []) if s.get("name")] or None)
        elif at == "certificate":
            cert = cp.get("certificateProperties", {})
            rec.update(subject=cert.get("subjectName"), issuer=cert.get("issuerName"), not_after=cert.get("notValidAfter"),
                       signature_algorithm=props.get("cbom:certificate_signature_algorithm"),
                       key_algorithm=props.get("cbom:certificate_key_algorithm"),
                       key_size_bits=props.get("cbom:certificate_key_size_bits"))
        elif at == "related-crypto-material":
            rp = cp.get("relatedCryptoMaterialProperties", {})
            rec.update(material=rp.get("type"), format=rp.get("format"), size_bits=rp.get("size"),
                       algorithm=props.get("cbom:algorithm"))
        if props.get("cbom:protocol_weaknesses"):
            rec["weaknesses"] = props["cbom:protocol_weaknesses"]
        occ = [o for o in (c.get("evidence") or {}).get("occurrences", [])]
        rec["locations"] = sorted({o.get("location") for o in occ if o.get("location")}) or None
        out.append({k: v for k, v in rec.items() if v not in (None, "", [])})
    return out


def scan_one(src: Path, base: Path, out_dir: Path, full: bool, timeout: int) -> dict[str, Any]:
    rel = src.relative_to(base)
    simple_p = out_dir / (str(rel) + ".cbom.json")
    if simple_p.exists():
        return {"file": str(rel), "status": "cached", "findings": len(json.loads(simple_p.read_text(encoding="utf-8"))["findings"])}
    t0 = time.time()
    try:
        r = subprocess.run(scanner_cmd() + [str(src), "-q"], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"file": str(rel), "status": "timeout", "seconds": timeout}
    secs = round(time.time() - t0, 1)
    if r.returncode != 0:
        return {"file": str(rel), "status": "error", "seconds": secs,
                "message": r.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ""}
    doc = json.loads(r.stdout.decode("utf-8"))
    findings = simplify(doc)
    simple_p.parent.mkdir(parents=True, exist_ok=True)
    if full:
        (out_dir / (str(rel) + ".cdx.json")).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    simple_p.write_text(json.dumps({"file": str(rel), "scanned_seconds": secs, "findings": findings}, indent=1), encoding="utf-8")
    return {"file": str(rel), "status": "ok", "seconds": secs, "findings": len(findings)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input_dir", type=Path)
    ap.add_argument("--out", type=Path, default=Path("output001"))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--full", action="store_true", help="also keep the complete CycloneDX document per file")
    ap.add_argument("--timeout", type=int, default=600, help="seconds per file")
    a = ap.parse_args()
    base, out_dir = a.input_dir.resolve(), a.out.resolve()
    files = sorted(p for p in base.rglob("*") if p.is_file() and out_dir not in p.parents)
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"{len(files)} files under {base} -> {out_dir}  (jobs {a.jobs})", flush=True)
    results: list[dict[str, Any]] = []
    t0 = time.time()
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        futs = {ex.submit(scan_one, f, base, out_dir, a.full, a.timeout): f for f in files}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            try:
                res = fut.result()
            except Exception as e:  # one bad file must not stop the scan
                res = {"file": str(futs[fut].relative_to(base)), "status": "error", "message": f"{type(e).__name__}: {e}"}
            results.append(res)
            n = sum(1 for x in results if x["status"] in ("error", "timeout"))
            print(f"\r  [{i}/{len(files)}] {res['status']:7} {res['file'][-70:]:70}  failures {n}  elapsed {time.time() - t0:.0f}s",
                  end="", flush=True)
    print()
    results.sort(key=lambda x: x["file"])
    (out_dir / "index.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    cols = ["file", "name", "type", "family", "primitive", "mode", "padding", "curve", "parameter_set", "protocol", "version",
            "key_algorithm", "key_size_bits", "signature_algorithm", "material", "size_bits", "confidence", "weaknesses"]
    with open(out_dir / "summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for res in results:
            p = out_dir / (res["file"] + ".cbom.json")
            if p.exists():
                for f in json.loads(p.read_text(encoding="utf-8"))["findings"]:
                    w.writerow({"file": res["file"], **f})
    by = {s: sum(1 for x in results if x["status"] == s) for s in ("ok", "cached", "error", "timeout")}
    print(f"done: {by}  findings {sum(x.get('findings', 0) for x in results)}  ->  {out_dir}\\summary.csv")


if __name__ == "__main__":
    main()
