"""Generic CycloneDX 1.6/1.7 CBOM reader following bom-ref links (certificate -> signature algorithm, key -> algorithm + size)."""
from typing import Any, Dict, List

from scorer.matcher import ToolFinding, ToolOutput


def read_cbom(doc: Dict[str, Any]) -> ToolOutput:
    out = ToolOutput()
    comps = doc.get("components") or []
    by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    sizes: Dict[str, int] = {}
    for c in comps:
        cp = c.get("cryptoProperties") or {}
        if cp.get("assetType") == "related-crypto-material":
            rp = cp.get("relatedCryptoMaterialProperties", {})
            ref = rp.get("algorithmRef")
            if ref and str(rp.get("size", "")).isdigit():
                sizes[ref] = int(rp["size"])
    emitted = set()

    def alg(c, extra=None):
        cp = c.get("cryptoProperties") or {}
        ap = cp.get("algorithmProperties", {})
        p: Dict[str, Any] = dict(extra or {})
        psi = ap.get("parameterSetIdentifier")
        if psi and str(psi).isdigit():
            p.setdefault("key_bits", int(psi))
        for a, b in (("mode", "mode"), ("curve", "curve"), ("padding", "padding")):
            if ap.get(a):
                p[b] = ap[a]
        if c.get("bom-ref") in sizes:
            p.setdefault("key_bits", sizes[c["bom-ref"]])
        key = (c.get("name"), tuple(sorted(p.items())))
        if key not in emitted:
            emitted.add(key)
            out.findings.append(ToolFinding(name=c.get("name") or ap.get("algorithmFamily", ""), params=p))

    for c in comps:
        cp = c.get("cryptoProperties") or {}
        at = cp.get("assetType")
        if at == "algorithm":
            alg(c)
        elif at == "certificate":
            cert = cp.get("certificateProperties", {})
            for k in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                ref = cert.get(k)
                tgt = by_ref.get(ref)
                if tgt and (tgt.get("cryptoProperties") or {}).get("assetType") == "algorithm":
                    alg(tgt)
                elif tgt and (tgt.get("cryptoProperties") or {}).get("assetType") == "related-crypto-material":
                    ar = tgt["cryptoProperties"]["relatedCryptoMaterialProperties"].get("algorithmRef")
                    if ar in by_ref:
                        alg(by_ref[ar])
        elif at == "protocol":
            pp = cp.get("protocolProperties", {})
            t, v = pp.get("type", ""), pp.get("version", "")
            if t:
                nm = f"{t.upper()}-{v}" if v else t.upper()
                out.protocols.append((nm, "enabled"))
                out.findings.append(ToolFinding(name=nm))
    return out
