"""Canonical vocabulary and name resolution (spec section 6).

resolve(name, params) -> list[Canon].  A name usually resolves to one Canon; a compound such as
"SHA256withRSA" resolves to two (the hash and the public-key algorithm).  A Canon carries the three
matching levels of spec 8.1:
    family     level 1  (AES, SHA-2, RSA)
    algorithm  level 2  (AES-256, SHA-256, RSA)
    params     level 3  (mode, key_bits, curve, padding, hash ...)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

LADDER_FAMILIES = {"AES", "Camellia", "ARIA"}
MODE_TOKENS = {"ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "XTS", "OCB", "SIV", "KW", "CFB8", "CFB1", "CFB128", "GCM-SIV", "CTS", "WRAP"}
PADDING_TOKENS = {
    "nopadding": "NONE", "pkcs5padding": "PKCS7", "pkcs7padding": "PKCS7", "pkcs7": "PKCS7", "pkcs5": "PKCS7", "pkcs1padding": "PKCS1",
    "pkcs1": "PKCS1", "pkcs1v15": "PKCS1", "oaep": "OAEP", "oaeppadding": "OAEP", "pss": "PSS", "iso10126padding": "ISO10126", "zeros": "NONE", "none": "NONE",
}
KEY_SIZES = {40, 56, 64, 112, 128, 168, 192, 224, 256, 384, 448, 512, 521, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360}


def squash(s: str) -> str:
    return "".join(ch for ch in s.lower() if ch.isalnum())


@dataclass(frozen=True)
class Canon:
    id: str
    family: str
    algorithm: str
    params: tuple = ()          # sorted ((k, v), ...) so Canon is hashable
    kind: str = "crypto"
    primitive: str = ""

    @property
    def pdict(self) -> Dict[str, Any]:
        return dict(self.params)

    def key(self):
        return (self.algorithm, self.params)


def _freeze(d: Dict[str, Any]) -> tuple:
    return tuple(sorted((str(k), v) for k, v in d.items()))


class Vocabulary:
    def __init__(self, algorithms_path: Optional[Path] = None, categories_path: Optional[Path] = None):
        base = Path(__file__).resolve().parent.parent / "vocabulary"
        self.algorithms_path = algorithms_path or base / "algorithms.yaml"
        self.categories_path = categories_path or base / "categories.yaml"
        self.records: Dict[str, Dict[str, Any]] = {}
        self._exact: Dict[str, str] = {}
        self._squash: Dict[str, str] = {}
        self.categories: Dict[str, Dict[str, Any]] = {}
        self._load()

    # ---- loading -------------------------------------------------------------------------------
    def _load(self) -> None:
        data = yaml.safe_load(self.algorithms_path.read_text(encoding="utf-8")) or {}
        for r in data.get("algorithms", []):
            self.records[r["id"]] = r
            for n in [r["id"]] + r.get("aliases", []):
                self._exact[n.strip().lower()] = r["id"]
        # squashed spelling map ("aes256cbc" == "AES-256-CBC"); ambiguous squashes are dropped
        bucket: Dict[str, set] = {}
        for r in self.records.values():
            for n in [r["id"]] + r.get("aliases", []):
                bucket.setdefault(squash(n), set()).add(r["id"])
        self._squash = {k: next(iter(v)) for k, v in bucket.items() if len(v) == 1 and k}
        if self.categories_path.exists():
            c = yaml.safe_load(self.categories_path.read_text(encoding="utf-8")) or {}
            for item in c.get("categories", []):
                self.categories[item["id"]] = item

    # ---- construction --------------------------------------------------------------------------
    def canon_from_record(self, rid: str, extra: Optional[Dict[str, Any]] = None) -> Canon:
        r = self.records[rid]
        params = dict(r.get("params", {}))
        for k, v in (extra or {}).items():
            if v is not None:
                params[k] = v
        params = self.normalise_params(params)
        algo = r["algorithm"]
        if r["family"] in LADDER_FAMILIES and algo == r["family"] and "key_bits" in params:
            algo = f"{algo}-{params['key_bits']}"
        # a curve-less ECDSA/ECDH keeps algorithm ECDSA; params carry the curve
        return Canon(id=rid, family=r["family"], algorithm=algo, params=_freeze(params),
                     kind=r.get("kind", "crypto"), primitive=r.get("primitive", ""))

    def normalise_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in params.items():
            k = {"keysize": "key_bits", "key_size": "key_bits", "keylength": "key_bits", "bits": "key_bits"}.get(k.lower(), k.lower())
            if v is None or v == "":
                continue
            if k == "key_bits":
                try:
                    out[k] = int(v)
                except (TypeError, ValueError):
                    continue
            elif k == "mode":
                m = str(v).upper().replace("_", "-")
                out[k] = m
            elif k == "curve":
                rid = self._lookup(str(v))
                out[k] = rid if rid and self.records[rid]["family"] == "EC-curve" else str(v)
            elif k == "hash":
                rid = self._lookup(str(v))
                out[k] = rid if rid and self.records[rid]["primitive"] == "hash" else str(v)
            elif k == "padding":
                out[k] = PADDING_TOKENS.get(squash(str(v)), str(v).upper())
            else:
                out[k] = v
        return out

    # ---- lookup --------------------------------------------------------------------------------
    def _lookup(self, name: str) -> Optional[str]:
        n = name.strip().lower()
        if n in self._exact:
            return self._exact[n]
        return self._squash.get(squash(name))

    def resolve(self, name: str, params: Optional[Dict[str, Any]] = None) -> List[Canon]:
        """Resolve a tool- or human-spelled name into canonical records ([] when unknown)."""
        if not name:
            return []
        name = name.strip()
        extra = dict(params or {})
        rid = self._lookup(name)
        if rid:
            return [self.canon_from_record(rid, extra)]
        out = self._resolve_compound(name, extra)
        return out

    def _resolve_compound(self, name: str, extra: Dict[str, Any]) -> List[Canon]:
        # JCA transformation  ALG/MODE/PADDING
        if "/" in name and name.count("/") in (1, 2):
            parts = name.split("/")
            base = self._lookup(parts[0])
            if base:
                e = dict(extra)
                if parts[1].upper() in MODE_TOKENS and self.records[base]["family"] != "RSA":
                    e["mode"] = parts[1].upper()
                if len(parts) == 3:
                    pad = parts[2]
                    e["padding"] = "OAEP" if pad.lower().startswith("oaep") else PADDING_TOKENS.get(squash(pad), pad)
                    m = re.search(r"with(sha[-\d/]+)", pad, re.I)
                    h = self._lookup(m.group(1)) if m else None
                    out = [self.canon_from_record(base, e)]
                    if h and self.records[h]["primitive"] == "hash":
                        out.append(self.canon_from_record(h))
                    return out
                return [self.canon_from_record(base, e)]
        # hash-with-publickey:  SHA256withRSA, sha256WithRSAEncryption, RSAwithSHA256
        m = re.fullmatch(r"(.+?)with(.+?)(encryption)?", name, re.I)
        if m:
            a, b = m.group(1), m.group(2)
            ra, rb = self._lookup(a), self._lookup(b)
            if ra and rb:
                recs = [ra, rb]
                hashes = [r for r in recs if self.records[r]["primitive"] == "hash"]
                pks = [r for r in recs if self.records[r]["primitive"] != "hash"]
                if len(hashes) == 1 and len(pks) == 1:
                    e: Dict[str, Any] = {}
                    if self.records[pks[0]]["family"] == "RSA":
                        e["padding"] = "PSS" if "pss" in name.lower() else "PKCS1"
                    return [self.canon_from_record(hashes[0]), self.canon_from_record(pks[0], e)]
            if self._lookup(a) and b.lower() in ("mgf1", "mgf1padding"):
                return [self.canon_from_record(self._lookup(a))]
        # signature scheme as two dash-joined parts, hash and public-key algorithm in either order
        # (Go crypto/x509 names such as SHA256-RSA, ECDSA-SHA384, SHA256-RSAPSS)
        m = re.fullmatch(r"([A-Za-z0-9/]+)-([A-Za-z0-9/]+)", name)
        if m:
            a, b = m.group(1), m.group(2)
            pss = b.upper().endswith("PSS") or a.upper().endswith("PSS")
            ra = self._lookup(a[:-3] if a.upper().endswith("RSAPSS") else a)
            rb = self._lookup(b[:-3] if b.upper().endswith("RSAPSS") else b)
            if ra and rb:
                hashes = [r for r in (ra, rb) if self.records[r]["primitive"] == "hash"]
                pks = [r for r in (ra, rb) if self.records[r]["primitive"] in ("pke", "signature")]
                if len(hashes) == 1 and len(pks) == 1:
                    e2: Dict[str, Any] = {}
                    if self.records[pks[0]]["family"] == "RSA":
                        e2["padding"] = "PSS" if pss else "PKCS1"
                    return [self.canon_from_record(hashes[0]), self.canon_from_record(pks[0], e2)]
        # dash/underscore tokens: longest known prefix then classify the tail
        toks = [t for t in re.split(r"[-_ :/]+", name) if t]
        for cut in range(len(toks), 0, -1):
            rid = self._lookup("-".join(toks[:cut]))
            if not rid:
                rid = self._lookup("".join(toks[:cut]))
            if rid:
                rest = toks[cut:]
                e = dict(extra)
                hashes_out: List[Canon] = []
                ok = True
                i = 0
                while i < len(rest):
                    t = rest[i]
                    up = t.upper()
                    if t.isdigit() and int(t) in KEY_SIZES:
                        e["key_bits"] = int(t)
                    elif up in MODE_TOKENS:
                        e["mode"] = up
                    elif squash(t) in PADDING_TOKENS:
                        e["padding"] = PADDING_TOKENS[squash(t)]
                    else:
                        h = self._lookup(t) or (self._lookup(t + "-" + rest[i + 1]) if i + 1 < len(rest) else None)
                        if h and self.records[h]["primitive"] == "hash":
                            e["hash"] = h
                            if self._lookup(t) is None:
                                i += 1
                        elif h and self.records[h]["family"] == "EC-curve":
                            e["curve"] = h
                        else:
                            c = self._lookup(t)
                            if c and self.records[c]["family"] == "EC-curve":
                                e["curve"] = c
                            else:
                                ok = False
                                break
                    i += 1
                if ok:
                    return [self.canon_from_record(rid, e)] + hashes_out
                break
        return []

    # ---- convenience used by tests / ground truth -----------------------------------------------
    def resolve_one(self, name: str, params: Optional[Dict[str, Any]] = None) -> Optional[Canon]:
        r = self.resolve(name, params)
        return r[0] if r else None

    def canonical_id(self, name: str) -> Optional[str]:
        r = self.resolve_one(name)
        return r.id if r else None

    def get_family(self, name: str) -> Optional[str]:
        r = self.resolve_one(name)
        return r.family if r else None

    def is_category_valid(self, category_id: str) -> bool:
        return category_id in self.categories or category_id == "all"

    def list_all_ids(self) -> List[str]:
        return list(self.records.keys())

    def list_all_categories(self) -> List[str]:
        return list(self.categories.keys())
