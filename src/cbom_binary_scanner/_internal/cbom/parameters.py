"""Attach call-site parameters (`ScanResult.parameters`, the `--ghidra` pass) to components.

The unit is the **call site**: one crypto call (`crypto/rsa.GenerateKey` in `main.op` at
`004ab36d`) with every parameter established for it --

    {"api": "crypto/rsa.GenerateKey", "operation": "keygen", "algorithm": "RSA",
     "caller": "main.op", "address": "004ab36d", "file": "...", "rule": "pqca.go.rsa.generate_key",
     "parameters": {"key_size": {"values": [4096], "unit": "bits", "exact": true,
                                 "source": "argument"}}}

Each call site goes to the one component that is the same asset, best match first: the same name
after normalising (`RSA-OAEP` call -> `rsa-oaep`), then a component more specific than the call
(`AES` call -> `AES-256-GCM`), then a call more specific than the component (`RSA-OAEP` -> `rsa`);
among equals, the first component. A call that states only a curve or a mode
(`elliptic.P384()`, `cipher.NewGCM`) matches by that value, under the usual aliases (P-384 is
secp384r1). A call site that matches nothing is kept at document level, never dropped.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from cbom_binary_scanner._internal.params.reachability import (
    NOT_ANALYSED,
    UNKNOWN,
    Reach,
    summarise,
)
from cbom_binary_scanner._internal.params.report import ParameterReport

CallSite = dict[str, object]

# One curve, several names: Go's, SEC 2's, and the X25519 / Curve25519 pair.
_CURVE_ALIASES = (
    {"P224", "SECP224R1"},
    {"P256", "SECP256R1", "PRIME256V1"},
    {"P384", "SECP384R1"},
    {"P521", "SECP521R1"},
    {"X25519", "CURVE25519"},
)
_BY_VALUE = ("curve", "mode")
# Primitives whose key size is the algorithm's parameter set (RSA-4096, AES-256) -- not, say, a
# KDF's output length.
_KEYED = frozenset(
    {"pke", "signature", "block-cipher", "ae", "stream-cipher", "kem", "key-agree", "mac"}
)


def _norm(name: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", name.upper())


def _names_for(value: str) -> set[str]:
    v = _norm(value)
    return next((group for group in _CURVE_ALIASES if v in group), {v})


_DESCRIBES = {
    "key_size": "size of the key",
    "curve": "elliptic curve of the key",
    "mode": "block cipher mode",
    "padding": "padding scheme",
    "salt_size": "size of the salt",
    "iterations": "iteration count",
    "output_size": "size of the derived output",
    "nonce_size": "size of the nonce",
    "tag_size": "size of the authentication tag",
    "tls_groups": "TLS key-exchange groups offered",
    "tls_versions": "TLS protocol version bound",
    "cipher_suites": "TLS cipher suites allowed",
    "algorithm": "algorithm named by an argument (candidates)",
    "parameter_set": "named parameter set of the algorithm",
    "edition": "standard or competition round the parameter set implements",
    "memory_cost": "memory cost (scrypt block size r; Argon2 / libsodium memory)",
    "parallelism": "parallelism (scrypt p; Argon2 lanes)",
}


def describes(field: str, algorithm: str, operation: str) -> str:
    """What a parameter is, in words: a hash in particular means different things per call."""
    if field == "iterations" and algorithm.lower() == "scrypt":
        return "scrypt cost N"
    if field != "hash_algorithm":
        return _DESCRIBES.get(field, field)
    if "OAEP" in algorithm.upper():
        return "hash used inside the OAEP padding (not the key)"
    if operation in ("sign", "verify"):
        return "hash of the signed message"
    if operation == "derive":
        return "hash the key derivation uses"
    if "HMAC" in algorithm.upper():
        return "hash inside the HMAC"
    return "hash algorithm"


def call_sites(reports: Sequence[ParameterReport]) -> list[CallSite]:
    """The findings of every report, one entry per call (or config value)."""
    sites: dict[tuple[str, ...], CallSite] = {}
    for report in reports:
        for f in report.findings:
            key = (report.file, f.rule_id, f.symbol, f.caller, f.address)
            verdict = report.reach.get(f.caller, Reach(UNKNOWN, NOT_ANALYSED))
            site = sites.setdefault(
                key,
                {
                    "api": f.symbol,
                    "operation": f.operation,
                    "algorithm": f.algorithm,
                    "caller": f.caller,
                    "address": f.address,
                    "file": report.file,
                    "rule": f.rule_id,
                    "parameters": {},
                    # Is the function this call is in reached from the entry points? (0027)
                    "reached": verdict.state,
                    "reached_basis": verdict.basis,
                },
            )
            if f.field == "algorithm" and (f.source == "symbol" or f.exact):
                continue  # the site's own `algorithm`; several candidates are listed below
            parameters = site["parameters"]
            assert isinstance(parameters, dict)
            parameters[f.field] = {
                "describes": describes(f.field, f.algorithm, f.operation),
                "values": list(f.values),
                "unit": f.unit,
                "exact": f.exact,
                "source": f.source,
            }
    return list(sites.values())


def _rank(site: CallSite, component_name: str) -> int:
    c = _norm(component_name)
    a = _norm(str(site["algorithm"]))
    if not c:
        return 0
    if a:
        return 3 if a == c else 2 if c.startswith(a) else 1 if a.startswith(c) else 0
    parameters = site["parameters"]
    assert isinstance(parameters, dict)
    for field in _BY_VALUE:
        values = parameters.get(field, {}).get("values", [])
        if any(c in _names_for(str(v)) for v in values):
            return 3
    return 0


def assign(
    sites: Sequence[CallSite], component_names: Sequence[str]
) -> tuple[dict[int, list[CallSite]], list[CallSite]]:
    """Component index -> its call sites; and the call sites no component matches."""
    by_component: dict[int, list[CallSite]] = {}
    unmatched: list[CallSite] = []
    for site in sites:
        ranks = [_rank(site, name) for name in component_names]
        best = max(ranks, default=0)
        if best == 0:
            unmatched.append(site)
        else:
            by_component.setdefault(ranks.index(best), []).append(site)
    return by_component, unmatched


def _text(parameter: dict[str, object]) -> str:
    values = parameter["values"]
    assert isinstance(values, list)
    text = " | ".join(str(v) for v in values) + (
        f" {parameter['unit']}" if parameter["unit"] else ""
    )
    return text if parameter["exact"] else f"{text} (candidates)"


def summary(sites: Sequence[CallSite]) -> tuple[tuple[str, str], ...]:
    """Each parameter field once, with every distinct value across the component's call sites:
    `(("key_size", "4096 bits"), ("padding", "OAEP"), ("hash_algorithm", "SHA-224 | SHA-256"))`."""
    out: dict[str, list[str]] = {}
    for site in sites:
        parameters = site["parameters"]
        assert isinstance(parameters, dict)
        for field, parameter in parameters.items():
            text = _text(parameter)
            if text not in out.setdefault(field, []):
                out[field].append(text)
    return tuple((field, "; ".join(texts)) for field, texts in out.items())


def _exact_key_bits(site: CallSite) -> str | None:
    """The site's key size in bits when it states exactly one, else None."""
    parameters = site["parameters"]
    assert isinstance(parameters, dict)
    p = parameters.get("key_size")
    if not p or not p["exact"]:
        return None
    (value,) = p["values"]
    if p["unit"] == "bytes" and isinstance(value, int):
        value = value * 8
    return str(value)


def split_by_key_size(
    sites: Sequence[CallSite], primitive: str | None
) -> list[tuple[str | None, list[CallSite]]]:
    """One group per exact key size when a keyed component's call sites state more than one:
    `rsa` with a 2048-bit and a 3072-bit keygen is two assets, as `RSA-2048` and `RSA-3072` are
    when the bytecode names them. A site without a key size (OAEP padding, the hash inside it)
    joins the size keygen'd in the same function of the same file when that function has one
    size; otherwise it stays in the `None` group, the component without a size. One group
    (`[(None, sites)]`) when there is nothing to split."""
    if primitive not in _KEYED:
        return [(None, list(sites))]
    sizes: dict[str, list[CallSite]] = {}
    for site in sites:
        bits = _exact_key_bits(site)
        if bits is not None:
            sizes.setdefault(bits, []).append(site)
    if len(sizes) < 2:
        return [(None, list(sites))]
    size_of_function: dict[tuple[object, object], set[str]] = {}
    for bits, sized in sizes.items():
        for site in sized:
            size_of_function.setdefault((site["file"], site["caller"]), set()).add(bits)
    rest: list[CallSite] = []
    for site in sites:
        if _exact_key_bits(site) is not None:
            continue
        own = size_of_function.get((site["file"], site["caller"]), set())
        if len(own) == 1:
            sizes[next(iter(own))].append(site)
        else:
            rest.append(site)
    order = {id(site): i for i, site in enumerate(sites)}
    groups: list[tuple[str | None, list[CallSite]]] = [
        (bits, sorted(sized, key=lambda s: order[id(s)])) for bits, sized in sizes.items()
    ]
    return groups + ([(None, rest)] if rest else [])


def promoted(sites: Sequence[CallSite], primitive: str | None) -> dict[str, str]:
    """Component fields a call site settles: one exact value across all of them."""
    exact: dict[str, set[str]] = {}
    for site in sites:
        parameters = site["parameters"]
        assert isinstance(parameters, dict)
        for field, p in parameters.items():
            if field not in ("key_size", "padding", "curve", "mode"):
                continue
            if not p["exact"]:
                exact.setdefault(field, set()).add("<several>")
                continue
            (value,) = p["values"]
            if field == "key_size":
                value = value * 8 if p["unit"] == "bytes" and isinstance(value, int) else value
            exact.setdefault(field, set()).add(str(value))
    out = {f: next(iter(v)) for f, v in exact.items() if len(v) == 1 and "<several>" not in v}
    if "key_size" in out and primitive not in _KEYED:
        del out["key_size"]
    return out


def called_from(sites: Sequence[CallSite]) -> str | None:
    """A crypto call found in code that is not the crypto library's own is direct evidence the
    algorithm is called: the usage basis naming where, or None when there is no such call.
    Whether that code is reached is each call site's `reached` (dossier 0027)."""
    calls = sorted({f"{s['api']} in {s['caller']}" for s in sites if s.get("caller")})
    if not calls:
        return None
    shown = ", ".join(calls[:3]) + (f" and {len(calls) - 3} more" if len(calls) > 3 else "")
    return f"called: a call appears in the code: {shown}"


def reached(sites: Sequence[CallSite]) -> str | None:
    """The component's reach from its call sites' (`reachability.summarise`)."""
    return summarise(str(s.get("reached", UNKNOWN)) for s in sites)
