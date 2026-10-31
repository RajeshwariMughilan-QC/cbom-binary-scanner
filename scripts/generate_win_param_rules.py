"""Generate the Windows CNG / CryptoAPI / Schannel parameter rules and tables (dossier 0021).

Inputs (vendored, pinned):
  vendor/mingw-w64-crypto-headers/<date>/   wincrypt.h bcrypt.h ncrypt.h schannel.h sspi.h
  vendor/qs-knowledge-base/<date>/          the KB's Windows API roles

Outputs:
  src/cbom_binary_scanner/_internal/params/win_constants_generated.py
  src/cbom_binary_scanner/_internal/params/c_rules_windows.toml

Written here: which API carries which parameter at which position of its documented
signature (`APIS`), and how Windows names read (`_cng_label`, `_alg_id_label`). Every number
and string comes from the headers: CALG_* (composed of class, type and SID), the
BCRYPT_*_ALGORITHM identifiers, chaining modes, key-blob types, SP_PROT_* bits, the Schannel
package names, SCHANNEL_CRED's field offsets for 32- and 64-bit code. Each API's argument
positions are checked against its prototype.

    python scripts/generate_win_param_rules.py           # write
    python scripts/generate_win_param_rules.py --check   # exit 1 if the outputs are stale
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PARAMS = ROOT / "src" / "cbom_binary_scanner" / "_internal" / "params"
CONSTANTS_OUT = PARAMS / "win_constants_generated.py"
RULES_OUT = PARAMS / "c_rules_windows.toml"

# The OpenSSL generator's header reader, constant evaluator and renderers.
_spec = importlib.util.spec_from_file_location(
    "generate_c_param_rules", ROOT / "scripts" / "generate_c_param_rules.py"
)
assert _spec is not None and _spec.loader is not None
_c = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _c
_spec.loader.exec_module(_c)

Table = dict[Any, Any]
RuleDict = dict[str, object]
_WIDE = re.compile(r'^L?"([^"]*)"$')


_RS_WIDE = re.compile(
    r'pub const (\w+): ::windows::core::PCWSTR = ::windows::core::w!\("([^"]*)"\);'
)


def windows_rs_strings() -> dict[str, str]:
    """Wide-string constants from Microsoft's windows-rs bindings (vendored, MIT): the ones
    mingw-w64 v12 lacks (BCRYPT_ECC_CURVE_NAME and the named curves, Windows 10)."""
    path = _c._latest("windows-cng-api") / "cryptography.rs"
    return dict(_RS_WIDE.findall(path.read_text(encoding="utf-8")))


def merged_strings(header: Any) -> dict[str, str]:
    """mingw-w64's strings, completed from windows-rs; a name the two spell differently fails."""
    text = strings(header)
    for name, value in windows_rs_strings().items():
        if name in text and text[name] != value:
            raise SystemExit(f"{name}: mingw-w64 says {text[name]!r}, windows-rs {value!r}")
        text.setdefault(name, value)
    return text


def strings(header: Any) -> dict[str, str]:
    """String defines, through aliases: NCRYPT_RSA_ALGORITHM -> BCRYPT_RSA_ALGORITHM -> "RSA"."""
    out: dict[str, str] = {}
    for name, body in header.defines.items():
        seen = 0
        while body in header.defines and seen < 8:
            body, seen = header.defines[body], seen + 1
        m = _WIDE.match(body.strip())
        if m:
            out[name] = m.group(1)
    return out


# --------------------------------------------------------------------------- name tables

_HASHES = {
    "MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256",
    "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384",
    "SHA3-512": "SHA3-512",
}  # fmt: skip


def _cng_label(identifier: str) -> str:
    """A CNG algorithm identifier as the scanner names the algorithm: `SHA256` -> SHA-256,
    `ECDSA_P384` -> ECDSA (the curve is its own field), `RSA_SIGN` -> RSA, `XTS-AES` -> AES-XTS."""
    if identifier in _HASHES:
        return _HASHES[identifier]
    if m := re.match(r"^(ECDSA|ECDH)_P\d+$", identifier):
        return m.group(1)
    if identifier == "RSA_SIGN":
        return "RSA"
    if identifier == "XTS-AES":
        return "AES-XTS"
    return identifier.replace("_", "-")


def cng_tables(s: dict[str, str]) -> tuple[Table, Table, Table, Table]:
    algorithms = {v: _cng_label(v) for k, v in s.items() if re.match(r"^BCRYPT_\w+_ALGORITHM$", k)}
    curves = {
        v: f"P-{m.group(1)}" for v in algorithms if (m := re.match(r"^(?:ECDSA|ECDH)_P(\d+)$", v))
    }
    modes = {
        v: v.removeprefix("ChainingMode")
        for k, v in s.items()
        if k.startswith("BCRYPT_CHAIN_MODE_") and v != "ChainingModeN/A"
    }
    blobs: Table = {}
    for k, v in s.items():
        m = re.match(r"^BCRYPT_(RSA|ECC|DH|DSA)\w*_BLOB$", k)
        if m:
            blobs[v] = {"RSA": "RSA", "ECC": "EC", "DH": "DH", "DSA": "DSA"}[m.group(1)]
    return algorithms, curves, modes, blobs


def _curve_label(name: str) -> str:
    """A CNG curve name as the scanner names curves: `nistP256` / `secP256r1` -> P-256 (the same
    curve), `curve25519` -> X25519; `secP256k1`, brainpool and the rest as written."""
    if m := re.match(r"^(?:nistP(\d+)|secP(\d+)r1)$", name):
        return f"P-{m.group(1) or m.group(2)}"
    return "X25519" if name == "curve25519" else name


def named_curves(s: dict[str, str]) -> Table:
    skip = ("BCRYPT_ECC_CURVE_NAME", "BCRYPT_ECC_CURVE_NAME_LIST")
    return {
        v: _curve_label(v)
        for k, v in s.items()
        if k.startswith("BCRYPT_ECC_CURVE_") and k not in skip
    }


_ALG_ID_LABELS = {
    "RSA_KEYX": "RSA", "RSA_SIGN": "RSA", "DSS_SIGN": "DSA", "DH_SF": "DH", "DH_EPHEM": "DH",
    "SHA": "SHA-1", "SHA1": "SHA-1", "SHA_256": "SHA-256", "SHA_384": "SHA-384",
    "SHA_512": "SHA-512", "3DES": "3DES", "3DES_112": "3DES-112", "AES": "AES",
    "AES_128": "AES-128", "AES_192": "AES-192", "AES_256": "AES-256", "ECDH_EPHEM": "ECDH",
    "SSL3_SHAMD5": "MD5+SHA-1",
}  # fmt: skip


def _alg_id_label(name: str) -> str:
    tail = name.removeprefix("CALG_")
    return _ALG_ID_LABELS.get(tail, tail.replace("_", "-"))


def alg_ids(numbers: dict[str, int]) -> Table:
    out: Table = {}
    for name, value in sorted(numbers.items()):
        if name.startswith("CALG_") and not name.startswith("CALG_OID_INFO") and value:
            out.setdefault(value, _alg_id_label(name))  # aliases (CALG_SHA = CALG_SHA1): first
    return out


def capi_modes(numbers: dict[str, int]) -> Table:
    labels = {"CBC": "CBC", "ECB": "ECB", "OFB": "OFB", "CFB": "CFB", "CTS": "CTS"}
    return {
        numbers[f"CRYPT_MODE_{k}"]: v for k, v in labels.items() if f"CRYPT_MODE_{k}" in numbers
    }


def protocols(numbers: dict[str, int]) -> Table:
    """SP_PROT_*_CLIENT / _SERVER single bits -> protocol version."""
    out: Table = {}
    for name, value in numbers.items():
        m = re.match(
            r"^SP_PROT_(SSL2|SSL3|TLS1|TLS1_0|TLS1_1|TLS1_2|TLS1_3|DTLS1_0|DTLS1_2)_(CLIENT|SERVER)$",
            name,
        )
        if m and value and value & (value - 1) == 0:
            kind, _, minor = m.group(1).partition("_")
            label = {"SSL2": "SSL 2.0", "SSL3": "SSL 3.0", "TLS1": "TLS 1.", "DTLS1": "DTLS 1."}[
                kind
            ]
            out[value] = label + (minor or "0") if label.endswith(".") else label
    return out


_FIELD = re.compile(r"^\s*(?:struct\s+)?(\w+)\s*(\**)\s*(\w+)\s*;\s*$")
_FOUR = frozenset({"DWORD", "ALG_ID", "ULONG", "LONG", "UINT", "INT", "BOOL", "WINBOOL"})


def struct_layout(text: str, name: str, pointer: int) -> dict[str, int]:
    """Field offsets of `typedef struct _<name> {...}` with natural alignment: pointers and
    handles (P*/H*/LP*) take `pointer` bytes, 32-bit integer types 4."""
    body = re.search(r"typedef\s+struct\s+_" + name + r"\s*\{([^}]*)\}", text)
    assert body is not None, name
    offsets: dict[str, int] = {}
    at = 0
    for line in body.group(1).splitlines():
        m = _FIELD.match(line)
        if not m:
            continue
        kind, stars, field = m.groups()
        if stars or re.match(r"^(P|H|LP)[A-Z]", kind):
            size = pointer
        elif kind in _FOUR:
            size = 4
        else:
            raise SystemExit(f"{name}.{field}: unknown size of {kind}")
        at = (at + size - 1) // size * size
        offsets[field] = at
        at += size
    return offsets


# ------------------------------------------------------------------- parameter API table


@dataclass(frozen=True)
class P:
    arg: int
    field: str
    decode: str = "int"
    unit: str = ""


@dataclass(frozen=True)
class Api:
    name: str
    variant: str = ""  # a second rule for the same function (with `when`)
    algorithm: str = ""
    operation: str = ""
    params: tuple[P, ...] = ()
    when: tuple[tuple[int, str], ...] = ()  # (arg, header constant name: int or string)


def _api(name: str, algorithm: str = "", operation: str = "", *params: P, variant: str = "",
         when: tuple[tuple[int, str], ...] = ()) -> Api:  # fmt: skip
    return Api(name, variant, algorithm, operation, params, when)


_ALG2 = P(2, "algorithm", "cng_algorithm")
_CURVE2 = P(2, "curve", "cng_curve")

APIS: tuple[Api, ...] = (
    # --- CNG: bcrypt.dll
    _api("BCryptOpenAlgorithmProvider", "", "", _ALG2, _CURVE2),
    _api("BCryptOpenAlgorithmProvider", "HMAC", "mac", P(2, "hash_algorithm", "cng_algorithm"),
         variant="hmac", when=((4, "BCRYPT_ALG_HANDLE_HMAC_FLAG"),)),
    _api("BCryptSetProperty", "", "config", P(3, "mode", "cng_chaining_mode"),
         variant="ChainingMode", when=((2, "BCRYPT_CHAINING_MODE"),)),
    _api("BCryptSetProperty", "", "config", P(3, "key_size", "mem_u32", "bits"),
         variant="KeyLength", when=((2, "BCRYPT_KEY_LENGTH"),)),
    _api("BCryptSetProperty", "", "config", P(3, "curve", "cng_curve_name"),
         variant="ECCCurveName", when=((2, "BCRYPT_ECC_CURVE_NAME"),)),
    _api("BCryptGenerateKeyPair", "", "keygen", P(3, "key_size", "c_size", "bits")),
    _api("BCryptGenerateSymmetricKey", "", "keygen", P(6, "key_size", "c_size", "bytes")),
    _api("BCryptDeriveKeyPBKDF2", "PBKDF2", "derive", P(5, "salt_size", "c_size", "bytes"),
         P(6, "iterations"), P(8, "output_size", "c_size", "bytes")),
    _api("BCryptImportKeyPair", "", "", P(3, "algorithm", "cng_blob")),
    _api("BCryptImportKey", "", "", P(3, "algorithm", "cng_blob")),
    # --- CNG key storage: ncrypt.dll
    _api("NCryptCreatePersistedKey", "", "keygen", P(3, "algorithm", "cng_algorithm"),
         P(3, "curve", "cng_curve")),
    _api("NCryptSetProperty", "", "config", P(3, "key_size", "mem_u32", "bits"),
         variant="Length", when=((2, "NCRYPT_LENGTH_PROPERTY"),)),
    _api("NCryptSetProperty", "", "config", P(3, "mode", "cng_chaining_mode"),
         variant="ChainingMode", when=((2, "NCRYPT_CHAINING_MODE_PROPERTY"),)),
    _api("NCryptSetProperty", "", "config", P(3, "curve", "cng_curve_name"),
         variant="ECCCurveName", when=((2, "NCRYPT_ECC_CURVE_NAME_PROPERTY"),)),
    _api("NCryptImportKey", "", "", P(3, "algorithm", "cng_blob")),
    # --- CryptoAPI: advapi32.dll
    _api("CryptGenKey", "", "keygen", P(2, "algorithm", "capi_alg_id"),
         P(3, "key_size", "capi_key_bits", "bits")),
    _api("CryptDeriveKey", "", "derive", P(2, "algorithm", "capi_alg_id"),
         P(4, "key_size", "capi_key_bits", "bits")),
    _api("CryptCreateHash", "", "digest", P(2, "algorithm", "capi_alg_id")),
    _api("CryptSetKeyParam", "", "config", P(3, "mode", "capi_mode_ptr"),
         variant="KP_MODE", when=((2, "KP_MODE"),)),
    _api("CryptSetKeyParam", "", "config", P(3, "key_size", "mem_u32", "bits"),
         variant="KP_KEYLEN", when=((2, "KP_KEYLEN"),)),
    _api("CryptSetKeyParam", "", "config", P(3, "key_size", "mem_u32", "bits"),
         variant="KP_EFFECTIVE_KEYLEN", when=((2, "KP_EFFECTIVE_KEYLEN"),)),
    _api("CryptSetHashParam", "HMAC", "mac", P(3, "hash_algorithm", "capi_alg_id_ptr"),
         variant="HP_HMAC_INFO", when=((2, "HP_HMAC_INFO"),)),
    # --- Schannel: the protocols an SCHANNEL_CRED enables, for the TLS packages only
    # Other packages (Kerberos, NTLM, Negotiate) carry no cryptographic parameter: read, not a gap.
    _api("AcquireCredentialsHandleW"),
    _api("AcquireCredentialsHandleA"),
    *(
        _api(f"AcquireCredentialsHandle{cs}", "TLS", "config",
             P(5, "tls_versions", "schannel_protocols"),
             variant=package.removesuffix(f"_{cs}"), when=((2, package),))
        for cs in ("W", "A")
        for package in (f"UNISP_NAME_{cs}", f"SCHANNEL_NAME_{cs}", f"DEFAULT_TLS_SSP_NAME_{cs}")
    ),
)  # fmt: skip


_WIDE_INT = re.compile(r"\b(ULONGLONG|ULONG64|DWORD64|UINT64|LONGLONG|__int64)\b")


def first_wide_parameter(signature: str) -> int:
    """The 1-based position of the first 64-bit integer parameter, 0 if none. In 32-bit
    stdcall code Ghidra 12.2 places such a parameter 8-aligned on the stack, which the
    convention does not, so it and every parameter after it are misplaced (dossier 0021)."""
    for position, text in enumerate(_c._split_args(signature), start=1):
        if _WIDE_INT.search(text):
            return position
    return 0


def param_rules(header: Any, numbers: dict[str, int], text: dict[str, str]) -> list[RuleDict]:
    rules = []
    for api in APIS:
        count = header.functions.get(api.name)
        if count is None:
            raise SystemExit(f"{api.name} is not declared in the vendored headers")
        reads = [p.arg for p in api.params] + [a for a, _ in api.when]
        if max(reads, default=0) > count:
            raise SystemExit(f"{api.name} has {count} params; a rule reads {max(reads)}")
        when: list[dict[str, object]] = []
        for arg, constant in api.when:
            if constant in numbers:
                when.append({"arg": arg, "int": numbers[constant]})
            elif constant in text:
                when.append({"arg": arg, "str": text[constant]})
            else:
                raise SystemExit(f"{api.name}: {constant} is not in the headers")
        rule_id = f"win.{api.name}" + (f".{api.variant}" if api.variant else "")
        wide = first_wide_parameter(header.signatures[api.name])
        early = [p for p in api.params if p.arg < wide]
        if wide and max(reads, default=0) >= wide:
            # 64-bit code: every parameter; 32-bit code: only those before the 64-bit one.
            rules.append(_rule(f"{rule_id}.x64", api, count, when, api.params, 8))
            if early and all(arg < wide for arg, _ in api.when):
                rules.append(_rule(f"{rule_id}.x86", api, count, when, tuple(early), 4))
            continue
        rules.append(_rule(rule_id, api, count, when, api.params, 0))
    return rules


def _rule(
    rule_id: str,
    api: Api,
    count: int,
    when: list[dict[str, object]],
    params: tuple[P, ...],
    pointer_size: int,
) -> RuleDict:
    rule: RuleDict = {"id": rule_id, "symbols": [api.name]}
    if api.algorithm:
        rule["algorithm"] = api.algorithm
    if api.operation:
        rule["operation"] = api.operation
    if when:
        rule["when"] = when
    if pointer_size:
        rule["pointer_size"] = pointer_size
    rule["note"] = f"{api.name}: {count} arguments (mingw-w64 headers)"
    rule["param"] = [
        {"arg": p.arg, "field": p.field, "decode": p.decode} | ({"unit": p.unit} if p.unit else {})
        for p in params
    ]
    return rule


def kb_apis(kb: Path) -> tuple[list[str], list[str]]:
    every: list[str] = []
    decisions: list[str] = []
    for library in ("windows_cng", "windows_cryptoapi", "windows_schannel"):
        path = kb / "C" / "crypto_api_spec" / f"{library}_crypto_api_spec.csv"
        with open(path, encoding="utf-8") as f:
            for row in csv.DictReader(f):
                name = row["function_name"]
                if name and name not in every:
                    every.append(name)
                    if row["role"] == "decision_point":
                        decisions.append(name)
    return every, decisions


def layout(schannel: str, pointer: int) -> dict[str, int]:
    return struct_layout(schannel, "SCHANNEL_CRED", pointer)


def build() -> tuple[str, str]:
    base = _c._latest("mingw-w64-crypto-headers")
    header = _c.read_headers(base, "mingw-w64")
    numbers = _c.constants(header)
    text = merged_strings(header)
    algorithms, curves, modes, blobs = cng_tables(text)
    schannel = (base / "schannel.h").read_text(encoding="utf-8")
    every, decisions = kb_apis(_c._latest("qs-knowledge-base"))
    tables: dict[str, tuple[str, Table, str]] = {
        "CNG_ALGORITHMS": ("str, str", algorithms, "CNG algorithm identifier -> algorithm."),
        "CNG_CURVES": ("str, str", curves, "CNG identifier that fixes a curve -> curve."),
        "CNG_CHAINING_MODES": ("str, str", modes, "BCRYPT_CHAIN_MODE_* value -> mode."),
        "CNG_CURVE_NAMES": ("str, str", named_curves(text), "BCRYPT_ECC_CURVE_* name -> curve."),
        "CNG_BLOBS": ("str, str", blobs, "Key-blob type -> the algorithm of the key it holds."),
        "ALG_IDS": ("int, str", alg_ids(numbers), "CryptoAPI ALG_ID (CALG_*) -> algorithm."),
        "CAPI_MODES": ("int, str", capi_modes(numbers), "CRYPT_MODE_* -> mode."),
        "SCHANNEL_PROTOCOLS": ("int, str", protocols(numbers), "SP_PROT_* bit -> protocol."),
        "SCHANNEL_CRED_PROTOCOLS_AT": (
            "int, int",
            {p: layout(schannel, p)["grbitEnabledProtocols"] for p in (4, 8)},
            "Offset of SCHANNEL_CRED.grbitEnabledProtocols by pointer size (natural alignment).",
        ),
        "SCHANNEL_CRED_VERSION": (
            "str, int",
            {k: numbers[f"{k}_VERSION"] for k in ("SCHANNEL_CRED", "SCH_CREDENTIALS")},
            "dwVersion of each credential structure.",
        ),
    }  # fmt: skip
    lines = [
        '"""Windows numbers and strings for the C parameter decoders -- GENERATED, do not edit.',
        "",
        "From vendor/mingw-w64-crypto-headers (public domain) and vendor/qs-knowledge-base by",
        '`scripts/generate_win_param_rules.py` (dossier 0021)."""',
        "",
        "from __future__ import annotations",
        "",
    ]
    for name, (kind, table, comment) in tables.items():
        lines.extend(_c._dict(name, kind, table, comment))
    lines += _c._frozenset(
        "WINDOWS_API", every, "Every Windows crypto API the knowledge base lists (any role)."
    )
    lines += _c._frozenset(
        "WINDOWS_DECISIONS", decisions, "The decision points: unread ones are unclassified."
    )
    header_text = [
        "# GENERATED by scripts/generate_win_param_rules.py from vendor/mingw-w64-crypto-headers",
        "# (dossier 0021). Do not edit: override in c_rules.toml. `arg` counts the function's own",
        "# C parameters from 1; `when` values are the headers' constants and strings.",
        "",
    ]
    rules = _c.render_rules(param_rules(header, numbers, text)).split("\n")
    rules = [r.replace('origin = "openssl-headers"', 'origin = "mingw-w64-headers"') for r in rules]
    body = "\n".join(
        header_text + [r for r in rules if not r.startswith("#") or r.startswith("##")]
    )
    return "\n".join(lines), body.replace("\n\n\n", "\n\n")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the outputs are stale")
    args = parser.parse_args(argv)
    constants_text, rules_text = build()
    outputs = ((CONSTANTS_OUT, constants_text), (RULES_OUT, rules_text))
    stale = [p for p, t in outputs if not p.is_file() or p.read_text(encoding="utf-8") != t]
    if args.check:
        for path in stale:
            print(f"stale: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0
    for path, text in outputs:
        path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {CONSTANTS_OUT.name}, {RULES_OUT.name} ({rules_text.count('[[rule]]')} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
