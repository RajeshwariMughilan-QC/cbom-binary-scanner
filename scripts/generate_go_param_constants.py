"""Generate `params/go_constants_generated.py` from Go's own crypto and TLS sources.

A Go binary carries numbers, not names: `crypto.SHA256` is 5, `tls.X25519MLKEM768` is 4588,
`tls.VersionTLS13` is 0x0304. These tables turn them back into names, read from the vendored
sources of each Go release (`vendor/go-crypto-api/<date>/<tag>/`), so they follow Go rather than
our memory of it. Each release's default TLS groups are recorded too: a `tls.Config` that sets
no `CurvePreferences` gets them, so "not set" is still an answer.

    python scripts/generate_go_param_constants.py            # regenerate
    python scripts/generate_go_param_constants.py --check    # fail if stale
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VENDOR = REPO_ROOT / "vendor" / "go-crypto-api"
OUTPUT = (
    REPO_ROOT / "src" / "cbom_binary_scanner" / "_internal" / "params" / "go_constants_generated.py"
)

# Go identifier -> the scanner's algorithm spelling.
_HASH_NAMES = {
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "MD5SHA1": "MD5+SHA-1",
    "SHA512_224": "SHA-512/224",
    "SHA512_256": "SHA-512/256",
    "SHA3_224": "SHA3-224",
    "SHA3_256": "SHA3-256",
    "SHA3_384": "SHA3-384",
    "SHA3_512": "SHA3-512",
    "BLAKE2s_256": "BLAKE2s-256",
    "BLAKE2b_256": "BLAKE2b-256",
    "BLAKE2b_384": "BLAKE2b-384",
    "BLAKE2b_512": "BLAKE2b-512",
}
_GROUP_NAMES = {"CurveP256": "P-256", "CurveP384": "P-384", "CurveP521": "P-521"}


def crypto_hashes(source: str) -> dict[int, str]:
    """`MD4 Hash = 1 + iota` then one identifier per line, until `maxHash`."""
    block = re.search(r"MD4\s+Hash = 1 \+ iota(.*?)maxHash", source, re.S)
    if block is None:
        raise SystemExit("crypto.go: the Hash constant block was not found")
    names = ["MD4", *re.findall(r"^\s+(\w+)", block.group(1), re.M)]
    return {i + 1: _HASH_NAMES.get(n, n) for i, n in enumerate(names)}


def tls_groups(source: str) -> dict[int, str]:
    return {
        int(v): _GROUP_NAMES.get(n, n)
        for n, v in re.findall(r"^\s+(\w+)\s+CurveID = (\d+)", source, re.M)
    }


def tls_versions(source: str) -> dict[int, str]:
    out = {}
    for name, value in re.findall(r"^\s+Version(TLS1\d|SSL30)\s+= (0x[0-9a-f]+)", source, re.M):
        out[int(value, 16)] = "SSL 3.0" if name == "SSL30" else f"TLS 1.{int(name[3:]) - 10}"
    return out


def cipher_suites(source: str) -> dict[int, str]:
    return {
        int(v, 16): n
        for n, v in re.findall(r"^\s+(TLS_\w+)\s+uint16 = (0x[0-9a-fA-F]+)", source, re.M)
    }


def default_groups(source: str, groups_by_name: dict[str, str]) -> tuple[list[str], list[str]]:
    """(default, with GODEBUG tlsmlkem=0) from `defaultCurvePreferences`."""
    body = re.search(r"func defaultCurvePreferences\(\) \[\]CurveID \{(.*?)\n\}", source, re.S)
    if body is None:
        raise SystemExit("defaults.go: defaultCurvePreferences was not found")
    lists = [
        [groups_by_name.get(n.strip(), n.strip()) for n in m.split(",") if n.strip()]
        for m in re.findall(r"return \[\]CurveID\{([^}]*)\}", body.group(1))
    ]
    if len(lists) != 2 or 'tlsmlkem.Value() == "0"' not in body.group(1):
        raise SystemExit(
            "defaults.go: defaultCurvePreferences changed shape; update this generator"
        )
    return lists[1], lists[0]


def generate() -> str:
    snapshot = sorted(p for p in VENDOR.iterdir() if p.is_dir())[-1]
    tags = sorted(
        (p.name for p in snapshot.iterdir() if p.is_dir() and p.name.startswith("go1.")),
        key=lambda t: tuple(int(x) for x in t[2:].split(".")),
    )
    newest = snapshot / tags[-1]
    hashes = crypto_hashes((newest / "crypto_crypto.go").read_text(encoding="utf-8"))
    common = (newest / "crypto_tls_common.go").read_text(encoding="utf-8")
    groups = tls_groups(common)
    by_go_name = {
        n: _GROUP_NAMES.get(n, n)
        for n, _ in re.findall(r"^\s+(\w+)\s+CurveID = (\d+)", common, re.M)
    }
    versions = tls_versions(common)
    suites = cipher_suites((newest / "crypto_tls_cipher_suites.go").read_text(encoding="utf-8"))
    defaults = {}
    for tag in tags:
        release = ".".join(tag.split(".")[:2])  # go1.24.6 -> go1.24
        defaults[release] = default_groups(
            (snapshot / tag / "crypto_tls_defaults.go").read_text(encoding="utf-8"), by_go_name
        )

    def table(name: str, doc: str, items: dict[int, str], hexa: bool = False) -> str:
        rows = "".join(
            f"    {f'0x{k:04x}' if hexa else k}: {v!r},\n" for k, v in sorted(items.items())
        )
        return f"# {doc}\n{name}: dict[int, str] = {{\n{rows}}}\n"

    default_rows = "".join(
        f"    {rel!r}: ({tuple(d)!r}, {tuple(g)!r}),\n" for rel, (d, g) in defaults.items()
    )
    return (
        '"""Go crypto and TLS constants -- GENERATED, do not edit by hand.\n\n'
        f"Source: vendor/go-crypto-api/{snapshot.name}/ ({', '.join(tags)}; BSD-3-Clause, The Go\n"
        "Authors), regenerated by `scripts/generate_go_param_constants.py`.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        + table("CRYPTO_HASH", f"crypto.Hash, from {tags[-1]}/src/crypto/crypto.go", hashes)
        + "\n"
        + table("TLS_GROUPS", f"tls.CurveID, from {tags[-1]}/src/crypto/tls/common.go", groups)
        + "\n"
        + table(
            "TLS_VERSIONS",
            f"tls.Version*, from {tags[-1]}/src/crypto/tls/common.go",
            versions,
            hexa=True,
        )
        + "\n"
        + table(
            "TLS_CIPHER_SUITES",
            f"from {tags[-1]}/src/crypto/tls/cipher_suites.go",
            suites,
            hexa=True,
        )
        + "\n# Release -> (default groups, groups with GODEBUG tlsmlkem=0), from each release's\n"
        "# crypto/tls/defaults.go: what a tls.Config without CurvePreferences offers.\n"
        "TLS_DEFAULT_GROUPS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {\n"
        + default_rows
        + "}\n"
    )


def ruff_format(source: str) -> str:
    """The repository's formatting, so the committed file is what `ruff format` would leave."""
    try:
        completed = subprocess.run(  # noqa: S603 — fixed argv, no shell, developer tool
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(OUTPUT), "-"],
            input=source.encode("utf-8"),
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return source
    return completed.stdout.decode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true")
    text = ruff_format(generate())
    if parser.parse_args(argv).check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != text:
            print(f"{OUTPUT.relative_to(REPO_ROOT)} is stale", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
