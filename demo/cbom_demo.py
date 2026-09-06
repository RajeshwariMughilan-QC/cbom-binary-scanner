"""Presentation demo driver for the CBOM binary scanner.

Not part of the shipped package — a thin console front-end over the public
`cbom_binary_scanner.scan()` / `emit_cbom()` API, used to show the scanner's
output in a terminal (demos, screenshots, walkthroughs).

    python demo/cbom_demo.py scan     corpus/build/openssl/gcc-O2/libcrypto.a
    python demo/cbom_demo.py risk     corpus/build/openssl/gcc-O2/libcrypto.a
    python demo/cbom_demo.py cbom     corpus/build/openssl/gcc-O2/libcrypto.a
    python demo/cbom_demo.py evidence corpus/build/openssl/gcc-O2/libcrypto.a
    python demo/cbom_demo.py matrix
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import cbom_binary_scanner as cbs
from cbom_binary_scanner._internal.cbom.pqc_classifier import classify
from cbom_binary_scanner._internal.evidence import hypothesis_name

if os.name == "nt":  # enable ANSI escape processing on the Windows console
    os.system("")  # noqa: S605,S607

R = "\033[0m"
B = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[96m"
BLUE = "\033[94m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAG = "\033[95m"
GREY = "\033[90m"
W = 96


def rule(char: str = "-", color: str = GREY) -> str:
    return f"{color}{char * W}{R}"


def banner(subtitle: str) -> None:
    print()
    print(f"{CYAN}{B}+{'-' * (W - 2)}+{R}")
    title = "CBOM BINARY SCANNER  -  v" + cbs.__version__
    print(f"{CYAN}{B}|{R} {B}{title.ljust(W - 4)}{R} {CYAN}{B}|{R}")
    print(f"{CYAN}{B}|{R} {DIM}{subtitle.ljust(W - 4)}{R} {CYAN}{B}|{R}")
    print(f"{CYAN}{B}+{'-' * (W - 2)}+{R}")


def section(label: str) -> None:
    print()
    print(f"{B}{BLUE}>> {label}{R}")
    print(rule())


def kv(key: str, value: str, color: str = "") -> None:
    print(f"  {DIM}{key.ljust(30)}{R} {color}{value}{R}")


CONF_COLOR = {"high": GREEN, "medium": YELLOW, "low": RED, "none": GREY}


@dataclass
class Risk:
    label: str
    color: str


BROKEN = Risk("QUANTUM-BROKEN", RED)
WEAK = Risk("CLASSICALLY-WEAK", YELLOW)
PQC = Risk("PQC-READY", GREEN)
GROVER = Risk("GROVER-WEAKENED", CYAN)
UNKNOWN = Risk("UNCLASSIFIED", GREY)

_PQC_FAMILIES = ("ML-KEM", "ML-DSA", "SLH-DSA", "FALCON", "XMSS", "LMS")


def risk_of(name: str) -> tuple[Risk, str]:
    """Buckets an algorithm name into a quantum-risk class using the
    scanner's own registry classification -- no independent judgement here."""
    c = classify(name)
    family = (c.algorithm_family or name).upper()
    if any(f in family for f in _PQC_FAMILIES):
        return PQC, c.migration_replacement or "-"
    repl = c.migration_replacement
    if repl and any(f in repl.upper() for f in _PQC_FAMILIES):
        return BROKEN, repl
    if repl:
        return WEAK, repl
    if c.primitive in {"block-cipher", "ae", "hash", "mac", "stream-cipher"}:
        return GROVER, "-"
    return UNKNOWN, "-"


def run_scan(path: Path) -> tuple[cbs.ScanResult, float]:
    logger = logging.getLogger("cbom.demo")
    started = time.perf_counter()
    result = cbs.scan(path, logger=logger, temp_dir_factory=tempfile.TemporaryDirectory)
    return result, (time.perf_counter() - started) * 1000


def print_summary(path: Path, result: cbs.ScanResult, elapsed_ms: float) -> None:
    section("SCAN SUMMARY")
    size_kb = path.stat().st_size / 1024
    kv("Artifact", str(path), B)
    kv("Size on disk", f"{size_kb:,.1f} KiB")
    kv("Files scanned", str(result.files_scanned), B + GREEN)
    kv("Files skipped", str(len(result.files_skipped)))
    kv("Raw evidence records", str(len(result.evidence)), B + GREEN)
    kv("Correlated crypto assets", str(len(result.assets)), B + GREEN)
    kv("Coverage flags raised", str(len(result.coverage)))
    kv("Wall-clock", f"{elapsed_ms:,.1f} ms", B + MAG)
    tiers = Counter(e.producer_tier.value for e in result.evidence)
    if not tiers:
        return
    print()
    print(f"  {DIM}Evidence by producer tier{R}")
    widest = max(len(t) for t in tiers)
    top = max(tiers.values())
    for tier, count in tiers.most_common():
        bar = "#" * max(1, round(count / top * 40))
        print(f"    {tier.ljust(widest)}  {BLUE}{bar}{R} {B}{count}{R}")


def print_inventory(result: cbs.ScanResult, limit: int = 30) -> None:
    section(f"CRYPTOGRAPHIC ASSET INVENTORY  ({len(result.assets)} assets)")
    hdr = f"  {'#':<4}{'ALGORITHM':<22}{'KIND':<14}{'PRIMITIVE':<16}{'CONF':<9}PRODUCER TIER"
    print(f"{B}{hdr}{R}")
    print(rule("."))
    for i, asset in enumerate(result.assets[:limit], 1):
        name = hypothesis_name(asset.hypothesis)
        c = classify(name)
        conf = asset.confidence.value
        tiers = ",".join(t.value for t in asset.producer_tiers)
        risk, _ = risk_of(name)
        print(
            f"  {DIM}{str(i).ljust(4)}{R}{risk.color}{B}{name[:21].ljust(22)}{R}"
            f"{str(asset.hypothesis.to_dict()['kind'])[:13].ljust(14)}"
            f"{(c.primitive or '-')[:15].ljust(16)}"
            f"{CONF_COLOR.get(conf, '')}{conf.ljust(9)}{R}"
            f"{DIM}{tiers[:32]}{R}"
        )
    if len(result.assets) > limit:
        print(f"  {DIM}... {len(result.assets) - limit} more{R}")


def print_risk(result: cbs.ScanResult) -> None:
    section("POST-QUANTUM RISK ASSESSMENT")
    buckets: dict[str, list[tuple[str, str]]] = {}
    for asset in result.assets:
        name = hypothesis_name(asset.hypothesis)
        risk, repl = risk_of(name)
        buckets.setdefault(risk.label, []).append((name, repl))

    total = len(result.assets) or 1
    for risk in (BROKEN, WEAK, GROVER, PQC, UNKNOWN):
        rows = buckets.get(risk.label, [])
        pct = len(rows) / total * 100
        bar = "#" * round(pct / 100 * 34)
        print(
            f"  {risk.color}{B}{risk.label.ljust(18)}{R}"
            f"{risk.color}{bar.ljust(34)}{R} {B}{len(rows):>3}{R} {DIM}({pct:4.1f}%){R}"
        )

    print()
    print(f"{B}  MIGRATION TARGETS{R}")
    print(rule("."))
    flagged = [(n, r) for k in (BROKEN.label, WEAK.label) for n, r in buckets.get(k, [])]
    if not flagged:
        print(f"  {GREEN}No quantum-broken or classically-weak algorithm detected.{R}")
    seen: set[str] = set()
    for name, repl in flagged:
        if name in seen:
            continue
        seen.add(name)
        risk, _ = risk_of(name)
        c = classify(name)
        hndl = f" {RED}{B}[HARVEST-NOW-DECRYPT-LATER]{R}" if c.harvest_now_decrypt_later else ""
        print(f"  {risk.color}{B}{name.ljust(20)}{R}{DIM}->{R} {GREEN}{repl}{R}{hndl}")
    hndl_count = sum(
        1
        for a in result.assets
        if classify(hypothesis_name(a.hypothesis)).harvest_now_decrypt_later
    )
    print()
    kv("Harvest-now-decrypt-later assets", str(hndl_count), RED + B if hndl_count else GREEN)


def print_coverage(result: cbs.ScanResult, limit: int = 12) -> None:
    section("ANALYSIS COVERAGE  (declared limits, never silent gaps)")
    flags = Counter(c.flag.value for c in result.coverage)
    for flag, count in flags.most_common(limit):
        print(f"  {YELLOW}[!]{R} {flag.ljust(34)} {B}{count}{R}")
    details = [c.detail for c in result.coverage if c.detail][:14]
    if details:
        print()
        print(f"  {DIM}Linked crypto symbols observed (sample){R}")
        for d in details:
            print(f"    {DIM}-{R} {MAG}{d}{R}")


def print_evidence(result: cbs.ScanResult, limit: int = 30) -> None:
    section(f"RAW EVIDENCE RECORDS  ({len(result.evidence)} total, first {limit})")
    hdr = f"  {'ID':<10}{'ALGORITHM':<20}{'MODULE':<8}{'CONF':<8}DETECTION METHOD"
    print(f"{B}{hdr}{R}")
    print(rule("."))
    for e in result.evidence[:limit]:
        conf = e.confidence.value
        name = hypothesis_name(e.hypothesis)
        print(
            f"  {DIM}{e.evidence_id[:9].ljust(10)}{R}{B}{name[:19].ljust(20)}{R}"
            f"{e.producer_module.ljust(8)}"
            f"{CONF_COLOR.get(conf, '')}{conf.ljust(8)}{R}"
            f"{CYAN}{(e.detection_method or e.operation or '-')[:44]}{R}"
        )


def print_cbom(result: cbs.ScanResult, out_dir: Path) -> None:
    section("CBOM EMISSION  -  CycloneDX 1.6 + 1.7 + internal IR")
    out = cbs.emit_cbom(result)
    out_dir.mkdir(parents=True, exist_ok=True)
    for label, doc in (
        ("cbom.cyclonedx-1.6.json", out.cyclonedx_1_6),
        ("cbom.cyclonedx-1.7.json", out.cyclonedx_1_7),
        ("cbom.internal.json", out.internal),
    ):
        target = out_dir / label
        target.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        kv(label, f"{target}  ({target.stat().st_size / 1024:,.1f} KiB)", GREEN)

    components = out.cyclonedx_1_7.get("components", [])
    assert isinstance(components, list)
    kv("Components emitted", str(len(components)), B)
    print()
    print(f"  {DIM}CycloneDX 1.7 excerpt{R}")
    print(rule("."))
    head = {k: v for k, v in out.cyclonedx_1_7.items() if k != "components"}
    head["components"] = components[:2]
    for line in json.dumps(head, indent=2).splitlines()[:44]:
        print(f"  {GREEN}{line}{R}")
    print(f"  {DIM}...{R}")


CORPUS_TARGETS = [
    ("OpenSSL", "corpus/build/openssl/gcc-O2/libcrypto.a"),
    ("BoringSSL", "corpus/build/boringssl/gcc-O2/libcrypto.a"),
    ("libsodium", "corpus/build/libsodium/gcc-O2/libsodium.a"),
    ("wolfSSL", "corpus/build/wolfssl/gcc-O2/libwolfssl.a"),
    ("mbedTLS", "corpus/build/mbedtls/gcc-O2/libmbedcrypto.a"),
    ("GnuTLS (ELF)", "corpus/build/gnutls/system-package/libgnutls.so.30.42.0"),
    ("NSS (ELF)", "corpus/build/nss/system-package/libnss3.so"),
    ("Botan (ELF)", "corpus/build/botan/system-package/libbotan-2.so.19.19.5"),
    ("LibTomCrypt", "corpus/build/libtomcrypt/system-package/libtomcrypt.so.1.0.1"),
    ("Kotlin/JVM jar", "corpus/build/kotlin/crypto-usage-fixture.jar"),
]


def print_matrix() -> None:
    banner("Cross-library detection matrix - real compiled corpus (gcc -O2)")
    section("MULTI-ARTIFACT SCAN")
    hdr = (
        f"  {'LIBRARY':<14}{'FILES':>6}{'EVIDENCE':>10}{'ASSETS':>8}"
        f"{'BROKEN':>8}{'WEAK':>7}{'MS':>9}   TOP ALGORITHMS"
    )
    print(f"{B}{hdr}{R}")
    print(rule("."))
    totals: Counter[str] = Counter()
    for label, rel in CORPUS_TARGETS:
        path = Path(rel)
        if not path.exists():
            print(f"  {label.ljust(14)}{DIM}not built - skipped{R}")
            continue
        result, ms = run_scan(path)
        names = [hypothesis_name(a.hypothesis) for a in result.assets]
        broken = sum(1 for n in names if risk_of(n)[0] is BROKEN)
        weak = sum(1 for n in names if risk_of(n)[0] is WEAK)
        top = ", ".join(n for n, _ in Counter(names).most_common(4))
        totals["files"] += result.files_scanned
        totals["evidence"] += len(result.evidence)
        totals["assets"] += len(result.assets)
        totals["broken"] += broken
        totals["weak"] += weak
        totals["ms"] += int(ms)
        bcol = RED + B if broken else GREEN
        print(
            f"  {B}{label.ljust(14)}{R}{result.files_scanned:>6}{len(result.evidence):>10}"
            f"{len(result.assets):>8}{bcol}{broken:>8}{R}{YELLOW}{weak:>7}{R}"
            f"{MAG}{ms:>9,.0f}{R}   {DIM}{top[:34]}{R}"
        )
    print(rule("."))
    print(
        f"  {B}{'TOTAL'.ljust(14)}{totals['files']:>6}{totals['evidence']:>10}"
        f"{totals['assets']:>8}{RED}{totals['broken']:>8}{R}{YELLOW}{totals['weak']:>7}{R}"
        f"{MAG}{totals['ms']:>9,}{R}"
    )
    print()


def main() -> int:
    parser = argparse.ArgumentParser(prog="cbom_demo", description="CBOM scanner demo driver")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "risk", "evidence", "cbom"):
        p = sub.add_parser(name)
        p.add_argument("path", type=Path)
        if name == "cbom":
            p.add_argument("--out", type=Path, default=Path("demo/out"))
    sub.add_parser("matrix")

    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR, format="%(levelname)s %(message)s")

    if args.cmd == "matrix":
        print_matrix()
        return 0

    path: Path = args.path
    if not path.exists():
        print(f"{RED}No such artifact: {path}{R}")
        return 2

    banner(f"Static crypto discovery - {path.name}")
    result, ms = run_scan(path)

    if args.cmd == "scan":
        print_summary(path, result, ms)
        print_inventory(result)
        print_coverage(result)
    elif args.cmd == "risk":
        print_summary(path, result, ms)
        print_risk(result)
    elif args.cmd == "evidence":
        print_evidence(result)
        print_coverage(result)
    elif args.cmd == "cbom":
        print_summary(path, result, ms)
        print_cbom(result, args.out)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
