"""E7: real vendor binaries, scored against the vendor's own self-listing (never a detector).

Listing commands are run from the same installation as the binary and saved verbatim in listings/.
Both sides are resolved with the benchmark vocabulary (crypto-bench/scorer/vocabulary.py); a listing
entry with several aliases counts once.  Recall is |listed ∩ reported| / |listed and resolvable|.
"Reported, not listed" is printed for inspection; it is not a false-positive count, because a
self-listing names what the product exposes, not everything its file contains.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "crypto-bench"))
from adapters import all_adapters          # noqa: E402
from scorer.vocabulary import Vocabulary   # noqa: E402

GIT = Path(r"C:\Program Files\Git")
OPENSSL = GIT / "mingw64/bin/openssl.exe"
CASES = [
    # (label, binary, listing kind, listing executable)
    ("Git for Windows libcrypto (OpenSSL 3.2.2)", GIT / "mingw64/bin/libcrypto-3-x64.dll", "openssl", OPENSSL),
    ("Node.js node.exe (static OpenSSL 3.0.15)", Path(r"C:\Program Files\nodejs\node.exe"), "node", Path(r"C:\Program Files\nodejs\node.exe")),
    ("Git for Windows ssh.exe (OpenSSH 9.8p1)", GIT / "usr/bin/ssh.exe", "ssh", GIT / "usr/bin/ssh.exe"),
    ("Windows OpenSSH ssh.exe (9.5p2, LibreSSL)", Path(r"C:\Windows\System32\OpenSSH\ssh.exe"), "ssh", Path(r"C:\Windows\System32\OpenSSH\ssh.exe")),
    ("PuTTY putty.exe", Path(r"C:\Program Files\PuTTY\putty.exe"), None, None),
    ("Docker CLI docker.exe (Go)", Path(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"), None, None),
]
OPENSSL_LISTS = ["-cipher-algorithms", "-digest-algorithms", "-mac-algorithms", "-kdf-algorithms", "-public-key-algorithms",
                 "-signature-algorithms", "-kem-algorithms", "-key-exchange-algorithms"]


def listing(kind: str, exe: Path, out: Path) -> list[list[str]]:
    """Each entry is a list of aliases for one listed algorithm."""
    entries: list[list[str]] = []
    text = []
    if kind == "openssl":
        for flag in OPENSSL_LISTS:
            t = subprocess.run([str(exe), "list", flag], capture_output=True, text=True).stdout
            text.append(f"## openssl list {flag}\n{t}")
            for line in t.splitlines():
                line = line.strip()
                if not line or line.endswith(":") or line.startswith("Legacy") or line.startswith("Provided"):
                    continue
                line = re.sub(r"@\s*\S+$", "", line).strip()
                m = re.match(r"\{(.*)\}", line)
                names = [x.strip() for x in (m.group(1) if m else line.split("=>")[0]).split(",")]
                names = [n for n in names if n and not re.match(r"^[0-9.]+$", n)]
                if names:
                    entries.append(names)
        t = subprocess.run([str(exe), "ecparam", "-list_curves"], capture_output=True, text=True).stdout
        text.append(f"## openssl ecparam -list_curves\n{t}")
        entries += [[ln.split(":")[0].strip()] for ln in t.splitlines() if ":" in ln]
    elif kind == "node":
        js = "const c=require('crypto');console.log(JSON.stringify({ciphers:c.getCiphers(),hashes:c.getHashes(),curves:c.getCurves()}))"
        t = subprocess.run([str(exe), "-e", js], capture_output=True, text=True).stdout
        text.append(t)
        d = json.loads(t)
        entries = [[n] for v in d.values() for n in v]
    elif kind == "ssh":
        for q in ("cipher", "mac", "kex", "key", "sig"):
            t = subprocess.run([str(exe), "-Q", q], capture_output=True, text=True).stdout
            text.append(f"## ssh -Q {q}\n{t}")
            entries += [[ln.strip()] for ln in t.splitlines() if ln.strip()]
    out.write_text("\n".join(text), encoding="utf-8")
    return entries


def main() -> int:
    vocab = Vocabulary()
    (HERE / "listings").mkdir(exist_ok=True)
    (HERE / "raw").mkdir(exist_ok=True)
    tools = [a for a in all_adapters() if a.name in ("cbom-scan", "yara-findcrypt", "signsrch")]
    rows = []
    for label, binary, kind, exe in CASES:
        slug = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")[:40]
        row = {"case": label, "binary": str(binary), "size": binary.stat().st_size, "tools": {}}
        listed_fam, listed_alg, unresolved = set(), set(), []
        if kind:
            for aliases in listing(kind, exe, HERE / "listings" / f"{slug}.txt"):
                cs = next((vocab.resolve(n) for n in aliases if vocab.resolve(n)), [])
                if not cs:
                    unresolved.append(aliases[0])
                for c in cs:
                    listed_fam.add(c.family); listed_alg.add(c.algorithm)
            row.update(listed_entries_unresolved=len(unresolved), listed_families=sorted(listed_fam), listed_algorithms=sorted(listed_alg))
        for ad in tools:
            ok, why = ad.available()
            if not ok:
                row["tools"][ad.name] = {"status": f"unavailable: {why}"}
                continue
            wd = HERE / "raw" / slug / ad.name
            wd.mkdir(parents=True, exist_ok=True)
            raw = ad.run(binary, wd, timeout_s=600)
            (wd / "raw.json").write_text(json.dumps(raw.to_json()), encoding="utf-8")
            if not raw.ok:
                row["tools"][ad.name] = {"status": "error" if not raw.timeout else "timeout", "duration_s": raw.duration_s}
                continue
            outp = ad.normalise(raw, vocab)
            fam, alg = set(), set()
            for f in outp.findings:
                for c in vocab.resolve(f.name, f.params or {}):
                    fam.add(c.family); alg.add(c.algorithm)
            t = {"status": "ok", "duration_s": raw.duration_s, "reported_families": len(fam), "reported_algorithms": len(alg)}
            if kind:
                t.update(fam_recall=len(fam & listed_fam) / len(listed_fam) if listed_fam else None,
                         alg_recall=len(alg & listed_alg) / len(listed_alg) if listed_alg else None,
                         fam_hit=len(fam & listed_fam), alg_hit=len(alg & listed_alg),
                         reported_not_listed=sorted(alg - listed_alg))
            else:
                t["algorithms"] = sorted(alg)
            row["tools"][ad.name] = t
        rows.append(row)
        print(label, {k: {kk: vv for kk, vv in v.items() if kk not in ("reported_not_listed", "algorithms")} for k, v in row["tools"].items()},
              "listed fam/alg:", len(listed_fam), len(listed_alg), flush=True)
    (HERE / "case_study.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
