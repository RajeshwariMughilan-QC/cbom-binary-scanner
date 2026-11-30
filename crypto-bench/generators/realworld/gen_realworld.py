"""Layer 7: real Debian packages with answer keys from the binaries themselves (GAPS.md, DECISIONS D27).

    python generators/realworld/gen_realworld.py

Inputs: the 216 packages of realworld/corpus.json (Debian 13.7 trixie, snapshot.debian.org 20261001T000000Z), copied
byte-for-byte from realworld/debs/ to inputs/realworld/<stratum>/.  Before this step run, in order:
    python realworld/fetch_corpus.py; bash realworld/extract.sh            (the packages, unpacked)
    python realworld/l7/fetch_dbgsym.py                                     (Debian debug symbols, same versions)
    wsl: python3 realworld/l7/collect_evidence.py                           (method 2 evidence per file)
    docker run debian:trixie ... realworld/l7/selfreport.sh                 (method 1 output, see selfreport.sh)

How each answer key is made (key_source in the derivation):
  method 2  symbols of the shipped files: names a file imports or exports (its dynamic symbol table), the full symbol
            table and compiled source-file names of the matching Debian debug file (same build-id), Go function names
            from the pclntab, object-file symbols of static archives, and module / call forms in shipped scripts.
            Each name is mapped to algorithms by realworld/l7/rules.py.  An algorithm becomes an expected finding when
            any name in the package states it: usage `called` (must_find) when the program imports or calls it,
            `present` (should_find) when its code is in the package.
  method 1  the program's own report (`openssl list`, `ssh -Q`, `sshd -T`, `gpg --version`, `gnutls-cli --list`,
            `nettle-hash --list`, `hashlib.algorithms_available`, `cryptsetup --help`), run on exactly these
            versions.  It confirms findings; an algorithm it lists that no name in the package's own files states
            is provided by a linked library and goes to also_present (neither hit nor false positive).
  doc       packages with neither (no ELF / archive / script content that names anything): the Debian package
            description is the source; such a package expects no cryptography.
Families that a name cannot settle (transport protocols, file formats, random sources) and SipHash (hash tables) are
also_present.  Scoring for this layer is meant at the family level (level 1).
"""
import json
import lzma
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "realworld" / "l7"))
from core import ROOT, VOCAB, Emitter, F  # noqa: E402
import rules  # noqa: E402

RW = ROOT / "realworld"
L7 = RW / "l7"
SELF = {   # package -> method-1 report files (realworld/l7/selfreport/)
    "libssl3t64": ["openssl.txt"], "openssl": ["openssl.txt"], "openssl-provider-legacy": ["openssl-provider-legacy.txt"],
    "openssh-client": ["openssh-client.txt"], "openssh-server": ["openssh-server.txt"],
    "gpg": ["gnupg.txt"], "gpgv": ["gnupg.txt"], "gpgsm": ["gnupg.txt"], "libgcrypt20": ["gnupg.txt"],
    "libgnutls30t64": ["gnutls.txt"], "libnettle8t64": ["nettle.txt"], "wget": ["wget-curl.txt"], "libcurl4t64": ["wget-curl.txt"],
    "libpython3.13-minimal": ["python.txt"], "python3-bcrypt": ["python.txt"], "libcryptsetup12": ["cryptsetup.txt"],
    "exim4-daemon-light": ["exim.txt"],
}
# lines of a report that list algorithms (others are prose, versions or suites)
LIST_LINE = re.compile(r"^(Pubkey|Cipher|Hash|Ciphers|MACs|Key Exchange Algorithms|Groups|PK-signatures|PK-algorithms|ciphers|macs|kexalgorithms|"
                       r"hostkeyalgorithms|pubkeyacceptedalgorithms|casignaturealgorithms|hashlib\.algorithms_available|bcrypt\.hashpw)\b|"
                       r"^\s+(\S+)( @ \S+)?$|^\s+\{.*\}|^[a-z0-9@.\-]+$|^\s*(LUKS\d?|plain|loop-AES|TCRYPT|BITLK|Default PBKDF)\b")
NEUTRAL_ALGS = {"SipHash"}
# shared crypto library (NEEDED name prefix) -> the method-1 report that lists what it offers
LINKED_LIB_REPORT = [("libcrypto.so", "openssl.txt"), ("libssl.so", "openssl.txt"), ("libgnutls.so", "gnutls.txt"),
                     ("libnettle.so", "nettle.txt"), ("libgcrypt.so", "gnupg.txt")]
SRC_KIND = {"imports": "imports", "exports": "exports", "symbols": "function / object", "go_funcs": "Go function",
            "source_files": "compiled source file", "code": "script code"}


def descriptions():
    out = {}
    text = lzma.open(RW / "meta" / "Packages.xz", "rt", encoding="utf-8").read()
    for b in text.split("\n\n"):
        m = re.search(r"^Package: (\S+)", b, re.M)
        d = re.search(r"^Description: (.*)", b, re.M)
        if m and d:
            out[m.group(1)] = d.group(1).strip()
    return out


def canon(a):
    cs = VOCAB.resolve(a)
    return cs[0] if cs else None


def selfreport_algs(fname):
    """algorithms a method-1 report lists, with the command that listed them"""
    out, cmd = {}, ""
    vocab_ids = {i.lower(): i for i in VOCAB.list_all_ids()}
    for line in (L7 / "selfreport" / fname).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("$ "):
            cmd = line[2:].strip()
            continue
        if line.startswith("===") or not cmd or not LIST_LINE.search(line):
            continue
        for tok in re.split(r"[\s,:;{}]+", line):
            tok = tok.strip()
            if not tok or tok.startswith("@") or re.fullmatch(r"[\d.]+", tok):
                continue
            algs = list(rules.algorithms_in(tok))
            if tok.lower() in vocab_ids:
                algs.append(vocab_ids[tok.lower()])
            for a in algs:
                out.setdefault(a, f"`{cmd}` lists {tok}")
    return out


def specific_only(algs):
    """drop a family-level item when a more specific algorithm of that family is expected"""
    cs = {a: canon(a) for a in algs}
    keep = []
    for a, c in cs.items():
        if c is None:
            continue
        generic = c.algorithm == c.family or a == c.family
        if generic and any(o != a and oc and oc.family == c.family and oc.algorithm != oc.family for o, oc in cs.items()):
            continue
        keep.append(a)
    return keep


def build_key(pkg, ev, desc):
    hits = defaultdict(lambda: {"called": False, "ex": []})
    sources = set()
    for path, f in ev["files"].items():
        for src in ("imports", "exports", "symbols", "go_funcs", "source_files", "code"):
            for n in f.get(src, []):
                algs = rules.algorithms_in_script(n) if src == "code" else rules.algorithms_in(n)
                for a in algs:
                    h = hits[a]
                    if src in ("imports", "code"):
                        h["called"] = True
                    if len(h["ex"]) < 3:
                        frm = f.get("symbols_from", "") if src == "symbols" else ("debug file " + ev["dbgsym"] if src == "source_files" else "")
                        h["ex"].append(f"{path}: {SRC_KIND[src]} `{n[:90]}`" + (f" ({frm})" if frm else ""))
                    sources.add("debug symbols" if (src in ("symbols", "source_files") and "debug file" in f.get("symbols_from", "")) else
                                "Go pclntab" if src == "go_funcs" else "dynamic symbol table" if src in ("imports", "exports") else
                                "script code" if src == "code" else "symbol table")
    reported = {}
    for fname in SELF.get(pkg, []):
        for a, why in selfreport_algs(fname).items():
            reported.setdefault(a, why)
    findings, also = [], set()
    keep = specific_only([a for a in hits if a not in NEUTRAL_ALGS])
    for a in sorted(keep):
        h = hits[a]
        ev_txt = "method 2: " + "; ".join(h["ex"])
        conf = [w for r, w in reported.items() if canon(r) and canon(a) and canon(r).family == canon(a).family]
        if conf:
            ev_txt += "; method 1: " + conf[0]
        fd = F(a, "called" if h["called"] else "present", ev_txt, "native-api" if h["called"] else "native-symbols")
        fd["importance"] = "must_find" if h["called"] else "should_find"
        findings.append(fd)
    fams = {canon(a).family for a in keep if canon(a)}
    for a in reported:
        c = canon(a)
        if c and c.family not in fams:
            also.add(c.id)
    # a program that links a crypto library can pick any algorithm the library offers through its generic API
    # (EVP_get_cipherbyname, gcry_md_open(GCRY_MD_SHA1), gnutls priority strings): those are neither hit nor false positive
    needed = {n for f in ev["files"].values() for n in f.get("needed", [])}
    linked = sorted({fname for lib, fname in LINKED_LIB_REPORT if any(n.startswith(lib) for n in needed)})
    for fname in linked:
        for a in selfreport_algs(fname):
            c = canon(a)
            if c and c.family not in fams:
                also.add(c.id)
    also |= {a for a in hits if a in NEUTRAL_ALGS}
    also |= {i for i in VOCAB.list_all_ids() if (canon(i) and canon(i).family in rules.NEUTRAL_FAMILIES)}
    methods = []
    if hits:
        methods.append("method 2 (" + ", ".join(sorted(sources)) + ")")
    if linked:
        methods.append("algorithms the linked " + "/".join(sorted({l for l, fn in LINKED_LIB_REPORT if fn in linked and any(n.startswith(l) for n in needed)}))
                       + " offers through its generic API are also_present (its own listing: " + ", ".join(linked) + ")")
    if reported:
        methods.append("method 1 (" + ", ".join(sorted({w.split('`')[1] for w in reported.values()})) + ")")
    has_content = any(f["kind"] in ("elf", "elf-go", "ar") for f in ev["files"].values())
    if not methods:
        methods.append("method 2 (no name in the package states an algorithm)" if has_content else f"doc (Debian description: \"{desc}\")")
    return findings, sorted(also), methods


def main():
    corpus = json.loads((RW / "corpus.json").read_text(encoding="utf-8"))
    desc = descriptions()
    em = Emitter("realworld")
    n_called = n_present = 0
    for p in corpus["packages"]:
        pkg = p["package"]
        evp = L7 / "evidence" / f"{pkg}.json"
        if not evp.exists():
            print("no evidence for", pkg, "(run realworld/l7/collect_evidence.py in WSL)")
            continue
        ev = json.loads(evp.read_text(encoding="utf-8"))
        deb = RW / "debs" / Path(p["url"]).name
        findings, also, methods = build_key(pkg, ev, desc.get(pkg, ""))
        n_called += sum(f["usage"] == "called" for f in findings)
        n_present += sum(f["usage"] == "present" for f in findings)
        strata = {"A": "depends on a crypto library", "B": "built from Go / Rust", "C": "crypto library", "D": "random package (base rate)"}
        em.emit(f"realworld/{p['stratum']}/{deb.name}", deb, type="realworld", group=f"realworld/{p['source']}",
                categories=["containers", "native-symbols", "native-api", "library-version"], findings=findings, also_present=also,
                negative=False,
                derivation=(f"Debian 13.7 package {pkg} {p['version']} (stratum {p['stratum']}: {strata[p['stratum']]}), unchanged from "
                            f"snapshot.debian.org (sha256 {p['sha256'][:16]}...). Answer key source: " + "; ".join(methods) +
                            ". Built by generators/realworld/gen_realworld.py from realworld/l7/evidence and realworld/l7/selfreport."),
                recipe="generators/realworld/gen_realworld.py (layer 7; evidence: realworld/l7/collect_evidence.py, realworld/l7/selfreport.sh)",
                arch="x86_64", tags=["real-world", "deb", "debian-13", f"stratum-{p['stratum']}"] + (["dbgsym"] if ev.get("dbgsym") else []),
                licences=["Debian main (DFSG free); see the package's copyright file"])
    em.flush()
    print(f"emitted {len(em.ids)} real-world inputs; expected findings: {n_called} called, {n_present} present")


if __name__ == "__main__":
    main()
