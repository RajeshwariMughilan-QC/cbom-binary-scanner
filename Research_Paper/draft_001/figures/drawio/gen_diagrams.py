"""Generates the draw.io sources for F1-F4 and exports each to PDF (vector) and PNG (for review).
usage: python gen_diagrams.py   (needs the draw.io desktop app)"""
from __future__ import annotations

import subprocess
from pathlib import Path

from dio import AQUA, BLUE, INK, LINE, MUTED, ORANGE, Diagram, lbl

HERE = Path(__file__).resolve().parent
DRAWIO = r"C:\Program Files\draw.io\draw.io.exe"


def legend(d: Diagram, x: int, y: int, items=(("ours", "new in this work"), ("std", "standard technique"), ("data", "data / evidence"), ("aux", "knowledge, reference data"))):
    for k, (kind, text) in enumerate(items):
        d.box(x + k * 170, y, 22, 14, "", kind)
        d.text(x + k * 170 + 28, y - 3, 140, 20, text, size=10)


# ---------------------------------------------------------------- F3 scanner architecture
def f3() -> Diagram:
    d = Diagram("scanner-architecture")
    inp = d.doc(20, 205, 112, 104, lbl("Input artefact", "binary, library, package, container image, APK / JAR, key, certificate, config"), "data")
    ing = d.box(160, 150, 132, 74, lbl("Ingest and expand", "archives, packages, image layers, unpack UPX; keep containment chain"))
    rte = d.box(160, 270, 132, 84, lbl("Route by content", "magic and structure, not extension; routing exceptions (Go, GraalVM, NativeAOT, WASM)"))
    d.edge(inp, ing, exit=(1, 0.3), entry=(0, 0.5))
    d.edge(ing, rte)

    prod = d.panel(318, 38, 372, 420, "Parallel evidence producers (all run on every file)")
    man = d.box(334, 70, 340, 60, lbl("Managed bytecode (JVM, DEX, CIL)", "call-site resolution; object tracking recovers key size, curve, mode, padding; cross-class binding"))
    nat = d.box(334, 142, 340, 146, lbl("Native code (ELF, PE, Mach-O; Go, Rust)", ""), "std", "verticalAlign=top;spacingTop=6;")
    n1 = d.box(345, 180, 100, 98, lbl("Names", "defined symbols, imports, Go symbol table and build info", 10), "ours")
    n2 = d.box(454, 180, 100, 98, lbl("Constant tables", "materialised constants, bignum limbs, DER-encoded OIDs", 10), "ours")
    n3 = d.box(563, 180, 100, 98, lbl("Instruction constants", "distinguishing operand words, scoped per function", 10), "ours")
    art = d.box(334, 300, 340, 60, lbl("Artefacts and configuration", "X.509, keys, keystores; TLS, SSH and OpenSSL configs parsed with each format's own semantics"))
    lib = d.box(334, 372, 340, 60, lbl("Library composition", "library identity and version; the library's own declared capability"), "ours")
    for t, ey in ((man, 0.5), (nat, 0.5), (art, 0.5), (lib, 0.5)):
        d.edge(rte, t, exit=(1, 0.5), entry=(0, ey))

    ev = d.cyl(716, 196, 108, 120, lbl("Evidence records", "one schema: hypothesis (family or algorithm), parameters, lane, location, confidence", 10, 8.5), "data")
    for s in (man, nat, art, lib):
        d.edge(s, ev, exit=(1, 0.5), entry=(0, 0.5), kind="data")

    cpan = d.panel(852, 38, 196, 420, "Correlator")
    steps = ["1  Collapse occurrences", "2  Decompose composites", "3  Link managed and native", "4  Constrain by library capability",
             "5  Contradict disabled algorithms", "6  Refuse to over-specify"]
    ids = []
    for k, s in enumerate(steps):
        ids.append(d.box(864, 72 + k * 62, 152, 44, f"<b style='font-size:10px'>{s}</b>", "ours", "align=left;spacingLeft=8;"))
    for a, b in zip(ids, ids[1:]):
        d.edge(a, b, kind="ours")
    d.edge(ev, ids[0], exit=(1, 0.3), entry=(0, 0.5), kind="data")

    cbom = d.doc(1086, 196, 112, 90, lbl("CBOM", "assets, evidence, confidence, coverage flags"), "ours")
    emit = d.box(1076, 368, 132, 68, lbl("Classify and emit", "quantum-vulnerability class; CycloneDX 1.6 / 1.7"))
    d.edge(ids[-1], emit, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(emit, cbom, kind="ours")

    kb = d.box(318, 488, 730, 58, lbl("Knowledge base and signature compiler",
                                       "detection profiles from algebraic definitions (FIPS, RFCs, standard curves) generate symbol vocabularies, every constant layout "
                                       "(limb width, endianness, Montgomery form), DER OIDs and the library capability map"), "aux")
    d.edge(kb, prod, exit=(0.25, 0), entry=(0.45, 1), kind="aux", label="detection rules")
    d.edge(kb, ids[3], exit=(0.985, 0), entry=(1, 0.5), kind="aux", pts=((1037, 280),), label="")
    d.text(1040, 448, 40, 26, "capability<br>map", size=8.5, align="left")

    led = d.box(1076, 488, 132, 58, lbl("Coverage ledger", "what could not be analysed, and why", 10), "ghost")
    d.edge(rte, led, exit=(0.5, 1), entry=(0.5, 1), kind="dash", pts=((226, 572), (1142, 572)), label="every stage records what it could not analyse")
    d.edge(led, emit, kind="dash", exit=(0.5, 0), entry=(0.5, 1))
    legend(d, 330, 600)
    return d


# ---------------------------------------------------------------- F2 system context
def f2() -> Diagram:
    d = Diagram("system-context")
    d.panel(20, 20, 250, 430, "Where artefacts come from")
    dev = d.person(48, 66, "Software supplier", "user")
    ci = d.box(120, 60, 132, 56, lbl("Build / CI pipeline", "release artefacts"))
    d.edge(dev, ci, exit=(1, 0.5), entry=(0, 0.5))
    reg = d.cyl(40, 150, 212, 70, lbl("Artefact store", "binaries, packages, container images, mobile apps, firmware"), "std")
    d.edge(ci, reg, exit=(0.5, 1), entry=(0.75, 0))
    vend = d.box(40, 250, 212, 56, lbl("Third-party deliveries", "closed-source vendors; no source code available"))
    d.edge(vend, reg, exit=(0.25, 0), entry=(0.25, 1), kind="dash")
    ops = d.person(48, 350, "Security engineer", "administrator")
    cfg = d.box(120, 344, 132, 58, lbl("Hosts and services", "TLS / SSH configs, keys, certificates"))
    d.edge(ops, cfg, exit=(1, 0.5), entry=(0, 0.5))

    d.panel(310, 20, 420, 430, "Cryptographic inventory of compiled software (this work)")
    sc = d.box(334, 66, 372, 120, lbl("Static multi-lane scanner", "reads files at rest; never executes them. Managed bytecode, native names, constant tables, "
                                      "instruction constants, artefacts and configuration, library composition", 12, 9.5), "ours")
    cor = d.box(334, 214, 372, 74, lbl("Evidence correlator", "corroborate, constrain by library capability, refuse to over-specify", 12, 9.5), "ours")
    cov = d.box(334, 318, 176, 64, lbl("Coverage contract", "never reads as no crypto found", 11, 9), "ghost")
    kb = d.box(530, 318, 176, 64, lbl("Knowledge base", "standards-derived detection profiles", 11, 9), "aux")
    d.edge(sc, cor, kind="ours")
    d.edge(kb, cor, exit=(0.5, 0), entry=(0.82, 1), kind="aux", label="profiles")
    d.edge(reg, sc, exit=(1, 0.5), entry=(0, 0.35), label="artefacts", pts=((284, 185), (284, 108)))
    d.edge(cfg, sc, exit=(1, 0.3), entry=(0, 0.75), label="configs, keys", pts=((298, 361), (298, 156)))
    d.text(334, 398, 372, 40, "Output: CycloneDX 1.6 / 1.7 CBOM. Each asset carries its evidence, confidence and the analysis lane that produced it.", size=9.5)

    d.panel(770, 20, 300, 430, "Who consumes the inventory")
    cbom = d.doc(790, 66, 110, 80, lbl("CBOM", "assets, parameters, evidence, coverage"), "ours")
    d.edge(cor, cbom, exit=(1, 0.5), entry=(0, 0.6), kind="ours", pts=((740, 251), (740, 114)))
    inv = d.cyl(930, 66, 120, 80, lbl("Crypto asset inventory", "", 10), "std")
    d.edge(cbom, inv, exit=(1, 0.5), entry=(0, 0.5))
    mig = d.person(800, 200, "Migration lead", "user")
    aud = d.person(900, 200, "Auditor", "user", "#52514e")
    sec = d.person(995, 200, "Product security", "administrator")
    for p, ex in ((mig, 0.2), (aud, 0.5), (sec, 0.8)):
        d.edge(inv, p, exit=(ex, 1), entry=(0.5, 0), kind="dash")
    d.box(790, 300, 260, 130, lbl("Questions the inventory answers", "Which artefacts contain quantum-vulnerable public-key algorithms "
                                  "(RSA, DH, DSA, ECDSA, ECDH)? With which key sizes and curves? Which configurations enable legacy protocols? "
                                  "What could not be analysed, so it must be checked another way?", 11, 9.5), "note")
    d.box(20, 470, 1050, 36, "<span style='font-size:10px;color:#52514e'>Scope: the inventory is the product. It states what each file contains and what could not be analysed; "
          "it does not rank migration priority. Evaluated out of band against a provenance-grounded benchmark.</span>", "note", "verticalAlign=middle;")
    legend(d, 30, 524, (("ours", "new in this work"), ("std", "existing systems"), ("data", "data"), ("aux", "knowledge, reference data")))
    return d


# ---------------------------------------------------------------- F4 benchmark architecture
def f4() -> Diagram:
    d = Diagram("benchmark-architecture")
    mnt = d.person(30, 60, "Benchmark maintainer", "administrator")
    d.panel(110, 20, 330, 400, "1  Generate (input and answer key from one template)")
    srcs = [("Snippet tables", "C / Java / C# / Go / Rust / Python bodies that really call the primitive"),
            ("Pinned library builds", "14 libraries; arch, compiler, -O level, LTO, HW crypto off"),
            ("Library self-listings", "openssl list, gcry_*_algo_name, build-time feature macros"),
            ("Key / cert / config recipes", "the generating command or configuration text is the truth"),
            ("Decoys and adversarial", "lookalike tables, misleading names, XOR / computed constants")]
    sids = [d.box(126, 54 + k * 70, 168, 58, lbl(t, s, 10, 8.5)) for k, (t, s) in enumerate(srcs)]
    gen = d.box(316, 150, 110, 120, lbl("Generator", "writes the artefact and its expected findings together", 11, 9), "ours")
    for s in sids:
        d.edge(s, gen, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(mnt, sids[0], exit=(1, 0.5), entry=(0, 0.3))

    d.panel(470, 20, 250, 400, "2  Freeze")
    inp = d.cyl(486, 54, 218, 64, lbl("Inputs", "6,062 artefacts, 16 types; sha256 manifest", 10, 9), "data")
    gt = d.doc(486, 140, 218, 84, lbl("Answer key", "25,499 findings: family / algorithm / parameters, usage, evidence (file:line), must-not-report, also-present", 10, 8.5), "data")
    spl = d.box(486, 246, 104, 50, lbl("Public 80%", "", 10))
    hold = d.box(600, 246, 104, 50, lbl("Holdout 20%", "blind split", 10, 8.5))
    voc = d.box(486, 318, 218, 84, lbl("Three-level vocabulary", "family, algorithm, parameters; resolves JCA transformations, signature pairs, compounds", 10, 8.5), "aux")
    d.edge(gen, inp, exit=(1, 0.2), entry=(0, 0.5), kind="data")
    d.edge(gen, gt, exit=(1, 0.6), entry=(0, 0.5), kind="data")
    d.edge(gt, spl, exit=(0.24, 1), entry=(0.5, 0))
    d.edge(gt, hold, exit=(0.76, 1), entry=(0.5, 0))

    d.panel(750, 20, 230, 400, "3  Run (tools untouched)")
    ad = d.box(766, 54, 198, 94, lbl("Tool adapters", "available(), run(), normalise(); an unavailable tool is reported, never simulated", 10, 8.5))
    tl = d.box(766, 170, 198, 80, lbl("9 tools", "ours, FindCrypt-YARA, signsrch, CBOMkit-theia, CryptoAnalysis, ssh-audit, sslyze, testssl.sh, Syft", 10, 8.5), "std")
    raw = d.cyl(766, 276, 198, 70, lbl("Raw output, verbatim", "cached by (tool version, input hash)", 10, 8.5), "data")
    d.edge(inp, ad, exit=(1, 0.5), entry=(0, 0.3))
    d.edge(ad, tl)
    d.edge(tl, raw)

    d.panel(1010, 20, 250, 400, "4  Score (claim-scoped)")
    sc1 = d.box(1026, 54, 218, 70, lbl("Scope by claimed category", "a tool is scored only where it claims coverage; errors are not zero findings", 10, 8.5), "ours")
    sc2 = d.box(1026, 146, 218, 84, lbl("Hierarchical matcher", "sets at family and algorithm level; one-to-one at parameter level; decoys penalised; unmapped names counted", 10, 8.5), "ours")
    rep = d.doc(1026, 254, 218, 88, lbl("Report", "coverage matrix first; P / R / F1 per category and level; hard-case slices; runtime, errors, determinism; no overall rank", 10, 8.5), "ours")
    d.edge(raw, sc1, exit=(1, 0.5), entry=(0, 0.6), pts=((990, 311), (990, 96)))
    d.edge(sc1, sc2, kind="ours")
    d.edge(sc2, rep, kind="ours")
    d.edge(gt, sc2, exit=(1, 0.35), entry=(1, 0.5), kind="data", pts=((737, 169), (737, 6), (1253, 6), (1253, 188)), label="expected findings")
    d.edge(voc, sc2, exit=(1, 0.5), entry=(0, 0.75), kind="aux", pts=((736, 360), (736, 432), (1000, 432), (1000, 209)), label="name resolution")
    tauth = d.person(1270, 280, "Tool author", "user")
    d.edge(rep, tauth, exit=(1, 0.5), entry=(0, 0.5), kind="dash")

    d.panel(110, 460, 1150, 120, "5  Govern the answer key (a correction may never come from a tool's output)")
    chk = d.box(126, 494, 220, 72, lbl("File-fact checker", "symbols, imports, linked objects and preprocessed sources, read from the files", 10, 8.5), "aux")
    smp = d.box(370, 494, 200, 72, lbl("Random audit sample", "tool identity hidden from the adjudicator", 10, 8.5))
    adj = d.person(606, 500, "Blind adjudicator", "user", "#52514e")
    ver = d.box(700, 494, 250, 72, lbl("Versioned answer keys", "v1 frozen; corrections in overlays, rule written before its effect is computed", 10, 8.5), "data")
    aud = d.box(974, 494, 270, 72, lbl("Who-gained audit", "every correction reports which tool it helps; v2 is shown beside v1, never instead", 10, 8.5), "ours")
    d.edge(chk, smp)
    d.edge(smp, adj, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(adj, ver, exit=(1, 0.5), entry=(0, 0.5))
    d.edge(ver, aud)
    d.edge(ver, gt, exit=(0.2, 0), entry=(0, 0.85), kind="dash", pts=((750, 444), (455, 444), (455, 211)), label="overlay")
    legend(d, 120, 600)
    return d


# ---------------------------------------------------------------- F1 motivating example
def f1() -> Diagram:
    d = Diagram("motivating-example")
    src = d.box(20, 120, 170, 150, "<b style='font-size:11px'>One source program</b><br><span style='font-size:9px;font-family:Courier New;color:#1d1d1b'>"
                "EVP_EncryptInit_ex(ctx,<br>&nbsp;EVP_aes_128_cbc(),<br>&nbsp;NULL, key, iv);</span><br><span style='font-size:9px;color:#52514e'>"
                "answer key: AES-128-CBC, called</span>", "data")
    builds = [("A", "Dynamic link, symbols kept"), ("B", "Dynamic link, stripped"), ("C", "Static link, symbols kept"), ("D", "Static link, stripped")]
    cols = ["Imported / defined names", "Constant tables", "Instruction constants", "Code not called"]
    marks = [["1 imported symbol", "none (code is in libcrypto.so)", "none", "none"],
             ["1 imported symbol (survives stripping)", "none", "none", "none"],
             ["136 records (library symbols, strings)", "320 records", "7 records", "177 also-present items"],
             ["37 records (name strings only)", "320 records", "7 records", "177 also-present items"]]
    x0, y0, cw, rh = 330, 70, 156, 66
    d.text(x0 - 120, y0 - 44, 118, 36, "<b>Build</b>", size=10.5, color=INK)
    for j, c in enumerate(cols):
        d.text(x0 + j * cw, y0 - 44, cw - 8, 36, f"<b>{c}</b>", size=10, color=INK, align="center")
    for i, (k, b) in enumerate(builds):
        y = y0 + i * rh
        bid = d.box(x0 - 120, y, 112, rh - 10, f"<b>{k}</b>&nbsp; <span style='font-size:9.5px'>{b}</span>", "std", "align=left;spacingLeft=6;")
        d.edge(src, bid, exit=(1, 0.5), entry=(0, 0.5))
        for j, m in enumerate(marks[i]):
            trap = "also-present" in m
            good = not m.startswith("none") and not trap
            kind = "aux" if good else ("data" if trap else "ghost")
            txt = m if not good else m
            d.box(x0 + j * cw, y, cw - 8, rh - 10, f"<span style='font-size:9.5px'>{txt}</span>", kind)
    yb = y0 + 4 * rh + 6
    d.box(x0 - 120, yb, 112, 64, "<b style='font-size:10px'>What a single-channel tool sees</b>", "note", "verticalAlign=middle;")
    notes = [("Name-only tool", "sees A and B, but an import names AES without mode or key size"),
             ("Constant-only tool", "blind on A and B; in C and D cannot separate the called AES from 177 linked-in items"),
             ("Instruction-only tool", "nothing in A and B; 5 hash and cipher assets in C and D"),
             ("Precision trap", "static link: every item is in the file, but the program calls one")]
    for j, (t, s) in enumerate(notes):
        d.box(x0 + j * cw, yb, cw - 8, 64, lbl(t, s, 10, 8.5), "std")
    d.box(20, 300, 170, 70, lbl("Observation", "each channel fails under a different build condition, so their failures are largely disjoint", 10, 9), "ours")
    d.box(x0 - 120, yb + 80, 4 * cw + 112, 24, "<span style='font-size:9px;color:#52514e'>Measured on OpenSSL 3.3.2, x86-64, gcc -O2 (benchmark inputs). Green = evidence present; dashed = absent; orange = "
          "present in the file but not called (scored neutral as also-present).</span>", "note", "verticalAlign=middle;")
    return d


def export(d: Diagram):
    src = HERE / f"{d.name}.drawio"
    src.write_text(d.xml(), encoding="utf-8")
    for fmt in ("pdf", "png"):
        out = HERE.parent / f"fig_{d.name}.{fmt}"
        args = [DRAWIO, "--export", "--format", fmt, "--crop" if fmt == "pdf" else "--border", *([] if fmt == "pdf" else ["12", "--scale", "2"]),
                "--output", str(out), str(src)]
        subprocess.run([a for a in args if a], check=True, capture_output=True)
    print("exported", d.name)


if __name__ == "__main__":
    import sys
    which = sys.argv[1:] or ["f1", "f2", "f3", "f4"]
    for w in which:
        export({"f1": f1, "f2": f2, "f3": f3, "f4": f4}[w]())
