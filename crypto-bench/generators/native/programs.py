#!/usr/bin/env python3
"""Small programs calling known algorithms through each library variant (spec 5.2), plus the libraries themselves (5.1).

Ground truth comes from the same snippet table as the C source: a finding
exists only if the source contains the call (evidence = file:line).

    python3 programs.py programs [lib ...]     # build apps
    python3 programs.py libraries [lib ...]    # emit .so/.a inputs + their self-listed ground truth
"""
import concurrent.futures as cf
import hashlib, json, os, re, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
from core import Emitter, F, VOCAB, run, safe_name  # noqa: E402
import snip_openssl  # noqa: E402
import snip_c_libs  # noqa: E402
import libnames  # noqa: E402
from libs import V, OUT as BLIBS, LOCK, DEFAULT_MATRIX, SYSROOT  # noqa: E402

WORK = Path(os.environ.get("BAPPS", "/root/bapps"))

OSSL_LINK_OWN = ["crypto", "ssl"]
FAMILIES = {
    # lib dir -> (snippet registry, display name, licence, own link libs, system libs, include subdir)
    "openssl-1.1.1w": ("openssl", "OpenSSL", "OpenSSL", ["crypto", "ssl"], ["-ldl", "-lpthread"]),
    "openssl-3.3.2": ("openssl", "OpenSSL", "Apache-2.0", ["crypto", "ssl"], ["-ldl", "-lpthread"]),
    "openssl-3.5.0": ("openssl", "OpenSSL", "Apache-2.0", ["crypto", "ssl"], ["-ldl", "-lpthread"]),
    "libressl-3.9.2": ("openssl", "LibreSSL", "ISC/OpenSSL", ["crypto", "ssl"], ["-lpthread"]),
    "mbedtls-3.6.2": ("mbedtls", "mbed TLS", "Apache-2.0 OR GPL-2.0-or-later", ["mbedtls", "mbedx509", "mbedcrypto"], []),
    "wolfssl-5.7.2": ("wolfssl", "wolfSSL", "GPL-2.0-or-later", ["wolfssl"], ["-lm", "-lpthread"]),
    "libsodium-1.0.20": ("libsodium", "libsodium", "ISC", ["sodium"], []),
    "libgcrypt-1.11.0": ("libgcrypt", "libgcrypt", "LGPL-2.1-or-later", ["gcrypt", "gpg-error"], []),
    "nettle-3.10": ("nettle", "Nettle", "LGPL-3.0-or-later OR GPL-2.0-or-later", ["nettle"], []),
    "libtomcrypt-1.18.2": ("libtomcrypt", "LibTomCrypt", "Unlicense", ["tomcrypt", "tommath"], []),
    "monocypher-4.0.2": ("monocypher", "Monocypher", "BSD-2-Clause OR CC0-1.0", ["monocypher"], []),
    "blake3-1.5.4": ("blake3", "BLAKE3", "CC0-1.0 OR Apache-2.0", ["blake3"], []),
    "argon2-20190702": ("argon2", "Argon2 (reference)", "CC0-1.0 OR Apache-2.0", ["argon2"], ["-lpthread"]),
    "liboqs-0.11.0": ("liboqs", "liboqs", "MIT", ["oqs"], ["-lpthread", "-lm"]),
}


def registry(kind):
    if kind == "openssl":
        class _L: pass
        l = _L(); l.pre = snip_openssl.PRE; l.S = snip_openssl.S; l.inc = []; l.defs = []
        return l
    return snip_c_libs.LIBS[kind]


def caps(libdir):
    c = {"ossl1+"} if libdir.startswith(("openssl", "libressl")) else set()
    if libdir.startswith("openssl-3"):
        c.add("ossl3")
        if libdir >= "openssl-3.2":
            c.add("ossl3.2+")
        if libdir.startswith("openssl-3.5"):
            c.add("ossl3.5")
    if libdir.startswith("libressl"):
        c.add("Libre")
    if libdir.startswith("mbedtls"):
        c.add("mbed")
    return c


def allowed(needs, libdir):
    c = caps(libdir)
    for n in needs:
        if n in ("noLibre", "noLibre0"):
            if "Libre" in c:
                return False
        elif n == "mbed:nosha3":
            pass
        elif n not in c:
            return False
    return True


def preamble(pre, bodies):
    """The snippet preamble with only the static helpers the bodies use (transitively).

    Unused helpers stayed in -O0 builds and added unlisted library references
    (DECISIONS D18/D19)."""
    fns, keep_text, i = {}, [], 0
    for m in re.finditer(r"^static\b[^;{]*?\b(\w+)\s*\([^;{]*\)\s*\{", pre, re.M):
        if m.start() < i:
            continue
        depth, j = 0, m.end() - 1
        while j < len(pre):
            depth += {"{": 1, "}": -1}.get(pre[j], 0)
            j += 1
            if depth == 0:
                break
        keep_text.append(pre[i:m.start()])
        fns[m.group(1)] = (len(keep_text), pre[m.start():j])
        keep_text.append(None)
        i = j
    keep_text.append(pre[i:])
    used, text = set(), "\n".join(bodies)
    while True:
        new = {n for n in fns if n not in used and re.search(rf"\b{n}\s*\(", text)}
        if not new:
            break
        used |= new
        text += "\n" + "\n".join(fns[n][1] for n in new)
    for n, (pos, body) in fns.items():
        keep_text[pos] = body if n in used else ""
    return "".join(keep_text)


def compose(reg, keys, lo_key=None):
    """returns (source text, evidence map key -> list of (call, lineno))"""
    out = [preamble(reg.pre, [reg.S[k]["body"] for k in keys])]
    for k in keys + ([lo_key] if False else []):
        out.append(f"static int run_{k}(void) {{\n{reg.S[k]['body']}\n}}\n")
    main = ["int main(int argc, char **argv) {", "  int r = 0;", "  (void)argv; (void)argc;"]
    for k in keys:
        main.append(f"  r |= run_{k}();")
    if lo_key:
        # `void * volatile`: the variable is volatile, so the store and the reference survive optimisation (the former
        # `volatile void *` made only the pointee volatile and -O2 deleted the reference; DECISIONS D18/D19)
        main.append(f"  void * volatile linked_only_sink = (void *){reg.S[lo_key]['ref']};  /* linked, never called */")
        main.append("  (void)linked_only_sink;")
    main += ['  printf("done %d\\n", r);', "  return r & 0xff;", "}"]
    out.append("\n".join(main) + "\n")
    return "\n".join(out)


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l and not l.lstrip().startswith("static int run_"):
            return i
    return 1


def compile_prog(libdir, vname, src_text, link, strip, out_path, reg, own, syslibs, logf):
    v = V(vname)
    prefix = BLIBS / libdir / vname
    d = out_path.parent
    d.mkdir(parents=True, exist_ok=True)
    c_file = d / (out_path.name + ".c")
    c_file.write_text(src_text)
    cc = v.CC
    incs = f"-I{prefix}/include " + " ".join(f"-I{prefix}/include/{x}" for x in ("wolfssl",) if libdir.startswith("wolfssl")) + (f" -I{prefix}/include/botan-3" if False else "")
    defs = " ".join(reg.defs)
    libs_arg = " ".join(f"-l{o}" for o in own)
    if link == "static":
        # the linker map records which archive members were linked: the file fact behind also_present (DECISIONS D19)
        L = f"-L{prefix}/lib -Wl,-Bstatic {libs_arg} -Wl,-Bdynamic {' '.join(syslibs)} -Wl,-Map={out_path}.map"
    else:
        L = f"-L{prefix}/lib {libs_arg} {' '.join(syslibs)} -Wl,-rpath-link,{prefix}/lib"
    cmd = (f"{cc} -{v.opt} {'-flto ' if v.lto else ''}-g0 -fno-ident -ffile-prefix-map={d}=. -Wno-deprecated-declarations -Wno-everything "
           f"{defs} {incs} {c_file} -o {out_path} {L} -Wl,--build-id=none -Wl,--hash-style=gnu {'-Wl,-z,norelro' if False else ''} -lm")
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd=d, env=v.env(), executable="/bin/bash")
    if r.returncode:
        logf.append((str(out_path), r.stderr[-1200:]))
        return False
    if strip:
        run(f"{v.STRIP} --strip-all {out_path}", check=False)
    return True


def prog_variants(libdir, index):
    """which (variant, link, strip) cells a program gets."""
    avail = [p.name for p in sorted((BLIBS / libdir).glob("*")) if (p / ".done").exists()]
    cells = []
    base = "x86_64-gcc-O2"
    full = (index == 0)
    for vn in avail:
        if vn == base:
            pass
        elif full:
            pass
        elif index % 3 == 0 and vn in ("x86_64-clang-O2", "x86_64-gcc-O0", "x86_64-gcc-O3", "x86_64-gcc-Os"):
            pass
        else:
            continue
        for link in ("dyn", "static"):
            for strip in (False, True):
                if vn != base and not full and link == "dyn" and strip:
                    continue
                cells.append((vn, link, strip))
    return cells


def chunks(keys):
    sizes = [1, 2, 3, 2, 3, 1, 2]
    i = 0
    out = []
    while i < len(keys):
        n = sizes[len(out) % len(sizes)]
        out.append(keys[i:i + n])
        i += n
    return out


def supported_keys(libdir, reg, own, syslibs, logf):
    """compile+link each snippet once on x86_64-gcc-O2; keep the ones the library really provides."""
    vname = "x86_64-gcc-O2"
    ok = []
    tmp = WORK / "probe" / libdir
    tmp.mkdir(parents=True, exist_ok=True)
    keys = [k for k in sorted(reg.S) if allowed(reg.S[k]["needs"], libdir)]

    def probe(k):
        src = compose(reg, [k])
        p = tmp / f"probe_{k}"
        return k, compile_prog(libdir, vname, src, "dyn", False, p, reg, own, syslibs, logf)
    with cf.ThreadPoolExecutor(6) as ex:
        for k, good in ex.map(probe, keys):
            if good:
                ok.append(k)
    return ok, [k for k in keys if k not in ok]


def load_selflist(libdir, vname):
    f = BLIBS / libdir / vname / "selflist.json"
    try:
        return json.loads(f.read_text())
    except Exception:
        return {"names": []}


def names_to_canon(libdir, names):
    """resolve a library's own names through the vocabulary; return (canon ids, unmapped names)."""
    ok, bad = {}, []
    for n in libnames.normalise(libdir, names):
        cs = VOCAB.resolve(n)
        if not cs:
            bad.append(n)
            continue
        for c in cs:
            if c.kind == "crypto":
                ok[c.id] = c
    return ok, bad


def build_programs(libs):
    logf = []
    for libdir in libs:
        if libdir not in FAMILIES or not (BLIBS / libdir).exists():
            continue
        em = Emitter(f"native_programs_{libdir}")
        kind, disp, licence, own, syslibs = FAMILIES[libdir]
        reg = registry(kind)
        ver = LOCK[libdir]["version"]
        good, bad = supported_keys(libdir, reg, own, syslibs, logf)
        print(f"{libdir}: {len(good)} snippets compile, {len(bad)} unsupported: {' '.join(bad)}", flush=True)
        groups = chunks(good)
        lo_candidates = [k for k in good if kind not in ("libgcrypt", "liboqs")]
        jobs = []
        for gi, keys in enumerate(groups):
            pname = "+".join(keys)[:80]
            lo = None
            if gi % 3 == 1 and lo_candidates:
                cand = [k for k in lo_candidates if k not in keys and not any(set(g_[0] for g_ in reg.S[k]["gt"]) & set(g2[0] for kk in keys for g2 in reg.S[kk]["gt"]))]
                if cand:
                    lo = cand[(gi * 7) % len(cand)]
            variants = [(keys, None)] + ([(keys, lo)] if lo else [])
            for ks, lo_key in variants:
                src = compose(reg, ks, lo_key)
                pn = pname + ("__lo-" + lo_key if lo_key else "")
                cells = prog_variants(libdir, gi) if not lo_key else [(vn, l, s) for (vn, l, s) in prog_variants(libdir, 0) if vn == "x86_64-gcc-O2"]
                for vn, link, strip in cells:
                    jobs.append((libdir, vn, link, strip, ks, lo_key, src, pn, gi))
        print(f"{libdir}: {len(groups)} programs, {len(jobs)} cells", flush=True)

        def do(job):
            libdir_, vn, link, strip, ks, lo_key, src, pn, gi = job
            iid = f"native/apps/{libdir_}/{vn}/{pn}.{link}.{'stripped' if strip else 'unstripped'}"
            out = WORK / "out" / libdir_ / vn / (safe_name(pn) + f".{link}.{'stripped' if strip else 'unstripped'}")
            ok = compile_prog(libdir_, vn, src, link, strip, out, reg, own, syslibs, logf)
            return job, iid, out, ok

        selnames = {}
        with cf.ThreadPoolExecutor(6) as ex:
            for job, iid, out, ok in ex.map(do, jobs):
                if not ok:
                    continue
                libdir_, vn, link, strip, ks, lo_key, src, pn, gi = job
                v = V(vn)
                findings, seen = [], set()
                cat = "native-api" if link == "dyn" else ("native-constants" if strip else "native-symbols")
                for k in ks:
                    for alg, params in reg.S[k]["gt"]:
                        key = (alg, json.dumps(params, sort_keys=True), "called")
                        if key in seen:
                            continue
                        seen.add(key)
                        ln = line_of(src, reg.S[k]["call"])
                        findings.append(F(alg, "called", f"generated source line {ln}: {reg.S[k]['call']}", cat, **params))
                if lo_key:
                    ln = line_of(src, "linked_only_sink")
                    for alg, params in reg.S[lo_key]["gt"]:
                        key = (alg, json.dumps(params, sort_keys=True), "linked_only")
                        if key in seen or any(f_["algorithm"] == alg and f_.get("params", {}) == params for f_ in findings):
                            continue
                        seen.add(key)
                        findings.append(F(alg, "linked_only", f"generated source line {ln}: address of {reg.S[lo_key]['ref']} stored in a volatile sink, never called", cat, **params))
                if not findings:
                    continue
                cats = {"dyn": ["native-api"], "static": (["native-constants"] if strip else ["native-api", "native-symbols", "native-constants"])}[link]
                if link == "static":
                    cats = cats + ["library-version"]
                also = []
                if link == "static":
                    sl = selnames.setdefault(vn, load_selflist(libdir_, vn))
                    canon, _bad = names_to_canon(libdir_, sl["names"])
                    also = list(canon.keys())
                tags = [("stripped" if strip else "unstripped"), ("static-link" if link == "static" else "dynamic-link"), v.opt, v.cc]
                if lo_key:
                    tags.append("linked-only-variant")
                if v.lto:
                    tags.append("lto")
                if not v.hw:
                    tags.append("hw-crypto-off")
                em.emit(iid, out, type="small-app", group=f"app/{libdir_}/{pn}", categories=cats, findings=findings,
                            derivation=("Program source and ground truth are generated together from snippet templates in generators/native/snip_*.py; "
                                        f"each finding is the algorithm named by the API call at the evidence line of the generated source. Linked against {disp} {ver} "
                                        f"built by generators/native/libs.py ({vn}). Static programs list the library's own algorithm listing as also_present (not scored)."),
                            recipe=f"generators/native/programs.py (lib {libdir_}, variant {vn}, {link}, {'strip --strip-all' if strip else 'unstripped'})",
                            libraries=[{"name": disp, "version": ver}], arch=v.arch, stripped=strip, tags=tags,
                            build={"compiler": v.cc, "opt": v.opt, "arch": v.arch, "link": link, "lto": v.lto, "hw_crypto": v.hw},
                            also_present=also, licences=[licence],
                            reproducible=True)
        em.flush()
        print("emitted", len(em.ids), "program inputs for", libdir, flush=True)
    (WORK / "compile_failures.log").write_text("\n".join(f"{a}\n{b}\n" for a, b in logf))
    print(len(logf), "compile failures logged", flush=True)


def build_libraries(libs):
    em = Emitter("native_libraries")
    unmapped_total = {}
    for libdir in libs:
        if libdir not in FAMILIES and libdir not in DEFAULT_MATRIX:
            continue
        disp = FAMILIES.get(libdir, (None, libdir.rsplit("-", 1)[0], "", [], []))[1]
        licence = LOCK[libdir]["licence"]
        ver = LOCK[libdir]["version"]
        crypto_free = libdir.split("-")[0] in ("zlib", "zstd", "lz4", "xz", "sqlite")
        for pdir in sorted((BLIBS / libdir).glob("*")):
            if not (pdir / ".done").exists():
                continue
            vn = pdir.name
            v = V(vn)
            try:
                sl = json.loads((pdir / "selflist.json").read_text())
            except Exception:
                print("skip (selflist unreadable)", pdir)
                continue
            canon, bad = names_to_canon(libdir, sl["names"])
            unmapped_total.setdefault(libdir, set()).update(bad)
            files = []
            for f in sorted((pdir / "lib").glob("lib*")):
                if f.is_symlink() or f.suffix not in (".so", ".a") and ".so." not in f.name:
                    continue
                if f.suffix == ".a" or f.name.endswith(".so"):
                    files.append(f)
            # only the primary crypto libraries (skip ssl/x509 helper libs to keep the set orthogonal)
            if not crypto_free:
                files = [f for f in files if re.match(r"lib(crypto|mbedcrypto|wolfssl|sodium|gcrypt|nettle|hogweed|botan-3|cryptopp|tomcrypt|oqs|monocypher|bearssl|blake3|argon2)\b", f.name)]
            for f in files:
                for strip in (False, True):
                    kind = "shared" if f.suffix == ".so" else "static-archive"
                    iid = f"native/libs/{libdir}/{vn}/{f.name}.{'stripped' if strip else 'unstripped'}"
                    tmp = WORK / "libout" / libdir / vn / (f.name + (".stripped" if strip else ""))
                    tmp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(f, tmp)
                    if strip:
                        run(f"{v.STRIP} {'--strip-all' if kind == 'shared' else '--strip-debug'} {tmp}", check=False)
                    findings = []
                    if not crypto_free:
                        ev = f"{sl['command']} (library variant {vn}, selflist.json of the build)"
                        for cid, c in sorted(canon.items()):
                            if c.family in ("Protocol", "Format") or c.kind != "crypto":
                                continue
                            findings.append(F(cid, "present", ev, "native-library-content"))
                    cats = ["native-library-content", "native-constants", "library-version"] + ([] if strip else ["native-symbols"])
                    em.emit(iid, tmp, type="native-elf", group=f"lib/{libdir}", categories=cats, findings=findings,
                            derivation=("Ground truth is the library's own build-time self-description: " + sl["command"] + ". Names are mapped to the vocabulary; names outside the vocabulary are not scored."
                                        if not crypto_free else "Crypto-free library (negative): contains no cryptographic algorithm."),
                            recipe=f"generators/native/libs.py ({libdir} {vn}); {'strip' if strip else 'unstripped'} copy via {v.STRIP}",
                            libraries=[{"name": disp, "version": ver}], arch=v.arch, stripped=strip,
                            tags=[kind, ("stripped" if strip else "unstripped"), v.opt, v.cc] + (["lto"] if v.lto else []) + ([] if v.hw else ["hw-crypto-off"]),
                            build={"compiler": v.cc, "opt": v.opt, "arch": v.arch, "link": kind, "lto": v.lto, "hw_crypto": v.hw, "source_sha256": sl.get("source_sha256")},
                            licences=[licence], negative=crypto_free if crypto_free else None,
                            must_not_report=(["AES", "RSA", "SHA-256", "MD5"] if crypto_free else []),
                            reproducible=False, repro_note="library builds embed paths/timestamps in some objects; see DECISIONS.md")
    em.flush()
    (HERE.parent.parent / "ground_truth" / "unmapped_library_names.json").write_text(json.dumps({k: sorted(v) for k, v in unmapped_total.items()}, indent=1))
    print("emitted", len(em.ids), "library inputs", flush=True)


if __name__ == "__main__":
    mode = sys.argv[1]
    libs = sys.argv[2:] or sorted(set(FAMILIES) | set(DEFAULT_MATRIX))
    (build_programs if mode == "programs" else build_libraries)(libs)
