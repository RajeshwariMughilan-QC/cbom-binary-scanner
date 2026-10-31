import sys, time, collections, json
from pathlib import Path
sys.path.insert(0, "src")
from cbom_binary_scanner._internal.native.go_pclntab import read_go_names, scan_go_symbols, unrecognized_crypto_packages
from cbom_binary_scanner._internal.native.go_buildinfo import read_build_info
flag = collections.Counter(); out = {}
for f in sorted(Path(sys.argv[1]).iterdir()):
    d = f.read_bytes(); t = time.perf_counter()
    names = read_go_names(d)
    if names is None: print(f.name, "NOT GO/unreadable"); continue
    hits = scan_go_symbols(d, names); bi = read_build_info(d); un = unrecognized_crypto_packages(names, bi.main_module.path if bi and bi.main_module else None)
    try: tc = read_build_info(d).toolchain
    except Exception: tc = "?"
    refs = sorted({h.registry_ref for h in hits})
    third = sorted({h.package for h in hits if not h.package.startswith(("crypto/", "golang.org/x/crypto/"))})
    cgo = any(n.startswith("_cgo_") or n.startswith("runtime.cgocall") for n in names.functions)
    print(f"{f.name[:40]:40s} {tc:10s} {time.perf_counter()-t:5.1f}s  algs={len(refs):2d} unrecognized={len(un):2d} cgo={cgo}")
    for p in un: flag[p] += 1
    out[f.name] = {"toolchain": tc, "refs": refs, "third_party": third, "unrecognized": list(un), "cgo": cgo}
Path(sys.argv[2]).write_text(json.dumps(out, indent=1))
print("\nUNRECOGNIZED across binaries:")
for p, c in flag.most_common(): print(f"{c:3d} {p}")
