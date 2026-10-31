import sys, time, collections
from pathlib import Path
sys.path.insert(0, "src")
from cbom_binary_scanner._internal.native.go_pclntab import read_go_names, unrecognized_crypto_packages, scan_go_symbols
seen = collections.Counter(); n = 0; slow = 0.0
for root in sys.argv[1:]:
    for f in Path(root).rglob("*"):
        if not f.is_file() or f.stat().st_size < 500_000 or f.suffix in (".json",".txt",".csv",".go",".zip",".gz",".deb",".toml",".md",".jsonl"): continue
        data = f.read_bytes()
        names = read_go_names(data)
        if names is None: continue
        n += 1; t = time.perf_counter()
        for p in unrecognized_crypto_packages(names): seen[p] += 1
        slow = max(slow, time.perf_counter() - t)
print(f"{n} Go binaries; slowest safety-net pass {slow:.2f}s")
for p, c in seen.most_common(400): print(f"{c:4d}  {p}")
