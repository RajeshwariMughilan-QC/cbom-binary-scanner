import re, sys, pathlib
R = pathlib.Path(sys.argv[1]); prog = sys.argv[2]; reached_file = sys.argv[3]
ex = {}
for line in (R/"truth"/f"{prog}.func.txt").read_text().splitlines():
    m = re.match(r"(\S+)/[^/]+\.go:\d+:\s+(\S+)\s+([\d.]+)%", line)
    if m:
        pkg, fn, pct = m.groups()
        ex[pkg] = ex.get(pkg, False) or (float(pct) > 0 and not (fn == "init" or fn.startswith("init.")))
reached = set()
for n in open(reached_file, encoding="utf-8"):
    n = n.strip()
    if n.startswith("#") or "." not in n: continue
    # package = up to the last '/' segment's first '.'
    head, _, tail = n.rpartition("/")
    pkg = (head + "/" if head else "") + tail.split(".")[0]
    if not (n.endswith(".init") or re.search(r"\.init\.\d+$", n)):
        reached.add(pkg)
crypto = [p for p in ex if p.startswith("crypto/") or p.startswith("vendor/golang.org/x/crypto")]
missed = [p for p in crypto if ex[p] and p not in reached]
over = [p for p in crypto if not ex[p] and p in reached]
lo = [p for p in crypto if not ex[p] and p not in reached]
ok = [p for p in crypto if ex[p] and p in reached]
print(f"{prog}: crypto pkgs={len(crypto)} reached_ok={len(ok)} missed={len(missed)} over={len(over)} linked_only={len(lo)}")
print("  missed:", missed)
