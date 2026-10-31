import sys, fnmatch, collections
sys.path.insert(0, "src")
from pathlib import Path
from cbom_binary_scanner._internal.params.go_api import load_go_api
from cbom_binary_scanner._internal.params.rules import load_rules
api = load_go_api(Path("vendor/go-crypto-api/2026-10-29/api"))
rs = load_rules("go")
rules = [r for r in getattr(rs, "rules", rs) if not r.disabled] if hasattr(rs, "rules") else list(rs)
syms=set(); globs=[]
for r in rules:
    syms.update(r.symbols); syms.update(r.unexported_symbols); globs.extend(r.symbol_globs)
SKIP = ("crypto/internal", "crypto/subtle", "crypto/rand", "crypto/x509/pkix")
per=collections.defaultdict(lambda:[0,0]); missing=collections.defaultdict(list)
for s,f in api.funcs.items():
    if f.package.startswith(SKIP) or not f.package.startswith("crypto"): continue
    hit = s in syms or any(fnmatch.fnmatchcase(s,g) for g in globs)
    per[f.package][0]+=1; per[f.package][1]+=hit
    if not hit: missing[f.package].append(s.split(".",1)[1] if "." in s else s)
tot=sum(v[0] for v in per.values()); cov=sum(v[1] for v in per.values())
print(f"rules={len(rules)}  crypto funcs/methods={tot}  with a rule={cov} ({100*cov/tot:.0f}%)")
for p,(t,c) in sorted(per.items(), key=lambda kv: kv[1][1]/kv[1][0]):
    print(f"{p:28s} {c:3d}/{t:3d}  e.g. missing: {', '.join(missing[p][:4])}")
import re
# accessors/plumbing: carry no algorithm or parameter choice
PLUMB = re.compile(r"\.(Error|Equal|Public|Bytes|Size|BlockSize|Reset|Close|Read|Write|String|Seed|Curve|Params|"
  r"Add|Double|ScalarMult|ScalarBaseMult|IsOnCurve|Inverse|Available|HashFunc|Overhead|NonceSize|"
  r"(Un)?[Mm]arshal\w*|Append\w*|Sum|Precompute|Validate|Handshake\w*|ConnectionState|LocalAddr|RemoteAddr|"
  r"Set\w*|NetConn|OCSPResponse|VerifyHostname|CloseWrite|Leaf|Clone|Subjects|AddCert|AppendCertsFromPEM|"
  r"SupportsCertificate|Context|ExportKeyingMaterial|BuildNameToCertificate|Encode\w*|Decode\w*)$")
left=collections.defaultdict(list); dt=dc=0
for s,f in api.funcs.items():
    if f.package.startswith(SKIP) or not f.package.startswith("crypto"): continue
    if PLUMB.search(s): continue
    hit = s in syms or any(fnmatch.fnmatchcase(s,g) for g in globs)
    dt+=1; dc+=hit
    if not hit: left[f.package].append(s.split(".",1)[1])
print(f"\ndecision points (accessors removed): {dc}/{dt} ({100*dc/dt:.0f}%)")
for p,v in sorted(left.items()): print(f"  {p}: {', '.join(v)}")
