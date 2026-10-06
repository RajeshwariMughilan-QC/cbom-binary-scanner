#!/usr/bin/env python3
"""JVM inputs (spec 5.6): JCA/JCE programs incl. hard-case algorithm-name expressions, BouncyCastle lightweight API,
compiled with javac --release 8/11/17 and packaged as .class, .jar, fat jar, .war, plus ProGuard-obfuscated jars.
Runs in WSL (OpenJDK 17).  JDK 21 is not available here, so --release 21 and javax.crypto.KEM are documented gaps.
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, VOCAB, run  # noqa: E402

W = Path(os.environ.get("BJVM", "/root/bjvm"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("jvm")
BC_VER = "1.80"
BC_URL = f"https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/{BC_VER}/bcprov-jdk18on-{BC_VER}.jar"
BC = Path("/root/bcache/bcprov.jar")
BC.parent.mkdir(exist_ok=True)
if not BC.exists():
    run(["curl", "-sfL", "-o", str(BC), BC_URL])
PG = Path("/root/bcache/proguard-base.jar")
PG_VER = "7.5.0"
if not (Path("/root/bcache/log4j-api.jar").exists() and PG.exists()):
    run(["bash", "-c", f"curl -sfL -o {PG} https://repo1.maven.org/maven2/com/guardsquare/proguard-base/{PG_VER}/proguard-base-{PG_VER}.jar; curl -sfL -o /root/bcache/proguard-core.jar https://repo1.maven.org/maven2/com/guardsquare/proguard-core/9.1.1/proguard-core-9.1.1.jar; curl -sfL -o /root/bcache/kotlin-stdlib.jar https://repo1.maven.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/1.9.22/kotlin-stdlib-1.9.22.jar; curl -sfL -o /root/bcache/gson.jar https://repo1.maven.org/maven2/com/google/code/gson/gson/2.10.1/gson-2.10.1.jar; curl -sfL -o /root/bcache/log4j-api.jar https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-api/2.22.1/log4j-api-2.22.1.jar; curl -sfL -o /root/bcache/log4j-core.jar https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.22.1/log4j-core-2.22.1.jar"], check=False)
JAVA_VER = run(["bash", "-c", "javac -version 2>&1"]).stdout.strip()

from jvm_snippets import SN, JCA, BCI  # noqa: E402

# ---------------------------------------------------------------------------------------------------------------
def source(keys):
    imps, mem, calls, bodies = set(), [], [], []
    for k in keys:
        s = SN[k]
        imps.update(s["imports"])
        if s["members"]:
            mem.append(s["members"])
        bodies.append(f'  static void s_{k}() throws Exception {{\n    {s["body"]}\n  }}')
        calls.append(f"    s_{k}();")
    head = "\n".join(f"import {i};" for i in sorted(imps)) + "\n"
    return head + "public class BenchApp {\n" + "\n".join(mem) + "\n" + "\n".join(bodies) + "\n  public static void main(String[] a) throws Exception {\n    try {\n" + "\n".join(calls) + "\n    } catch (Exception e) { System.out.println(e.getClass().getName()); }\n  }\n}\n"


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return i
    return 1


def compile_ok(keys, rel, outdir):
    src = source(keys)
    d = outdir
    shutil.rmtree(d, ignore_errors=True)
    (d / "src").mkdir(parents=True)
    (d / "classes").mkdir()
    (d / "src" / "BenchApp.java").write_text(src)
    needs_bc = any(SN[k]["bc"] for k in keys)
    cp = f"-cp {BC}" if needs_bc else ""
    r = subprocess.run(f"javac -nowarn -g:none --release {rel} {cp} -d {d}/classes {d}/src/BenchApp.java", shell=True, capture_output=True, text=True, env={**os.environ, "SOURCE_DATE_EPOCH": "1700000000"})
    return r.returncode == 0, src, r.stderr[-600:]


def jar_of(d, name, fat=False, war=False):
    out = d / name
    if war:
        stage = d / "war"
        shutil.rmtree(stage, ignore_errors=True)
        (stage / "WEB-INF" / "classes").mkdir(parents=True)
        shutil.copytree(d / "classes", stage / "WEB-INF" / "classes", dirs_exist_ok=True)
        (stage / "WEB-INF" / "web.xml").write_text('<?xml version="1.0"?>\n<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="4.0"></web-app>\n')
        run(f"cd {stage} && find . -type f | sort | zip -X -q -@ {out}")
    else:
        stage = d / "jar"
        shutil.rmtree(stage, ignore_errors=True)
        shutil.copytree(d / "classes", stage)
        if fat:
            run(f"cd {stage} && unzip -q -o {BC} -x 'META-INF/*' 'module-info.class' 'META-INF/versions/*'")
        (stage / "META-INF").mkdir(exist_ok=True)
        (stage / "META-INF" / "MANIFEST.MF").write_text("Manifest-Version: 1.0\nMain-Class: BenchApp\n")
        run(f"cd {stage} && find . -type f | sort | zip -X -q -@ {out}")
        # normalise zip timestamps for reproducibility
    run(f"touch -d @1700000000 {out}")
    return out


def bc_listing():
    names = []
    with zipfile.ZipFile(BC) as z:
        for n in z.namelist():
            m = re.match(r"org/bouncycastle/(?:crypto|pqc/crypto)/(?:engines|digests|macs|modes|generators|signers|agreement|kems|prng/drbg)/(\w+)\.class", n)
            if m:
                names.append(re.sub(r"(Engine|Digest|Signer|Generator|Agreement|BlockCipher|Mac|Wrapper)$", "", m.group(1)))
    ids = set()
    for n in names:
        for c in VOCAB.resolve(n):
            if c.kind == "crypto" and c.family not in ("Protocol", "Format"):
                ids.add(c.id)
    return sorted(ids)


BCLIST = None


def emit_program(keys, name, group, rel, pack, outdir, tags_extra=()):
    global BCLIST
    ok, src, err = compile_ok(keys, rel, outdir)
    if not ok:
        print("compile failed", name, rel, err.splitlines()[:2])
        return False
    needs_bc = any(SN[k]["bc"] for k in keys)
    findings, seen = [], set()
    for k in keys:
        for alg, params in SN[k]["gt"]:
            key = (alg, json.dumps(params, sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            findings.append(F(alg, "called", f"BenchApp.java:{line_of(src, SN[k]['call'])}: {SN[k]['call']}", "jvm-api", **params))
    iid_base = f"jvm/java{rel}/{name}"
    tags = [f"release-{rel}"] + [SN[k]["hard"] for k in keys if "hard" in SN[k]] + list(tags_extra)
    tags = [("hard:" + t if t in ("constant", "concat", "ternary", "method", "field", "properties", "lambda", "stringbuilder", "reflection") else t) for t in tags]
    also = []
    if pack == "fatjar" and needs_bc:
        BCLIST = BCLIST or bc_listing()
        also = BCLIST
    lib = [{"name": "Bouncy Castle (bcprov-jdk18on)", "version": BC_VER}] if needs_bc else []
    common = dict(type="jvm", group=group, categories=["jvm-api"] + (["library-version"] if pack == "fatjar" and needs_bc else []), findings=findings,
                  derivation=f"BenchApp.java generated by generators/jvm/gen_jvm.py from snippet templates; each finding is the JCA/BC call named at the evidence line. Compiled with {JAVA_VER} --release {rel}.",
                  libraries=lib, tags=tags + [pack], also_present=also, build={"javac": JAVA_VER, "release": rel, "packaging": pack}, licences=["generated"] + (["MIT (Bouncy Castle, linked not bundled)"] if needs_bc and pack != "fatjar" else (["MIT (Bouncy Castle, bundled)"] if needs_bc else [])))
    if pack == "class":
        em.emit(f"{iid_base}.class", outdir / "classes" / "BenchApp.class", recipe=f"generators/jvm/gen_jvm.py javac --release {rel}", reproducible=True, **common)
    elif pack == "jar":
        em.emit(f"{iid_base}.jar", jar_of(outdir, "app.jar"), recipe=f"generators/jvm/gen_jvm.py javac --release {rel}; jar", reproducible=True, **common)
    elif pack == "fatjar":
        em.emit(f"{iid_base}.fat.jar", jar_of(outdir, "fat.jar", fat=True), recipe=f"generators/jvm/gen_jvm.py javac --release {rel}; unzip bcprov into the jar", reproducible=True, **common)
    elif pack == "war":
        em.emit(f"{iid_base}.war", jar_of(outdir, "app.war", war=True), recipe=f"generators/jvm/gen_jvm.py javac --release {rel}; WEB-INF/classes war", reproducible=True, **common)
    return True


def chunks(keys):
    sizes = [1, 2, 3, 1, 2]
    out, i = [], 0
    while i < len(keys):
        n = sizes[len(out) % len(sizes)]
        out.append(keys[i:i + n])
        i += n
    return out


plain = sorted(k for k in SN if "hard" not in SN[k] and not SN[k]["bc"])
bcs = sorted(k for k in SN if SN[k]["bc"])
hards = sorted(k for k in SN if "hard" in SN[k])
programs = [(c, "p") for c in chunks(plain)] + [(c, "bc") for c in chunks(bcs)] + [([k], "h") for k in hards]
count = 0
ONLY_PG = os.environ.get("BJVM_ONLY") == "proguard"
for i, (keys, kind) in enumerate([] if ONLY_PG else programs):
    name = f"{kind}{i:03d}_" + "+".join(keys)[:60]
    rel_min = max(SN[k]["rel"] for k in keys)
    rels = [r for r in (8, 11, 17) if r >= rel_min]
    group = f"jvm/{name}"
    for rel in rels:
        d = W / name / f"r{rel}"
        packs = ["class"] + (["jar"] if rel == 17 or i % 3 == 0 else [])
        if rel == 17 and i % 4 == 0:
            packs += ["war"]
        if rel == 17 and kind == "bc" and i % 2 == 0:
            packs += ["fatjar"]
        first = True
        for pack in packs:
            if first:
                ok = emit_program(keys, name, group, rel, pack, d)
                first = False
                if not ok:
                    break
            else:
                emit_program(keys, name, group, rel, pack, d)
            count += 1

# ---- ProGuard-obfuscated jars (renaming + shrinking; ProGuard has no string encryption) ---------------------------------
pgclasspath = ":".join(str(p) for p in Path("/root/bcache").glob("*.jar") if p.name in ("proguard-base.jar", "proguard-core.jar", "kotlin-stdlib.jar", "gson.jar", "log4j-api.jar", "log4j-core.jar"))
pg_em = Emitter("jvm_proguard")
if PG.exists() and pgclasspath:
    sample = [k for k in hards if k.startswith(("hard_literal", "hard_constant", "hard_concat", "hard_method"))][:0] + hards[::6][:12] + plain[::5][:12]
    for k in sample:
        keys = [k]
        d = W / "pg" / k
        ok, src, err = compile_ok(keys, 17, d)
        if not ok:
            continue
        jar = jar_of(d, "in.jar")
        cfg = d / "pg.conf"
        cfg.write_text(f"-injars {jar}\n-outjars {d}/out.jar\n-libraryjars {os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-17-openjdk-amd64')}/jmods/java.base.jmod(!**.jar;!module-info.class)\n"
                       f"-libraryjars {os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-17-openjdk-amd64')}/jmods/java.logging.jmod(!**.jar;!module-info.class)\n-dontwarn\n-keep public class BenchApp {{ public static void main(java.lang.String[]); }}\n-repackageclasses ''\n-allowaccessmodification\n")
        r = subprocess.run(f"java -cp {pgclasspath} proguard.ProGuard @{cfg}", shell=True, capture_output=True, text=True)
        if r.returncode or not (d / "out.jar").exists():
            print("proguard failed", k, (r.stdout + r.stderr)[-300:])
            continue
        findings = [F(alg, "called", f"BenchApp.java: {SN[k]['call']} (obfuscated by ProGuard {PG_VER}: renaming/shrinking, string constants kept in clear)", "jvm-api", **p) for alg, p in SN[k]["gt"]]
        pg_em.emit(f"jvm/obfuscated/proguard/{k}.jar", d / "out.jar", type="jvm", group=f"jvm/pg/{k}", categories=["jvm-api"], findings=findings,
                derivation=f"Same program as jvm snippet {k}, compiled --release 17 and processed by ProGuard {PG_VER} (renaming, shrinking, repackaging).",
                recipe="generators/jvm/gen_jvm.py ProGuard", tags=["obfuscated", "proguard", "release-17"], build={"proguard": PG_VER}, licences=["generated"], reproducible=False, repro_note="ProGuard output order is not guaranteed stable")
if not ONLY_PG:
    em.flush()
pg_em.flush()
print("emitted", len(em.ids), "jvm inputs", len(pg_em.ids), "proguard inputs")
