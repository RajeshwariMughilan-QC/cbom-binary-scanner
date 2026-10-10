#!/usr/bin/env python3
"""Hello-world and crypto-free programs for the JVM and Windows PE toolchains (spec 5.12: a hello world in every language).  Runs in WSL."""
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, run  # noqa: E402

W = Path("/root/bneglang")
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("negatives_langs")
JV = run(["bash", "-c", "javac -version 2>&1"]).stdout.strip()
SRC = {
    "Hello": 'public class Hello { public static void main(String[] a) { System.out.println("hello, world"); } }\n',
    "Wordcount": 'public class Wordcount { public static void main(String[] a) { String s = "the quick brown fox"; System.out.println(s.split(" ").length); } }\n',
    "Sorter": 'import java.util.*;\npublic class Sorter { public static void main(String[] a) { int[] v = {5, 3, 9, 1}; Arrays.sort(v); System.out.println(Arrays.toString(v)); } }\n',
    "DocStrings": 'public class DocStrings { static final String HELP = "This tool does not use AES, RSA, MD5 or SHA-256."; public static void main(String[] a) { System.out.println(HELP); } }\n',
}
MNR = {"Hello": ["AES", "SHA-256", "RSA", "MD5"], "Wordcount": ["AES", "MD5"], "Sorter": ["AES", "SHA-256"], "DocStrings": ["AES", "RSA", "MD5", "SHA-256"]}
for name, src in SRC.items():
    for rel in (8, 11, 17):
        d = W / f"{name}_{rel}"
        (d / "classes").mkdir(parents=True)
        (d / f"{name}.java").write_text(src)
        r = subprocess.run(f"javac -nowarn -g:none --release {rel} -d {d}/classes {d}/{name}.java", shell=True, capture_output=True, text=True)
        if r.returncode:
            print("javac failed", name, rel, r.stderr[-200:])
            continue
        cls = d / "classes" / f"{name}.class"
        tags = ["decoy" if name == "DocStrings" else "no-crypto", f"release-{rel}", "jvm"]
        em.emit(f"negatives/jvm/{name}_java{rel}.class", cls, type="negative", group=f"neg/jvm_{name}", categories=["jvm-api"], findings=[], negative=True,
                derivation=f"{JV} --release {rel}: a program with no cryptography.", recipe="generators/negatives/gen_negatives_langs.py", must_not_report=MNR[name], tags=tags, licences=["generated"], reproducible=True)
        jar = d / f"{name}.jar"
        (d / "META-INF").mkdir(exist_ok=True)
        run(f"cd {d}/classes && printf 'Manifest-Version: 1.0\\nMain-Class: {name}\\n' > /dev/null; find . -type f | sort | zip -X -q -@ {jar}")
        run(f"touch -d @1700000000 {jar}")
        em.emit(f"negatives/jvm/{name}_java{rel}.jar", jar, type="negative", group=f"neg/jvm_{name}", categories=["jvm-api"], findings=[], negative=True,
                derivation=f"{JV} --release {rel}, packaged as a jar: a program with no cryptography.", recipe="generators/negatives/gen_negatives_langs.py", must_not_report=MNR[name], tags=tags + ["jar"], licences=["generated"], reproducible=True)
C_HELLO = '#include <windows.h>\n#include <stdio.h>\nint main(void) { puts("hello, world"); return 0; }\n'
C_FILE = '#include <windows.h>\n#include <stdio.h>\nint main(void) { char b[MAX_PATH]; GetCurrentDirectoryA(MAX_PATH, b); printf("%s\\n", b); return 0; }\n'
for name, src in (("hello", C_HELLO), ("cwd", C_FILE)):
    d = W / f"pe_{name}"
    d.mkdir()
    (d / "a.c").write_text(src)
    for arch, cc, st in (("x86_64", "x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-strip"), ("i386", "i686-w64-mingw32-gcc", "i686-w64-mingw32-strip")):
        for strip in (False, True):
            out = d / f"{name}.{arch}{'.stripped' if strip else ''}.exe"
            r = subprocess.run(f"{cc} -O2 -g0 {d}/a.c -o {out} -Wl,--no-insert-timestamp", shell=True, capture_output=True, text=True)
            if r.returncode:
                print("mingw failed", r.stderr[-200:])
                continue
            if strip:
                run([st, "--strip-all", str(out)])
            em.emit(f"negatives/windows/{name}.{arch}{'.stripped' if strip else ''}.exe", out, type="negative", group=f"neg/pe_{name}", categories=["native-constants", "native-api"] + ([] if strip else ["native-symbols"]), findings=[],
                    negative=True, derivation="mingw-w64 program that calls only kernel32/msvcrt: no CNG, CAPI or NCrypt.", recipe="generators/negatives/gen_negatives_langs.py", must_not_report=["AES", "SHA-256", "RSA", "MD5"],
                    arch=arch, stripped=strip, tags=["decoy", "no-crypto", "pe", "stripped" if strip else "unstripped"], licences=["generated"], reproducible=True)
em.flush()
print("emitted", len(em.ids), "negative inputs (jvm, pe)")
