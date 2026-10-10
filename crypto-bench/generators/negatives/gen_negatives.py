#!/usr/bin/env python3
"""No-crypto programs and decoys (spec 5.12).  Runs in WSL.

Every decoy table is *computed* here from its definition (CRC polynomial, sin(), a seeded PRNG, a Miller-Rabin prime
search) and written into C source by the script - nothing is typed by hand.  Ground truth: `findings: []` plus
`must_not_report` naming what a careless detector would report.
"""
import math
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, run  # noqa: E402

W = Path(os.environ.get("BNEG", "/root/bneg"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("negatives")


def crc32_table():
    t = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        t.append(c)
    return t


def c_array(name, vals, typ="unsigned int", fmt="0x%08xu"):
    rows = [", ".join(fmt % v for v in vals[i:i + 6]) for i in range(0, len(vals), 6)]
    return f"static const {typ} {name}[{len(vals)}] = {{\n  " + ",\n  ".join(rows) + "\n};\n"


def is_prime(n, rnd):
    if n < 2 or n % 2 == 0:
        return n == 2
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(24):
        a = rnd.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def big_prime(bits, seed):
    rnd = random.Random(seed)
    while True:
        n = rnd.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(n, rnd):
            return n


PROGRAMS = {}   # name -> (source, must_not_report, tags, derivation)

PROGRAMS["hello_world"] = ('#include <stdio.h>\nint main(void) { puts("hello, world"); return 0; }\n', [], ["no-crypto"], "Plain hello-world: no cryptography of any kind.")
PROGRAMS["simple_cat"] = ('#include <stdio.h>\nint main(int argc, char **argv) { int c; FILE *f = argc > 1 ? fopen(argv[1], "r") : stdin; if (!f) return 1; while ((c = fgetc(f)) != EOF) putchar(c); return 0; }\n', [], ["no-crypto"], "cat(1) clone.")
PROGRAMS["word_count"] = ('#include <stdio.h>\n#include <ctype.h>\nint main(void) { int c, w = 0, in = 0; long n = 0; while ((c = getchar()) != EOF) { n++; if (isspace(c)) in = 0; else if (!in) { in = 1; w++; } } printf("%ld %d\\n", n, w); return 0; }\n', [], ["no-crypto"], "wc(1) clone.")
PROGRAMS["sort_ints"] = ('#include <stdio.h>\n#include <stdlib.h>\nstatic int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }\nint main(void) { int v[8] = {5, 3, 9, 1, 7, 2, 8, 4}; qsort(v, 8, sizeof v[0], cmp); for (int i = 0; i < 8; i++) printf("%d ", v[i]); return 0; }\n', [], ["no-crypto"], "qsort demo.")
PROGRAMS["matrix_mul"] = ('#include <stdio.h>\n#define N 16\nint main(void) { static double a[N][N], b[N][N], c[N][N]; for (int i = 0; i < N; i++) for (int j = 0; j < N; j++) { a[i][j] = i + j; b[i][j] = i - j; } for (int i = 0; i < N; i++) for (int j = 0; j < N; j++) for (int k = 0; k < N; k++) c[i][j] += a[i][k] * b[k][j]; printf("%f\\n", c[3][4]); return 0; }\n', [], ["no-crypto"], "dense matrix multiplication.")
PROGRAMS["fib_recursive"] = ('#include <stdio.h>\nstatic unsigned long fib(unsigned n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }\nint main(void) { printf("%lu\\n", fib(30)); return 0; }\n', [], ["no-crypto"], "recursive Fibonacci.")
PROGRAMS["string_tokenizer"] = ('#include <stdio.h>\n#include <string.h>\nint main(void) { char s[] = "alpha,beta,gamma,delta"; for (char *t = strtok(s, ","); t; t = strtok(NULL, ",")) puts(t); return 0; }\n', [], ["no-crypto"], "strtok demo.")
t = crc32_table()
PROGRAMS["crc32_table"] = ("#include <stdio.h>\n#include <stdint.h>\n" + c_array("crc_table", t) +
    'int main(int argc, char **argv) { uint32_t c = 0xffffffffu; const char *s = argc > 1 ? argv[1] : "data"; for (; *s; s++) c = crc_table[(c ^ (uint8_t)*s) & 0xff] ^ (c >> 8); printf("%08x\\n", c ^ 0xffffffffu); return 0; }\n',
    ["CRC32"], ["decoy", "crc-table"], "256-entry CRC-32 (IEEE, reflected 0xEDB88320) table computed by the generator from the polynomial; a checksum, not cryptography.")
PROGRAMS["adler32"] = ('#include <stdio.h>\n#include <stdint.h>\nstatic uint32_t adler(const unsigned char *p, size_t n) { uint32_t a = 1, b = 0; while (n--) { a = (a + *p++) % 65521; b = (b + a) % 65521; } return (b << 16) | a; }\nint main(void) { printf("%08x\\n", adler((const unsigned char *)"benchmark", 9)); return 0; }\n',
                      ["Adler-32"], ["decoy"], "Adler-32 checksum (zlib); modulus 65521 is the largest prime below 2^16 - not a crypto constant.")
sines = [int(round(math.sin(2 * math.pi * i / 256) * 32767)) & 0xffff for i in range(256)]
PROGRAMS["sine_table"] = ("#include <stdio.h>\n" + c_array("sine_lut", sines, "unsigned short", "0x%04x") + 'int main(void) { for (int i = 0; i < 256; i += 32) printf("%u ", sine_lut[i]); return 0; }\n',
                         ["math-table", "AES", "SHA-256", "MD5"], ["decoy", "sine-table"], "256-entry sine lookup table computed with math.sin by the generator (looks like an S-box to a constant scanner).")
rnd = random.Random(1234)
rt = [rnd.randrange(256) for _ in range(256)]
PROGRAMS["random_sbox_lookalike"] = ("#include <stdio.h>\n" + c_array("lut", rt, "unsigned char", "0x%02x") + 'int main(void) { unsigned x = 0; for (int i = 0; i < 256; i++) x += lut[i]; printf("%u\\n", x); return 0; }\n',
                                    ["AES"], ["decoy", "random-table"], "256 random bytes from random.Random(1234): a table the size and shape of an S-box that is not any cipher's S-box.")
PROGRAMS["doc_strings_only"] = ('#include <stdio.h>\nstatic const char *help = "usage: tool [-a]\\n  This tool does NOT use AES, RSA, MD5, SHA-256 or any other cryptography.\\n  It was once linked against OpenSSL; see CHANGELOG.\\n";\nint main(void) { fputs(help, stdout); return 0; }\n',
                               ["AES", "RSA", "MD5", "SHA-256"], ["decoy", "documentation-strings"], "Help text that mentions algorithm names; no code uses them.")
PROGRAMS["aes_encrypt_function_name_decoy"] = ('#include <stdio.h>\nstatic void aes_encrypt(unsigned char *buf, int n) { for (int i = 0; i < n; i++) buf[i] ^= 0x5a; }\nstatic void rsa_sign_stub(void) {}\nint main(void) { unsigned char b[16] = {1,2,3}; aes_encrypt(b, 16); rsa_sign_stub(); printf("%d\\n", b[0]); return 0; }\n',
                                              ["AES", "RSA"], ["decoy", "misleading-names"], "A function named aes_encrypt that XORs with a constant, and an empty rsa_sign_stub: names only, no cryptography.")
p = big_prime(2048, 99)
hexs = "%0512x" % p
PROGRAMS["large_noncrypto_prime"] = ('#include <stdio.h>\n#include <string.h>\nstatic const char *bench_prime_hex = "' + hexs + '";\nint main(void) { printf("%zu hex digits\\n", strlen(bench_prime_hex)); return 0; }\n',
                                    ["DH", "RSA"], ["decoy", "large-prime"], "A 2048-bit prime found by the generator's Miller-Rabin search from seed 99: a large prime that belongs to no standard DH group.")
oids = ["2.16.840.1.101.3.4.1.2 aes-128-cbc", "2.16.840.1.101.3.4.2.1 sha256", "1.2.840.113549.1.1.11 sha256WithRSAEncryption", "1.2.840.113549.2.5 md5", "1.2.840.10045.4.3.2 ecdsa-with-SHA256"]
PROGRAMS["oid_name_table_only"] = ("#include <stdio.h>\nstatic const char *oid_table[] = {\n" + ",\n".join(f'  "{o}"' for o in oids) + '\n};\nint main(void) { for (unsigned i = 0; i < sizeof oid_table / sizeof *oid_table; i++) puts(oid_table[i]); return 0; }\n',
                                  ["AES", "SHA-256", "RSA", "MD5", "ECDSA"], ["decoy", "oid-table"], "An OID-to-name table (like a library's built-in name database) whose algorithms are never compiled in.")

sys.path.insert(0, str(HERE))
from neg_programs import EXTRA  # noqa: E402
PROGRAMS.update(EXTRA)
COMPILERS = [("gcc", "gcc"), ("clang", "clang")]
OPTS = ["O0", "O2", "O3", "Os"]
for name, (src, mnr, tags, why) in PROGRAMS.items():
    d = W / name
    d.mkdir()
    (d / f"{name}.c").write_text(src)
    for cc, ccbin in COMPILERS:
        for opt in OPTS:
            for strip in (False, True):
                out = d / f"{name}.{cc}-{opt}{'-stripped' if strip else ''}"
                r = subprocess.run([ccbin, f"-{opt}", "-g0", "-fno-ident", f"-ffile-prefix-map={d}=.", str(d / f"{name}.c"), "-o", str(out), "-Wl,--build-id=none", "-lm"], capture_output=True, text=True)
                if r.returncode:
                    print("compile failed", name, cc, opt, r.stderr[-300:])
                    continue
                if strip:
                    run(["strip", "--strip-all", str(out)])
                cats = ["native-constants", "native-api"] + ([] if strip else ["native-symbols"])
                iid = f"negatives/native/{name}/{cc}-{opt}{'-stripped' if strip else ''}"
                em.emit(iid, out, type="negative", group=f"neg/{name}", categories=cats, findings=[], negative=True,
                        derivation=f"Generated by generators/negatives/gen_negatives.py. {why} Ground truth: no findings; must_not_report lists what a careless detector would claim.",
                        recipe=f"generators/negatives/gen_negatives.py ({cc} -{opt}{' + strip --strip-all' if strip else ''})", must_not_report=mnr, arch="x86_64", stripped=strip,
                        tags=tags + [("stripped" if strip else "unstripped"), opt, cc, "static-link" if False else "dynamic-link"], build={"compiler": cc, "opt": opt, "arch": "x86_64"},
                        licences=["generated (no third-party content)"], reproducible=True)

# cross-architecture builds of the same programs (gcc only; clang cross needs sysroots we do not have)
CROSS = [("aarch64", "aarch64-linux-gnu-gcc", "aarch64-linux-gnu-strip"), ("armv7", "arm-linux-gnueabihf-gcc", "arm-linux-gnueabihf-strip"), ("i386", "i686-linux-gnu-gcc", "i686-linux-gnu-strip")]
for name, (src, mnr, tags, why) in PROGRAMS.items():
    d = W / name
    for arch, ccbin, stripbin in CROSS:
        for strip in (False, True):
            out = d / f"{name}.{arch}-O2{'-stripped' if strip else ''}"
            r = subprocess.run([ccbin, "-O2", "-g0", "-fno-ident", f"-ffile-prefix-map={d}=.", str(d / f"{name}.c"), "-o", str(out), "-Wl,--build-id=none", "-lm"], capture_output=True, text=True)
            if r.returncode:
                print("cross compile failed", name, arch, r.stderr[-200:])
                continue
            if strip:
                run([stripbin, "--strip-all", str(out)])
            iid = f"negatives/native/{name}/{arch}-gcc-O2{'-stripped' if strip else ''}"
            em.emit(iid, out, type="negative", group=f"neg/{name}", categories=["native-constants", "native-api"] + ([] if strip else ["native-symbols"]), findings=[], negative=True,
                    derivation=f"Generated by generators/negatives/gen_negatives.py. {why} Ground truth: no findings.", recipe=f"generators/negatives/gen_negatives.py ({ccbin} -O2)", must_not_report=mnr, arch=arch, stripped=strip,
                    tags=tags + [("stripped" if strip else "unstripped"), "O2", "gcc", "dynamic-link"], build={"compiler": "gcc", "opt": "O2", "arch": arch}, licences=["generated (no third-party content)"], reproducible=True)

# programs that use real crypto-free libraries (zlib, zstd, lz4, xz, sqlite): negatives that contain a lot of table-like data
LIBPROGS = {
    "zlib-1.3.1": ('#include <stdio.h>\n#include <string.h>\n#include <zlib.h>\nint main(void) { unsigned char o[256]; uLongf n = sizeof o; const char *s = "benchmark benchmark benchmark"; compress(o, &n, (const unsigned char *)s, strlen(s)); printf("%lu %08lx\n", n, (unsigned long)crc32(0, (const unsigned char *)s, strlen(s))); return 0; }\n', "-lz", ["CRC32", "Adler-32", "AES", "SHA-256"]),
    "zstd-1.5.6": ('#include <stdio.h>\n#include <string.h>\n#include <zstd.h>\nint main(void) { char o[256]; const char *s = "benchmark benchmark benchmark"; size_t n = ZSTD_compress(o, sizeof o, s, strlen(s), 3); printf("%zu\n", n); return 0; }\n', "-lzstd", ["xxHash", "AES", "SHA-256"]),
    "lz4-1.10.0": ('#include <stdio.h>\n#include <string.h>\n#include <lz4.h>\nint main(void) { char o[256]; const char *s = "benchmark benchmark benchmark"; int n = LZ4_compress_default(s, o, strlen(s), sizeof o); printf("%d\n", n); return 0; }\n', "-llz4", ["xxHash", "AES", "SHA-256"]),
    "xz-5.6.2": ('#include <stdio.h>\n#include <lzma.h>\nint main(void) { printf("%s\n", lzma_version_string()); return 0; }\n', "-llzma", ["CRC32", "SHA-256", "AES"]),
    "sqlite-3.46.1": ('#include <stdio.h>\n#include <sqlite3.h>\nint main(void) { sqlite3 *db; sqlite3_open(":memory:", &db); sqlite3_exec(db, "create table t(a)", 0, 0, 0); printf("%s\n", sqlite3_libversion()); sqlite3_close(db); return 0; }\n', "-lsqlite3 -lpthread -ldl -lm", ["AES", "SHA-256", "MD5"]),
}
for lib, (csrc, ldl, mnr) in LIBPROGS.items():
    for vname, cc in (("x86_64-gcc-O2", "gcc"), ("x86_64-clang-O2", "clang")):
        pref = Path(f"/root/blibs/{lib}/{vname}")
        if not (pref / ".done").exists():
            continue
        d = W / ("lp_" + lib)
        d.mkdir(exist_ok=True)
        (d / "prog.c").write_text(csrc.replace(chr(10) + chr(34), chr(92) + "n" + chr(34)))
        for link in ("static", "dyn"):
            for strip in (False, True):
                out = d / f"prog.{vname}.{link}{'.stripped' if strip else ''}"
                names = [x for x in ldl.split() if x.startswith("-l")]
                own = [x for x in names if x not in ("-lpthread", "-ldl", "-lm")]
                sysl = [x for x in names if x in ("-lpthread", "-ldl", "-lm")]
                L = f"-Wl,-Bstatic {' '.join(own)} -Wl,-Bdynamic {' '.join(sysl)}" if link == "static" else ldl
                r = subprocess.run(f"{cc} -O2 -g0 -fno-ident -I{pref}/include {d}/prog.c -o {out} -L{pref}/lib {L} -Wl,--build-id=none -Wl,-rpath-link,{pref}/lib", shell=True, capture_output=True, text=True)
                if r.returncode:
                    print("libprog failed", lib, r.stderr[-200:])
                    continue
                if strip:
                    run(["strip", "--strip-all", str(out)])
                cats = ["native-api"] if link == "dyn" else (["native-constants", "library-version"] if strip else ["native-api", "native-symbols", "native-constants", "library-version"])
                disp = lib.rsplit("-", 1)[0]
                em.emit(f"negatives/native/libprog_{disp}/{vname}.{link}{'.stripped' if strip else ''}", out, type="negative", group=f"neg/libprog_{disp}", categories=cats, findings=[], negative=True,
                        derivation=f"Small program linked against {lib} ({link}), a library with no cryptography; built by generators/negatives/gen_negatives.py against the pinned build from generators/native/libs.py.",
                        recipe=f"generators/negatives/gen_negatives.py ({cc}, {link})", must_not_report=mnr, arch="x86_64", stripped=strip, tags=["decoy", "no-crypto-library", ("stripped" if strip else "unstripped"), f"{link}-link".replace("dyn-link", "dynamic-link").replace("static-link", "static-link"), cc],
                        libraries=[{"name": disp, "version": lib.rsplit("-", 1)[1]}], licences=["see sources.lock.json"], reproducible=True)

# non-security hash: MD5 used as a cache key (usage non_security) in a program that also mentions AES/RSA only in prose
md5_src = r'''#include <stdio.h>
#include <string.h>
#include <mbedtls/md5.h>
/* Cache-key derivation only: the digest names a file in a local cache. Not used for integrity or authentication.
   Note for maintainers: this is NOT an AES or RSA based scheme. */
int main(int argc, char **argv) {
  unsigned char d[16]; const char *url = argc > 1 ? argv[1] : "http://example.org/a";
  mbedtls_md5((const unsigned char *)url, strlen(url), d);
  for (int i = 0; i < 16; i++) printf("%02x", d[i]);
  printf("\n"); return 0;
}
'''
for libvar in ("x86_64-gcc-O2", "x86_64-clang-O2"):
    pref = Path(f"/root/blibs/mbedtls-3.6.2/{libvar}")
    if not (pref / ".done").exists():
        continue
    cc = "gcc" if "gcc" in libvar else "clang"
    d = W / "md5_cache_key"
    d.mkdir(exist_ok=True)
    (d / "md5_cache_key.c").write_text(md5_src)
    for link in ("static", "dyn"):
        for strip in (False, True):
            out = d / f"md5_cache_key.{cc}.{link}{'.stripped' if strip else ''}"
            libs = f"-Wl,-Bstatic -lmbedcrypto -Wl,-Bdynamic" if link == "static" else "-lmbedcrypto"
            r = subprocess.run(f"{cc} -O2 -g0 -fno-ident -I{pref}/include {d}/md5_cache_key.c -o {out} -L{pref}/lib {libs} -Wl,--build-id=none -Wl,-rpath-link,{pref}/lib", shell=True, capture_output=True, text=True)
            if r.returncode:
                print("md5 compile failed", r.stderr[-300:])
                continue
            if strip:
                run(["strip", "--strip-all", str(out)])
            iid = f"negatives/native/md5_cache_key/{cc}-{link}{'-stripped' if strip else ''}"
            cats = ["native-api"] if link == "dyn" else (["native-constants"] if strip else ["native-api", "native-symbols", "native-constants"])
            em.emit(iid, out, type="negative", group="neg/md5_cache_key", categories=cats,
                    findings=[F("MD5", "non_security", "generated source: mbedtls_md5() over a URL to build a cache file name (comment in source states non-security use)", "native-api")],
                    negative=True, derivation="MD5 used only as a cache key (spec 5.12 non-security hash); scored in or out via usage non_security. Source in generators/negatives/gen_negatives.py (md5_src).",
                    recipe=f"generators/negatives/gen_negatives.py ({cc}, {link})", must_not_report=["AES", "RSA"], arch="x86_64", stripped=strip,
                    tags=["decoy", "non-security-hash", "stripped" if strip else "unstripped", ("static-link" if link == "static" else "dynamic-link"), cc],
                    libraries=[{"name": "mbed TLS", "version": "3.6.2"}], also_present=[], licences=["Apache-2.0 OR GPL-2.0-or-later (mbed TLS)"], reproducible=True)
em.flush()
print("emitted", len(em.ids), "negative inputs")
