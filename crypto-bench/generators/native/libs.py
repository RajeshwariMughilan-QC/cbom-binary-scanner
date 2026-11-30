#!/usr/bin/env python3
"""Build the pinned crypto libraries (WSL) for the variant matrix and record each library's own algorithm listing.

Re-entrant: a variant with `<prefix>/.done` is skipped.

    python3 libs.py list                     # show the matrix
    python3 libs.py build [lib ...] [--variants x86_64-gcc-O2,...] [--jobs 8]

Matrix (spec 5.1): arch x compiler x optimisation x hardware crypto x LTO.
Variant name: `<arch>-<cc>-<opt>[-nohw][-lto]`.
Output: `/root/blibs/<lib>/<variant>/{lib,include,bin}` plus `selflist.json`.
"""
import json, os, re, shutil, subprocess, sys, tarfile, time
from pathlib import Path

SRC = Path(os.environ.get("BSRC", "/root/bsrc"))
WORK = Path(os.environ.get("BWORK", "/root/bbuild"))
OUT = Path(os.environ.get("BLIBS", "/root/blibs"))
LOGS = Path(os.environ.get("BLOGS", "/root/blogs"))
HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "sources.lock.json").read_text())
JOBS = int(os.environ.get("JOBS", "8"))

ARCH = {  # arch -> (triple prefix for cross tools, autoconf host, openssl target)
    "x86_64":  ("", "x86_64-linux-gnu", "linux-x86_64"),
    "aarch64": ("aarch64-linux-gnu-", "aarch64-linux-gnu", "linux-aarch64"),
    "armv7":   ("arm-linux-gnueabihf-", "arm-linux-gnueabihf", "linux-armv4"),
    "i386":    ("i686-linux-gnu-", "i686-linux-gnu", "linux-x86"),
}
SYSROOT = {"aarch64": "/usr/aarch64-linux-gnu", "armv7": "/usr/arm-linux-gnueabihf", "i386": "/usr/i686-linux-gnu"}


class V:
    def __init__(self, name):
        self.name = name
        p = name.split("-")
        self.arch, self.cc, self.opt = p[0], p[1], p[2]
        self.hw = "nohw" not in p[3:]
        self.lto = "lto" in p[3:]
        self.tp, self.host, self.ossl = ARCH[self.arch]
        if self.cc == "gcc":
            self.CC, self.CXX = self.tp + "gcc", self.tp + "g++"
        else:
            self.CC, self.CXX = "clang", "clang++"
        self.AR = self.tp + "ar"
        self.RANLIB = self.tp + "ranlib"
        self.STRIP = self.tp + "strip"
        self.cross = self.arch != "x86_64"
        self.cflags = f"-{self.opt}" + (" -flto" if self.lto else "")

    def env(self):
        e = dict(os.environ)
        e.update(CC=self.CC, CXX=self.CXX, AR=self.AR, RANLIB=self.RANLIB, SOURCE_DATE_EPOCH="1700000000", TZ="UTC", LC_ALL="C")
        if self.lto and self.cc == "gcc":
            e["AR"], e["RANLIB"] = self.tp + "gcc-ar", self.tp + "gcc-ranlib"
        return e


def sh(cmd, cwd, v, log):
    with open(log, "a") as lf:
        lf.write(f"\n$ {cmd}\n")
        lf.flush()
        r = subprocess.run(cmd, shell=True, cwd=cwd, env=v.env(), stdout=lf, stderr=subprocess.STDOUT, executable="/bin/bash")
    if r.returncode:
        raise RuntimeError(f"failed: {cmd[:120]} (see {log})")


def extract(name, dst):
    info = LOCK[name]
    fn = SRC / info["file"]
    if dst.exists():
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if fn.suffix == ".zip":
        subprocess.run(["unzip", "-q", str(fn), "-d", str(dst)], check=True)
        sub = [p for p in dst.iterdir()]
        return sub[0] if len(sub) == 1 and sub[0].is_dir() else dst
    with tarfile.open(fn) as t:
        t.extractall(dst)
    sub = [p for p in dst.iterdir()]
    return sub[0] if len(sub) == 1 and sub[0].is_dir() else dst


# ---------------------------------------------------------------------------------------------------
#  self-listing helpers: each returns {"command": str, "names": [...]}  (the library describing itself)
# ---------------------------------------------------------------------------------------------------
def run_target(v, argv_str, env_extra=None, cwd=None):
    """Run a built binary natively or through qemu-user for cross arches."""
    env = dict(os.environ)
    env.update(env_extra or {})
    if v.cross:
        qemu = {"aarch64": "qemu-aarch64-static", "armv7": "qemu-arm-static", "i386": "qemu-i386-static"}[v.arch]
        argv_str = f"{qemu} -L {SYSROOT[v.arch]} {argv_str}"
    r = subprocess.run(argv_str, shell=True, cwd=cwd, env=env, capture_output=True, text=True, executable="/bin/bash")
    return r.stdout + "\n" + r.stderr


def openssl_selflist(v, prefix, ver):
    binp = prefix / "bin" / "openssl"
    libdir = prefix / "lib"
    ld = {"LD_LIBRARY_PATH": f"{libdir}:{prefix}/lib64"}
    cmds = ["list -cipher-algorithms", "list -digest-algorithms", "list -public-key-algorithms"]
    if ver.startswith("3"):
        cmds += ["list -mac-algorithms", "list -kdf-algorithms", "list -key-managers", "list -signature-algorithms", "list -kem-algorithms", "list -asymcipher-algorithms", "list -key-exchange-algorithms", "list -random-generators"]
    names = []
    for c in cmds:
        out = run_target(v, f"{binp} {c}", ld)
        for line in out.splitlines():
            line = line.split(" @ ")[0].split(" => ")[0].split(" provided by ")[0].strip()
            line = line.strip("{}").strip()
            for tok in re.split(r"[,\s]+", line):
                tok = tok.strip()
                if tok and not re.fullmatch(r"[\d.]+", tok) and tok not in ("=", "=>", "@", "default", "legacy", "fips", "base") and not tok.endswith(":"):
                    names.append(tok)
    out = run_target(v, f"{binp} ecparam -list_curves", ld)
    for line in out.splitlines():
        m = re.match(r"\s+(\S+)\s*:", line)
        if m:
            names.append(m.group(1))
    return {"command": f"openssl {'; openssl '.join(cmds)}; openssl ecparam -list_curves (run via {'qemu-user' if v.cross else 'native'})", "names": sorted(set(names))}


def libressl_selflist(v, prefix):
    binp = prefix / "bin" / "openssl"
    ld = {"LD_LIBRARY_PATH": f"{prefix}/lib"}
    names = []
    for c in ["list-cipher-algorithms", "list-message-digest-algorithms", "list-public-key-algorithms"]:
        out = run_target(v, f"{binp} {c}", ld)
        for line in out.splitlines():
            line = line.split("=>")[0].split(" ")[0].strip().strip(",")
            names.append(line) if line else None
            # "DES-EDE3-CBC" / "RSA-SHA256"
    out = run_target(v, f"{binp} ecparam -list_curves", ld)
    for line in out.splitlines():
        m = re.match(r"\s+(\S+)\s*:", line)
        if m:
            names.append(m.group(1))
    return {"command": "libressl openssl list-cipher-algorithms / list-message-digest-algorithms / list-public-key-algorithms / ecparam -list_curves", "names": sorted(set(n for n in names if n))}


def header_defines(path, prefix_re):
    names = []
    for line in Path(path).read_text(errors="ignore").splitlines():
        m = re.match(r"\s*#\s*define\s+(" + prefix_re + r")\b", line)
        if m:
            names.append(m.group(1))
    return names


# ---------------------------------------------------------------------------------------------------
#  recipes
# ---------------------------------------------------------------------------------------------------
def build_openssl(v, name, prefix, log):
    ver = LOCK[name]["version"]
    src = extract(name, WORK / f"{name}-{v.name}")
    asm = "" if v.hw else " no-asm"
    pre = f"--cross-compile-prefix={v.tp}" if (v.cross and v.cc == "gcc") else ""
    extra = "no-docs " if ver.startswith("3") else ""
    cfg = f"{'CC=gcc AR=ar RANLIB=ranlib' if (v.cross and v.cc == 'gcc') else 'CC=' + v.CC} ./Configure {v.ossl} shared {extra}no-tests{asm} --prefix={prefix} --openssldir={prefix}/ssl {pre} {v.cflags}"
    if ver.startswith("3.5"):
        pass
    if ver.startswith("1.1.1") and v.arch == "i386" and v.cc == "clang":
        raise RuntimeError("skip")
    sh(cfg, src, v, log)
    sh(f"make -j{JOBS}", src, v, log)
    sh("make install_sw", src, v, log)
    (prefix / "lib").mkdir(exist_ok=True)
    for d in ("lib64",):
        if (prefix / d).exists():
            for f in (prefix / d).glob("lib*"):
                shutil.move(str(f), str(prefix / "lib" / f.name)) if not (prefix / "lib" / f.name).exists() else None
    return openssl_selflist(v, prefix, ver)


def build_libressl(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    sh(f"mkdir -p b && cd b && ../configure --prefix={prefix} --host={v.host} --enable-static --enable-shared --disable-tests CFLAGS='{v.cflags}'" , src, v, log)
    sh(f"make -C b -j{JOBS}", src, v, log)
    sh("make -C b install", src, v, log)
    return libressl_selflist(v, prefix)


def build_mbedtls(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    if not v.hw:
        sh("python3 scripts/config.py unset MBEDTLS_AESNI_C && python3 scripts/config.py unset MBEDTLS_PADLOCK_C && python3 scripts/config.py unset MBEDTLS_AESCE_C", src, v, log)
    # a richer algorithm set than the default so the matrix has more to find
    sh("python3 scripts/config.py set MBEDTLS_NIST_KW_C; python3 scripts/config.py set MBEDTLS_SHA3_C; python3 scripts/config.py set MBEDTLS_MD4_C; python3 scripts/config.py set MBEDTLS_MD2_C; python3 scripts/config.py set MBEDTLS_ECP_DP_SECP256K1_ENABLED; python3 scripts/config.py set MBEDTLS_ECP_DP_BP256R1_ENABLED; python3 scripts/config.py set MBEDTLS_ECP_DP_BP384R1_ENABLED; python3 scripts/config.py set MBEDTLS_ECP_DP_BP512R1_ENABLED; python3 scripts/config.py set MBEDTLS_ECP_DP_CURVE25519_ENABLED; python3 scripts/config.py set MBEDTLS_ECP_DP_CURVE448_ENABLED; python3 scripts/config.py set MBEDTLS_XTEA_C 2>/dev/null; true", src, v, log)
    sysn = "-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=" + {"aarch64": "aarch64", "armv7": "arm", "i386": "i686", "x86_64": "x86_64"}[v.arch]
    cc = f"-DCMAKE_C_COMPILER={v.CC}"
    sh(f"cmake -S . -B _b -G Ninja {sysn} {cc} -DCMAKE_C_FLAGS='{v.cflags}' -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF -DUSE_SHARED_MBEDTLS_LIBRARY=ON -DUSE_STATIC_MBEDTLS_LIBRARY=ON -DCMAKE_BUILD_TYPE=None -DCMAKE_INSTALL_PREFIX={prefix} -DMBEDTLS_FATAL_WARNINGS=OFF", src, v, log)
    sh("cmake --build _b && cmake --install _b", src, v, log)
    cfg = src / "include/mbedtls/mbedtls_config.h"
    names = header_defines(cfg, r"MBEDTLS_[A-Z0-9_]+(?:_C|_ENABLED)")
    return {"command": "active #define MBEDTLS_*_C / MBEDTLS_ECP_DP_*_ENABLED in include/mbedtls/mbedtls_config.h after scripts/config.py edits", "names": sorted(set(names))}


def build_wolfssl(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    sh("./autogen.sh", src, v, log)
    hw = "--enable-intelasm --enable-aesni" if (v.hw and v.arch in ("x86_64", "i386")) else ("--enable-armasm" if (v.hw and v.arch == "aarch64") else "")
    flags = ("--enable-keygen --enable-aesgcm --enable-aesccm --enable-aesctr --enable-aesofb --enable-aescfb --enable-aeskeywrap --enable-aessiv --enable-xts --enable-camellia --enable-arc4 --enable-des3 --enable-md4 --enable-md2 "
             "--enable-ripemd --enable-blake2 --enable-blake2s --enable-sha3 --enable-shake128 --enable-shake256 --enable-sha224 --enable-sha512 --enable-chacha --enable-xchacha --enable-poly1305 --enable-curve25519 --enable-ed25519 --enable-curve448 --enable-ed448 "
             "--enable-ecc --enable-brainpool --enable-ecccustcurves --enable-dh --enable-dsa --enable-hkdf --enable-pwdbased --enable-scrypt --enable-cmac --enable-siphash "
             "--enable-tls13 --enable-tlsv10 --enable-oldtls --enable-sslv3")
    helptxt = subprocess.run("./configure --help", shell=True, cwd=src, capture_output=True, text=True).stdout
    flags = " ".join(f for f in (flags + " " + hw).split() if re.search(re.escape(f.split("=")[0]) + r"(?![\w-])", helptxt))
    sh(f"./configure --host={v.host} --prefix={prefix} --enable-static --enable-shared --disable-examples {flags} CC='{v.CC}' CFLAGS='{v.cflags}'", src, v, log)
    sh(f"make -j{JOBS}", src, v, log)
    sh("make install", src, v, log)
    names = []
    t = src / "wolfcrypt/test/.libs/testwolfcrypt"
    if not t.exists():
        t = src / "wolfcrypt/test/testwolfcrypt"
    out = run_target(v, f"{t}", {"LD_LIBRARY_PATH": f"{src}/src/.libs"}, cwd=src)
    for line in out.splitlines():
        m = re.match(r"\s*(.+?)\s+test\s+passed", line)
        if m:
            names.append(m.group(1).strip())
    return {"command": "wolfcrypt/test/testwolfcrypt (the library's own self-test run lists each algorithm it exercised)", "names": sorted(set(names))}


def build_libsodium(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    asm = "" if v.hw else "--disable-asm"
    sh(f"./configure --host={v.host} --prefix={prefix} --enable-static --enable-shared {asm} CC='{v.CC}' CFLAGS='{v.cflags}'", src, v, log)
    sh(f"make -j{JOBS}", src, v, log)
    sh("make install", src, v, log)
    inc = prefix / "include/sodium"
    names = sorted(p.stem for p in inc.glob("crypto_*.h"))
    return {"command": "ls include/sodium/crypto_*.h of the installed build", "names": names}


def build_gcrypt(v, name, prefix, log):
    gpg = extract("libgpg-error-1.50", WORK / f"gpgerr-{v.name}")
    sh(f"./configure --host={v.host} --prefix={prefix} --enable-static --enable-shared --disable-doc --disable-tests --disable-nls --disable-languages CC='{v.CC}' CFLAGS='{v.cflags}'", gpg, v, log)
    sh(f"make -j{JOBS} && make install", gpg, v, log)
    src = extract(name, WORK / f"{name}-{v.name}")
    hw = "" if v.hw else "--disable-asm"
    sh(f"./configure --host={v.host} --prefix={prefix} --with-libgpg-error-prefix={prefix} --enable-static --enable-shared --disable-doc {hw} CC='{v.CC}' CFLAGS='{v.cflags}'", src, v, log)
    sh(f"make -j{JOBS} && make install", src, v, log)
    # self-listing through the library's own API
    prog = WORK / f"gcry_list-{v.name}.c"
    prog.write_text(r'''#include <stdio.h>
#include <gcrypt.h>
int main(void){ gcry_check_version(NULL); const char*n; int i;
 for(i=1;i<500;i++){ if(gcry_cipher_test_algo(i)==0 && (n=gcry_cipher_algo_name(i)) && *n && n[0]!='?') printf("cipher %s\n",n);}
 for(i=1;i<500;i++){ if(gcry_md_test_algo(i)==0 && (n=gcry_md_algo_name(i)) && *n && n[0]!='?') printf("md %s\n",n);}
 for(i=1;i<500;i++){ if(gcry_pk_test_algo(i)==0 && (n=gcry_pk_algo_name(i)) && *n && n[0]!='?') printf("pk %s\n",n);}
 for(i=1;i<500;i++){ if(gcry_mac_test_algo(i)==0 && (n=gcry_mac_algo_name(i)) && *n && n[0]!='?') printf("mac %s\n",n);}
 return 0;}''')
    exe = WORK / f"gcry_list-{v.name}"
    sh(f"{v.CC} -I{prefix}/include {prog} -o {exe} -L{prefix}/lib -lgcrypt -lgpg-error -Wl,-rpath,{prefix}/lib", WORK, v, log)
    out = run_target(v, str(exe), {"LD_LIBRARY_PATH": f"{prefix}/lib"})
    names = [l.split(" ", 1)[1].strip() for l in out.splitlines() if l.startswith(("cipher ", "md ", "pk ", "mac "))]
    return {"command": "program calling gcry_{cipher,md,pk,mac}_test_algo/_algo_name over algorithm ids 1..499 (the library's own API)", "names": sorted(set(names))}


def build_nettle(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    mini = "--enable-mini-gmp" if v.cross else ""
    hw = "" if v.hw else "--disable-assembler"
    sh(f"./configure --host={v.host} --prefix={prefix} --libdir={prefix}/lib --enable-static --enable-shared --disable-documentation {mini} {hw} CC='{v.CC}' CFLAGS='{v.cflags}'", src, v, log)
    sh(f"make -j{JOBS} && make install", src, v, log)
    prog = WORK / f"nettle_list-{v.name}.c"
    prog.write_text(r'''#include <stdio.h>
#include <nettle/nettle-meta.h>
int main(void){ const struct nettle_cipher * const *c; const struct nettle_hash * const *h; const struct nettle_aead * const *a; const struct nettle_mac * const *m;
 for(c=nettle_get_ciphers();*c;c++) printf("cipher %s\n",(*c)->name);
 for(h=nettle_get_hashes();*h;h++) printf("hash %s\n",(*h)->name);
 for(a=nettle_get_aeads();*a;a++) printf("aead %s\n",(*a)->name);
 for(m=nettle_get_macs();*m;m++) printf("mac %s\n",(*m)->name); return 0;}''')
    exe = WORK / f"nettle_list-{v.name}"
    sh(f"{v.CC} -I{prefix}/include {prog} -o {exe} -L{prefix}/lib -lnettle -Wl,-rpath,{prefix}/lib", WORK, v, log)
    out = run_target(v, str(exe), {"LD_LIBRARY_PATH": f"{prefix}/lib"})
    names = [l.split(" ", 1)[1].strip() for l in out.splitlines() if " " in l]
    return {"command": "program iterating nettle_get_ciphers/hashes/aeads/macs() (the library's own meta tables)", "names": sorted(set(names))}


def build_botan(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    cc = "gcc" if v.cc == "gcc" else "clang"
    ccbin = f"--cc-bin={v.CXX}"
    cpu = {"x86_64": "x86_64", "aarch64": "aarch64", "armv7": "armv7", "i386": "x86_32"}[v.arch]
    hw = "" if v.hw else "--disable-modules=aes_ni,aes_armv8,sha1_x86,sha2_32_x86,sha2_32_armv8,sha1_armv8,clmul_cpu,clmul_ssse3,aes_vperm,sha3_bmi2 --no-autoload-nothing"
    hw = hw.replace(" --no-autoload-nothing", "")
    mode = {"O0": "--debug-mode", "Os": "--optimize-for-size"}.get(v.opt, "")
    sh(f"python3 configure.py --cc={cc} {ccbin} --cpu={cpu} --os=linux --prefix={prefix} {mode} {hw} --extra-cxxflags='{v.cflags}' --without-documentation --disable-modules=compression --build-targets=shared,static", src, v, log)
    sh(f"make -j{JOBS} libs && make install", src, v, log)
    bh = src / "build/include/public/botan/build.h"
    names = header_defines(bh, r"BOTAN_HAS_[A-Z0-9_]+")
    return {"command": "active #define BOTAN_HAS_* in build/include/public/botan/build.h of this configuration", "names": sorted(set(names))}


def build_cryptopp(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    asm = "" if v.hw else " -DCRYPTOPP_DISABLE_ASM"
    if v.cross:
        asm = " -DCRYPTOPP_DISABLE_ASM"
    sh(f"make -j{JOBS} static dynamic CXX='{v.CXX}' AR='{v.AR}' RANLIB='{v.RANLIB}' CXXFLAGS='{v.cflags} -DNDEBUG -fPIC{asm}' IS_NEON=0 IS_ARM32=0 IS_ARMV8=0", src, v, log)
    sh(f"make install PREFIX={prefix} CXX='{v.CXX}' CXXFLAGS='{v.cflags} -DNDEBUG -fPIC{asm}' IS_NEON=0", src, v, log)
    objs = sorted(p.stem for p in src.glob("*.o") if not p.stem.endswith(".export"))
    return {"command": "ls *.o of the build tree (one object file per implemented primitive)", "names": objs}


def build_tomcrypt(v, name, prefix, log):
    ltm = extract("libtommath-1.3.0", WORK / f"ltm-{v.name}")
    sh(f"make -j{JOBS} CC='{v.CC}' AR='{v.AR}' CFLAGS='{v.cflags} -fPIC -I.' libtommath.a && mkdir -p {prefix}/lib {prefix}/include && cp libtommath.a {prefix}/lib/ && cp tommath.h tommath_class.h tommath_superclass.h {prefix}/include/", ltm, v, log)
    src = extract(name, WORK / f"{name}-{v.name}")
    sh(f"make -j{JOBS} -f makefile CC='{v.CC}' AR='{v.AR}' RANLIB='{v.RANLIB}' CFLAGS='{v.cflags} -fPIC -DUSE_LTM -DLTM_DESC -I{prefix}/include -Isrc/headers' libtomcrypt.a", src, v, log)
    sh(f"cp libtomcrypt.a {prefix}/lib/ && cp src/headers/*.h {prefix}/include/ && {v.CC} -shared -o {prefix}/lib/libtomcrypt.so $(find src -name '*.o') -L{prefix}/lib -ltommath", src, v, log)
    objs = sorted({p.stem for p in src.rglob("*.o")})
    # the descriptors tables hold the library's own names; list object files as the listing
    return {"command": "ls src/**/*.o of the build tree (one object per primitive/mode)", "names": objs}


def build_liboqs(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    sysn = "-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=" + {"aarch64": "aarch64", "armv7": "arm", "i386": "i686", "x86_64": "x86_64"}[v.arch]
    opt = "" if v.hw else "-DOQS_OPT_TARGET=generic -DOQS_USE_AVX2_INSTRUCTIONS=OFF -DOQS_USE_AES_INSTRUCTIONS=OFF -DOQS_USE_SHA3_INSTRUCTIONS=OFF"
    if v.cross:
        opt = "-DOQS_OPT_TARGET=generic -DOQS_DIST_BUILD=OFF"
    for shared in ("OFF", "ON"):
        b = f"_b_{shared}"
        sh(f"cmake -S . -B {b} -G Ninja {sysn} -DCMAKE_C_COMPILER={v.CC} -DCMAKE_C_FLAGS='{v.cflags}' -DBUILD_SHARED_LIBS={shared} -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_MINIMAL_BUILD=OFF {opt} -DCMAKE_INSTALL_PREFIX={prefix}", src, v, log)
        sh(f"cmake --build {b} && cmake --install {b}", src, v, log)
    prog = WORK / f"oqs_list-{v.name}.c"
    prog.write_text(r'''#include <stdio.h>
#include <oqs/oqs.h>
int main(void){ size_t i;
 for(i=0;i<OQS_KEM_algs_length;i++){ const char*n=OQS_KEM_alg_identifier(i); if(OQS_KEM_alg_is_enabled(n)) printf("kem %s\n",n);}
 for(i=0;i<OQS_SIG_algs_length;i++){ const char*n=OQS_SIG_alg_identifier(i); if(OQS_SIG_alg_is_enabled(n)) printf("sig %s\n",n);} return 0;}''')
    exe = WORK / f"oqs_list-{v.name}"
    sh(f"{v.CC} -I{prefix}/include {prog} -o {exe} {prefix}/lib/liboqs.a -lm -lpthread", WORK, v, log)
    out = run_target(v, str(exe))
    names = [l.split(" ", 1)[1].strip() for l in out.splitlines() if l.startswith(("kem ", "sig "))]
    return {"command": "program calling OQS_KEM_alg_identifier/OQS_SIG_alg_identifier + *_alg_is_enabled over all ids (liboqs's own API)", "names": sorted(set(names))}


def build_monocypher(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    sh(f"mkdir -p {prefix}/lib {prefix}/include && {v.CC} {v.cflags} -fPIC -c src/monocypher.c src/optional/monocypher-ed25519.c -I src && {v.AR} rcs {prefix}/lib/libmonocypher.a monocypher.o monocypher-ed25519.o && {v.CC} -shared -o {prefix}/lib/libmonocypher.so monocypher.o monocypher-ed25519.o && cp src/monocypher.h src/optional/monocypher-ed25519.h {prefix}/include/", src, v, log)
    names = sorted(set(re.findall(r"\b(crypto_[a-z0-9_]+)\(", (src / "src/monocypher.h").read_text())))
    return {"command": "function prototypes declared in monocypher.h", "names": names}


def build_bearssl(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    sh(f"make -j{JOBS} CC='{v.CC}' AR='{v.AR}' LD='{v.CC}' CFLAGS='{v.cflags} -fPIC' lib", src, v, log)
    sh(f"mkdir -p {prefix}/lib {prefix}/include && cp build/libbearssl.a {prefix}/lib/ && {v.CC} -shared -o {prefix}/lib/libbearssl.so -Wl,--whole-archive build/libbearssl.a -Wl,--no-whole-archive && cp inc/*.h {prefix}/include/", src, v, log)
    names = sorted(p.stem for p in (src / "inc").glob("bearssl_*.h"))
    return {"command": "ls inc/bearssl_*.h (one public header per primitive family)", "names": names}


def build_blake3(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    c = src / "c"
    nox = "" if v.hw else "-DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512"
    srcs = "blake3.c blake3_dispatch.c blake3_portable.c"
    extra = ""
    if v.arch == "x86_64" and v.hw:
        extra = "blake3_sse2_x86-64_unix.S blake3_sse41_x86-64_unix.S blake3_avx2_x86-64_unix.S blake3_avx512_x86-64_unix.S"
    elif v.arch == "x86_64":
        nox = "-DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512"
    else:
        nox = "-DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -DBLAKE3_USE_NEON=0"
    sh(f"mkdir -p {prefix}/lib {prefix}/include && {v.CC} {v.cflags} -fPIC {nox} -c {srcs} {extra} && {v.AR} rcs {prefix}/lib/libblake3.a *.o && {v.CC} -shared -o {prefix}/lib/libblake3.so *.o && cp blake3.h {prefix}/include/", c, v, log)
    return {"command": "BLAKE3 reference C implementation: blake3.h", "names": ["BLAKE3"]}


def build_argon2(v, name, prefix, log):
    src = extract(name, WORK / f"{name}-{v.name}")
    opt = "OPTTARGET=none" if not v.hw or v.cross else ""
    sh(f"make -j{JOBS} CC='{v.CC}' AR='{v.AR}' OPTTARGET=none CFLAGS='{v.cflags} -fPIC -Iinclude -Isrc -pthread' libs 2>&1 | tail -3 ; ls", src, v, log)
    sh(f"mkdir -p {prefix}/lib {prefix}/include && cp libargon2.a {prefix}/lib/ && (cp libargon2.so* {prefix}/lib/ || true) && cp include/argon2.h {prefix}/include/", src, v, log)
    # the Makefile installs only libargon2.so.1; without the unversioned link -largon2 silently took the archive (DECISIONS D18/D19)
    sh(f"cd {prefix}/lib && [ -e libargon2.so.1 ] && ln -sf libargon2.so.1 libargon2.so || true", src, v, log)
    return {"command": "argon2 reference implementation: argon2.h (Argon2d, Argon2i, Argon2id)", "names": ["Argon2d", "Argon2i", "Argon2id"]}


def build_nocrypto(v, name, prefix, log):
    """zlib / zstd / lz4 / xz / sqlite: crypto-free libraries used as negatives."""
    src = extract(name, WORK / f"{name}-{v.name}")
    cfl = f"{v.cflags} -fPIC"
    if name.startswith("zlib"):
        sh(f"CC='{v.CC}' CFLAGS='{cfl}' ./configure --prefix={prefix} && make -j{JOBS} && make install", src, v, log)
    elif name.startswith("zstd"):
        sh(f"make -j{JOBS} -C lib CC='{v.CC}' CFLAGS='{cfl}' AR='{v.AR}' lib && mkdir -p {prefix}/lib {prefix}/include && cp lib/libzstd.a lib/libzstd.so* {prefix}/lib/ && cp lib/zstd.h {prefix}/include/", src, v, log)
    elif name.startswith("lz4"):
        sh(f"make -j{JOBS} -C lib CC='{v.CC}' CFLAGS='{cfl}' AR='{v.AR}' && mkdir -p {prefix}/lib {prefix}/include && cp lib/liblz4.a lib/liblz4.so* {prefix}/lib/ && cp lib/lz4.h {prefix}/include/", src, v, log)
    elif name.startswith("xz"):
        sh(f"./configure --host={v.host} --prefix={prefix} --disable-xz --disable-xzdec --disable-lzmadec --disable-lzmainfo --disable-scripts --disable-doc CC='{v.CC}' CFLAGS='{cfl}' && make -j{JOBS} && make install", src, v, log)
    elif name.startswith("sqlite"):
        sh(f"mkdir -p {prefix}/lib {prefix}/include && {v.CC} {cfl} -c sqlite3.c -DSQLITE_OMIT_LOAD_EXTENSION && {v.AR} rcs {prefix}/lib/libsqlite3.a sqlite3.o && {v.CC} -shared -o {prefix}/lib/libsqlite3.so sqlite3.o -lpthread -ldl -lm && cp sqlite3.h {prefix}/include/", src, v, log)
    return {"command": "crypto-free library (negative input); no algorithm listing", "names": []}


RECIPES = {
    "openssl-1.1.1w": build_openssl, "openssl-3.3.2": build_openssl, "openssl-3.5.0": build_openssl,
    "libressl-3.9.2": build_libressl, "mbedtls-3.6.2": build_mbedtls, "wolfssl-5.7.2": build_wolfssl,
    "libsodium-1.0.20": build_libsodium, "libgcrypt-1.11.0": build_gcrypt, "nettle-3.10": build_nettle,
    "botan-3.6.1": build_botan, "cryptopp-8.9.0": build_cryptopp, "libtomcrypt-1.18.2": build_tomcrypt,
    "liboqs-0.11.0": build_liboqs, "monocypher-4.0.2": build_monocypher, "bearssl-0.6": build_bearssl,
    "blake3-1.5.4": build_blake3, "argon2-20190702": build_argon2,
    "zlib-1.3.1": build_nocrypto, "zstd-1.5.6": build_nocrypto, "lz4-1.10.0": build_nocrypto, "xz-5.6.2": build_nocrypto, "sqlite-3.46.1": build_nocrypto,
}

MAIN = [f"x86_64-{cc}-{o}" for cc in ("gcc", "clang") for o in ("O2", "O0", "O3", "Os")]
CROSS = ["aarch64-gcc-O2", "armv7-gcc-O2", "i386-gcc-O2"]
HW = ["x86_64-gcc-O2-nohw"]
LTO = ["x86_64-gcc-O2-lto"]
DEFAULT_MATRIX = {
    # full optimisation/compiler axes only for the libraries that build in minutes; the large C++/autotools libraries get gcc/clang -O2, the cross arches and hw off
    "openssl-1.1.1w": MAIN[:2] + CROSS + HW + ["x86_64-gcc-O0"],
    "openssl-3.5.0": MAIN[:2] + CROSS + HW + ["x86_64-gcc-O0", "x86_64-gcc-O3", "x86_64-gcc-Os"],
    "openssl-3.3.2": MAIN[:1],
    "libressl-3.9.2": MAIN[:2] + CROSS,
    "mbedtls-3.6.2": MAIN + CROSS + HW + LTO,
    "wolfssl-5.7.2": MAIN[:2] + CROSS[:2] + HW,
    "libsodium-1.0.20": MAIN + CROSS + HW + LTO,
    "libgcrypt-1.11.0": MAIN[:2] + CROSS + HW,
    "nettle-3.10": MAIN[:2] + CROSS + HW,
    "botan-3.6.1": MAIN[:2] + HW,
    "cryptopp-8.9.0": MAIN[:2] + HW,
    "libtomcrypt-1.18.2": MAIN + CROSS + LTO,
    "liboqs-0.11.0": MAIN[:2] + HW,
    "monocypher-4.0.2": MAIN + CROSS + LTO,
    "bearssl-0.6": MAIN[:2] + CROSS,
    "blake3-1.5.4": MAIN[:2] + CROSS[:2] + HW,
    "argon2-20190702": MAIN[:2] + CROSS[:1],
    "zlib-1.3.1": MAIN[:2] + CROSS[:2] + ["x86_64-gcc-Os"],
    "zstd-1.5.6": MAIN[:2] + CROSS[:1], "lz4-1.10.0": MAIN[:2] + CROSS[:1],
    "xz-5.6.2": MAIN[:2] + CROSS[:1], "sqlite-3.46.1": MAIN[:2] + CROSS[:1],
}


def build_one(lib, vname):
    v = V(vname)
    prefix = OUT / lib / vname
    if (prefix / ".done").exists():
        return "cached"
    LOGS.mkdir(parents=True, exist_ok=True)
    log = LOGS / f"{lib}-{vname}.log"
    log.write_text("")
    if prefix.exists():
        shutil.rmtree(prefix)
    prefix.mkdir(parents=True)
    t0 = time.time()
    try:
        sl = RECIPES[lib](v, lib, prefix, log)
    except Exception as e:
        (prefix / ".failed").write_text(str(e))
        return f"FAILED {e}"
    sl.update(library=lib, variant=vname, version=LOCK[lib]["version"], source_sha256=LOCK[lib]["sha256"], seconds=round(time.time() - t0))
    (prefix / "selflist.json").write_text(json.dumps(sl, indent=1))
    (prefix / ".done").write_text("ok")
    shutil.rmtree(WORK / f"{lib}-{vname}", ignore_errors=True)
    return f"ok {sl['seconds']}s names={len(sl['names'])}"


if __name__ == "__main__":
    import fcntl
    _lock = open("/root/libs_build.lock", "w")
    try:
        fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("another libs.py build is already running")
    a = sys.argv[1:]
    if not a or a[0] == "list":
        for k, vs in DEFAULT_MATRIX.items():
            print(k, len(vs), " ".join(vs))
        sys.exit()
    libs, only = [], None
    it = iter(a[1:])
    for x in it:
        if x == "--variants":
            only = next(it).split(",")
        elif x == "--jobs":
            JOBS = int(next(it))
        else:
            libs.append(x)
    def rank(vn):
        if vn == "x86_64-gcc-O2": return 0
        if vn == "x86_64-clang-O2": return 1
        if vn.endswith("gcc-O2") and not vn.startswith("x86_64"): return 2
        if vn.endswith("nohw"): return 3
        if vn == "x86_64-gcc-O0": return 4
        if vn == "x86_64-gcc-O3": return 5
        if vn == "x86_64-gcc-Os": return 6
        if vn.endswith("lto"): return 7
        return 8
    jobs = [(rank(vn), lib, vn) for lib in (libs or list(DEFAULT_MATRIX)) for vn in DEFAULT_MATRIX[lib] if not only or vn in only]
    jobs.sort(key=lambda t: (t[0], t[1] in ("openssl-1.1.1w", "openssl-3.5.0"), t[1]))
    for _, lib, vn in jobs:
        print(f"[{time.strftime('%H:%M:%S')}] {lib} {vn} ...", flush=True)
        print("   ", build_one(lib, vn), flush=True)
