"""Pinned third-party library sources (release tarballs) and their licences.

fetch() downloads each tarball once, records its sha256 in third_party/sources.lock.json
(committed) and refuses to continue if a later download differs from the lock.
"""
import hashlib, json, os, subprocess, sys
from pathlib import Path

SOURCES = {
 "openssl-1.1.1w": dict(url="https://github.com/openssl/openssl/releases/download/OpenSSL_1_1_1w/openssl-1.1.1w.tar.gz", licence="OpenSSL (dual OpenSSL/SSLeay)", ver="1.1.1w"),
 "openssl-3.3.2": dict(url="https://github.com/openssl/openssl/releases/download/openssl-3.3.2/openssl-3.3.2.tar.gz", licence="Apache-2.0", ver="3.3.2"),
 "openssl-3.5.0": dict(url="https://github.com/openssl/openssl/releases/download/openssl-3.5.0/openssl-3.5.0.tar.gz", licence="Apache-2.0", ver="3.5.0"),
 "blake3-1.5.4": dict(url="https://github.com/BLAKE3-team/BLAKE3/archive/refs/tags/1.5.4.tar.gz", licence="CC0-1.0 OR Apache-2.0", ver="1.5.4"),
 "argon2-20190702": dict(url="https://github.com/P-H-C/phc-winner-argon2/archive/refs/tags/20190702.tar.gz", licence="CC0-1.0 OR Apache-2.0", ver="20190702"),
 "libressl-3.9.2": dict(url="https://cdn.openbsd.org/pub/OpenBSD/LibreSSL/libressl-3.9.2.tar.gz", licence="ISC/OpenSSL", ver="3.9.2"),
 "wolfssl-5.7.2": dict(url="https://github.com/wolfSSL/wolfssl/archive/refs/tags/v5.7.2-stable.tar.gz", licence="GPL-2.0-or-later (commercial dual)", ver="5.7.2"),
 "mbedtls-3.6.2": dict(url="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2", licence="Apache-2.0 OR GPL-2.0-or-later", ver="3.6.2"),
 "libsodium-1.0.20": dict(url="https://github.com/jedisct1/libsodium/releases/download/1.0.20-RELEASE/libsodium-1.0.20.tar.gz", licence="ISC", ver="1.0.20"),
 "libgpg-error-1.50": dict(url="https://gnupg.org/ftp/gcrypt/libgpg-error/libgpg-error-1.50.tar.bz2", licence="LGPL-2.1-or-later", ver="1.50"),
 "libgcrypt-1.11.0": dict(url="https://gnupg.org/ftp/gcrypt/libgcrypt/libgcrypt-1.11.0.tar.bz2", licence="LGPL-2.1-or-later", ver="1.11.0"),
 "nettle-3.10": dict(url="https://mirrors.kernel.org/gnu/nettle/nettle-3.10.tar.gz", licence="LGPL-3.0-or-later OR GPL-2.0-or-later", ver="3.10"),
 "botan-3.6.1": dict(url="https://github.com/randombit/botan/archive/refs/tags/3.6.1.tar.gz", licence="BSD-2-Clause", ver="3.6.1"),
 "cryptopp-8.9.0": dict(url="https://github.com/weidai11/cryptopp/archive/refs/tags/CRYPTOPP_8_9_0.tar.gz", licence="BSL-1.0", ver="8.9.0"),
 "libtomcrypt-1.18.2": dict(url="https://github.com/libtom/libtomcrypt/archive/refs/tags/v1.18.2.tar.gz", licence="Unlicense", ver="1.18.2"),
 "libtommath-1.3.0": dict(url="https://github.com/libtom/libtommath/archive/refs/tags/v1.3.0.tar.gz", licence="Unlicense", ver="1.3.0"),
 "liboqs-0.11.0": dict(url="https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.11.0.tar.gz", licence="MIT", ver="0.11.0"),
 "monocypher-4.0.2": dict(url="https://github.com/LoupVaillant/Monocypher/archive/refs/tags/4.0.2.tar.gz", licence="BSD-2-Clause OR CC0-1.0", ver="4.0.2"),
 "bearssl-0.6": dict(url="https://bearssl.org/bearssl-0.6.tar.gz", licence="MIT", ver="0.6"),
 "aws-lc-1.38.0": dict(url="https://github.com/aws/aws-lc/archive/refs/tags/v1.38.0.tar.gz", licence="Apache-2.0 OR ISC OR OpenSSL", ver="1.38.0"),
 "boringssl-0.20240913.0": dict(url="https://github.com/google/boringssl/archive/refs/tags/0.20240913.0.tar.gz", licence="Apache-2.0/ISC/OpenSSL", ver="0.20240913.0"),
 # no-crypto libraries (negatives)
 "zlib-1.3.1": dict(url="https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz", licence="Zlib", ver="1.3.1"),
 "zstd-1.5.6": dict(url="https://github.com/facebook/zstd/releases/download/v1.5.6/zstd-1.5.6.tar.gz", licence="BSD-3-Clause OR GPL-2.0", ver="1.5.6"),
 "lz4-1.10.0": dict(url="https://github.com/lz4/lz4/releases/download/v1.10.0/lz4-1.10.0.tar.gz", licence="BSD-2-Clause", ver="1.10.0"),
 "xz-5.6.2": dict(url="https://github.com/tukaani-project/xz/releases/download/v5.6.2/xz-5.6.2.tar.gz", licence="0BSD/LGPL", ver="5.6.2"),
 "sqlite-3.46.1": dict(url="https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip", licence="Public domain", ver="3.46.1"),
}

def fetch(dst: Path, lock_path: Path, names=None):
    dst.mkdir(parents=True, exist_ok=True)
    lock = json.loads(lock_path.read_text()) if lock_path.exists() else {}
    for name, s in SOURCES.items():
        if names and name not in names:
            continue
        fn = dst / s["url"].rsplit("/", 1)[1]
        if not fn.exists():
            r = subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(fn) + ".part", s["url"]])
            if r.returncode:
                print("FETCH FAILED", name, s["url"]); continue
            os.rename(str(fn) + ".part", fn)
        h = hashlib.sha256(fn.read_bytes()).hexdigest()
        if name in lock and lock[name]["sha256"] != h:
            sys.exit(f"{name}: sha256 changed {lock[name]['sha256']} -> {h}")
        lock[name] = dict(url=s["url"], file=fn.name, sha256=h, licence=s["licence"], version=s["ver"])
    lock_path.write_text(json.dumps(lock, indent=1, sort_keys=True) + "\n")

if __name__ == "__main__":
    fetch(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] or None)
