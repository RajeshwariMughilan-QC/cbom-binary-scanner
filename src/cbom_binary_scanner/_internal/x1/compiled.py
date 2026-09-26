"""The compiled X1 scan tables — GENERATED, do not edit by hand.

Built by `scripts/compile_x1.py` from `profiles.py`, `curves_generated.py`
and `identity_generated.py`. See that script's docstring for the precedence
between the three tiers and the three admission rules that keep the OID
index free of non-cryptographic identifiers.

Consumed by `native/oid_scanner.py`, `native/bignum_scanner.py` (via
`pipeline.py`) and `native/api_markers.py`.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.schema import (
    BigIntegerConstant,
    DetectionProfile,
    OidAttribution,
    QuantumRisk,
)

# DER content octets (tag and length stripped — the scanner recovers the
# length from the buffer) -> what a match for them means.
OID_SCAN_INDEX: dict[bytes, OidAttribution] = {
    b"(\xccE\x03\x04": OidAttribution(
        oid="1.0.9797.3.4", registry_ref="gmac", source="objects.txt:ISO/IEC 9797 — MAC algorithms"
    ),
    b"(\xcf\x06\x03\x007": OidAttribution(
        oid="1.0.10118.3.0.55", registry_ref="whirlpool", source="profile"
    ),
    b"*\x81\x1c\xcfU\x01h\x01": OidAttribution(
        oid="1.2.156.10197.1.104.1",
        registry_ref="sm4-ecb",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\x02": OidAttribution(
        oid="1.2.156.10197.1.104.2", registry_ref="sm4", source="profile"
    ),
    b"*\x81\x1c\xcfU\x01h\x03": OidAttribution(
        oid="1.2.156.10197.1.104.3",
        registry_ref="sm4-ofb",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\x04": OidAttribution(
        oid="1.2.156.10197.1.104.4",
        registry_ref="sm4-cfb",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\x05": OidAttribution(
        oid="1.2.156.10197.1.104.5",
        registry_ref="sm4-cfb1",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\x06": OidAttribution(
        oid="1.2.156.10197.1.104.6",
        registry_ref="sm4-cfb8",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\x07": OidAttribution(
        oid="1.2.156.10197.1.104.7",
        registry_ref="sm4-ctr",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\x08": OidAttribution(
        oid="1.2.156.10197.1.104.8",
        registry_ref="sm4-gcm",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\t": OidAttribution(
        oid="1.2.156.10197.1.104.9",
        registry_ref="sm4-ccm",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01h\n": OidAttribution(
        oid="1.2.156.10197.1.104.10",
        registry_ref="sm4-xts",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01\x82-": OidAttribution(
        oid="1.2.156.10197.1.301", registry_ref="sm2", source="std-curves"
    ),
    b"*\x81\x1c\xcfU\x01\x83u": OidAttribution(
        oid="1.2.156.10197.1.501",
        registry_ref="sm2-sm3",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81\x1c\xcfU\x01\x83x": OidAttribution(
        oid="1.2.156.10197.1.504",
        registry_ref="rsa-sm3",
        source="objects.txt:GM/T — Chinese commercial cryptography (SM2/SM3/SM4)",
    ),
    b"*\x81z\x01\x81_e\x82\x00\x01": OidAttribution(
        oid="1.2.250.1.223.101.256.1", registry_ref="frp256v1", source="std-curves"
    ),
    b"*\x83\x08\x8c\x9aK=\x01\x01\x01\x02": OidAttribution(
        oid="1.2.392.200011.61.1.1.1.2", registry_ref="camellia", source="profile"
    ),
    b"*\x83\x08\x8c\x9aK=\x01\x01\x01\x03": OidAttribution(
        oid="1.2.392.200011.61.1.1.1.3",
        registry_ref="camellia-192-cbc",
        source="objects.txt:NTT — Camellia",
    ),
    b"*\x83\x08\x8c\x9aK=\x01\x01\x01\x04": OidAttribution(
        oid="1.2.392.200011.61.1.1.1.4",
        registry_ref="camellia-256-cbc",
        source="objects.txt:NTT — Camellia",
    ),
    b"*\x83\x08\x8c\x9aK=\x01\x01\x03\x02": OidAttribution(
        oid="1.2.392.200011.61.1.1.3.2",
        registry_ref="camellia128-wrap",
        source="objects.txt:NTT — Camellia",
    ),
    b"*\x83\x08\x8c\x9aK=\x01\x01\x03\x03": OidAttribution(
        oid="1.2.392.200011.61.1.1.3.3",
        registry_ref="camellia192-wrap",
        source="objects.txt:NTT — Camellia",
    ),
    b"*\x83\x08\x8c\x9aK=\x01\x01\x03\x04": OidAttribution(
        oid="1.2.392.200011.61.1.1.3.4",
        registry_ref="camellia256-wrap",
        source="objects.txt:NTT — Camellia",
    ),
    b"*\x83\x1a\x8c\x9aD\x01\x03": OidAttribution(
        oid="1.2.410.200004.1.3", registry_ref="seed-ecb", source="objects.txt:KISA — SEED/HAS-160"
    ),
    b"*\x83\x1a\x8c\x9aD\x01\x04": OidAttribution(
        oid="1.2.410.200004.1.4", registry_ref="seed", source="profile"
    ),
    b"*\x83\x1a\x8c\x9aD\x01\x05": OidAttribution(
        oid="1.2.410.200004.1.5", registry_ref="seed-cfb", source="objects.txt:KISA — SEED/HAS-160"
    ),
    b"*\x83\x1a\x8c\x9aD\x01\x06": OidAttribution(
        oid="1.2.410.200004.1.6", registry_ref="seed-ofb", source="objects.txt:KISA — SEED/HAS-160"
    ),
    b"*\x85\x03\x02\x02\x03": OidAttribution(
        oid="1.2.643.2.2.3",
        registry_ref="gostr3411-94-with-gostr3410-2001",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x04": OidAttribution(
        oid="1.2.643.2.2.4",
        registry_ref="gostr3411-94-with-gostr3410-94",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\t": OidAttribution(
        oid="1.2.643.2.2.9",
        registry_ref="md_gost94",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\n": OidAttribution(
        oid="1.2.643.2.2.10",
        registry_ref="hmacgostr3411-94",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x0e\x00": OidAttribution(
        oid="1.2.643.2.2.14.0",
        registry_ref="gost28147-89-none-keymeshing",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x0e\x01": OidAttribution(
        oid="1.2.643.2.2.14.1",
        registry_ref="gost28147-89-cryptopro-keymeshing",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x13": OidAttribution(
        oid="1.2.643.2.2.19",
        registry_ref="gost2001",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x14\x01": OidAttribution(
        oid="1.2.643.2.2.20.1",
        registry_ref="gostr3410-94-a",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x14\x02": OidAttribution(
        oid="1.2.643.2.2.20.2",
        registry_ref="gostr3410-94-abis",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x14\x03": OidAttribution(
        oid="1.2.643.2.2.20.3",
        registry_ref="gostr3410-94-b",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x14\x04": OidAttribution(
        oid="1.2.643.2.2.20.4",
        registry_ref="gostr3410-94-bbis",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x15": OidAttribution(
        oid="1.2.643.2.2.21",
        registry_ref="gost89",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x16": OidAttribution(
        oid="1.2.643.2.2.22",
        registry_ref="gost-mac",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x17": OidAttribution(
        oid="1.2.643.2.2.23",
        registry_ref="prf-gostr3411-94",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1e\x00": OidAttribution(
        oid="1.2.643.2.2.30.0",
        registry_ref="gostr3411-94-testparamset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1e\x01": OidAttribution(
        oid="1.2.643.2.2.30.1",
        registry_ref="gostr3411-94-cryptoproparamset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x00": OidAttribution(
        oid="1.2.643.2.2.31.0",
        registry_ref="gost28147-89-testparamset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x01": OidAttribution(
        oid="1.2.643.2.2.31.1",
        registry_ref="gost28147-89-cryptopro-a-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x02": OidAttribution(
        oid="1.2.643.2.2.31.2",
        registry_ref="gost28147-89-cryptopro-b-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x03": OidAttribution(
        oid="1.2.643.2.2.31.3",
        registry_ref="gost28147-89-cryptopro-c-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x04": OidAttribution(
        oid="1.2.643.2.2.31.4",
        registry_ref="gost28147-89-cryptopro-d-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x05": OidAttribution(
        oid="1.2.643.2.2.31.5",
        registry_ref="gost28147-89-cryptopro-oscar-1-1-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x06": OidAttribution(
        oid="1.2.643.2.2.31.6",
        registry_ref="gost28147-89-cryptopro-oscar-1-0-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02\x1f\x07": OidAttribution(
        oid="1.2.643.2.2.31.7",
        registry_ref="gost28147-89-cryptopro-ric-1-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02 \x00": OidAttribution(
        oid="1.2.643.2.2.32.0",
        registry_ref="gostr3410-94-testparamset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02 \x02": OidAttribution(
        oid="1.2.643.2.2.32.2",
        registry_ref="gostr3410-94-cryptopro-a-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02 \x03": OidAttribution(
        oid="1.2.643.2.2.32.3",
        registry_ref="gostr3410-94-cryptopro-b-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02 \x04": OidAttribution(
        oid="1.2.643.2.2.32.4",
        registry_ref="gostr3410-94-cryptopro-c-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02 \x05": OidAttribution(
        oid="1.2.643.2.2.32.5",
        registry_ref="gostr3410-94-cryptopro-d-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02!\x01": OidAttribution(
        oid="1.2.643.2.2.33.1",
        registry_ref="gostr3410-94-cryptopro-xcha-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02!\x02": OidAttribution(
        oid="1.2.643.2.2.33.2",
        registry_ref="gostr3410-94-cryptopro-xchb-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02!\x03": OidAttribution(
        oid="1.2.643.2.2.33.3",
        registry_ref="gostr3410-94-cryptopro-xchc-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02#\x00": OidAttribution(
        oid="1.2.643.2.2.35.0",
        registry_ref="gostr3410-2001-testparamset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02#\x01": OidAttribution(
        oid="1.2.643.2.2.35.1",
        registry_ref="gostr3410-2001-cryptopro-a-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02#\x02": OidAttribution(
        oid="1.2.643.2.2.35.2",
        registry_ref="gostr3410-2001-cryptopro-b-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02#\x03": OidAttribution(
        oid="1.2.643.2.2.35.3",
        registry_ref="gostr3410-2001-cryptopro-c-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02$\x00": OidAttribution(
        oid="1.2.643.2.2.36.0",
        registry_ref="gostr3410-2001-cryptopro-xcha-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02$\x01": OidAttribution(
        oid="1.2.643.2.2.36.1",
        registry_ref="gostr3410-2001-cryptopro-xchb-paramset",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02b": OidAttribution(
        oid="1.2.643.2.2.98",
        registry_ref="gostr3410-2001dh",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x02\x02c": OidAttribution(
        oid="1.2.643.2.2.99",
        registry_ref="gostr3410-94dh",
        source="objects.txt:GOST R 34.10-2001 / CryptoPro",
    ),
    b"*\x85\x03\x07\x01\x01\x01\x01": OidAttribution(
        oid="1.2.643.7.1.1.1.1",
        registry_ref="gost2012_256",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x01\x02": OidAttribution(
        oid="1.2.643.7.1.1.1.2",
        registry_ref="gost2012_512",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x02\x02": OidAttribution(
        oid="1.2.643.7.1.1.2.2",
        registry_ref="md_gost12_256",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x02\x03": OidAttribution(
        oid="1.2.643.7.1.1.2.3",
        registry_ref="md_gost12_512",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x03\x02": OidAttribution(
        oid="1.2.643.7.1.1.3.2",
        registry_ref="tc26-signwithdigest-gost3410-2012-256",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x03\x03": OidAttribution(
        oid="1.2.643.7.1.1.3.3",
        registry_ref="tc26-signwithdigest-gost3410-2012-512",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x04\x01": OidAttribution(
        oid="1.2.643.7.1.1.4.1",
        registry_ref="tc26-hmac-gost-3411-2012-256",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x04\x02": OidAttribution(
        oid="1.2.643.7.1.1.4.2",
        registry_ref="tc26-hmac-gost-3411-2012-512",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x05\x01\x01": OidAttribution(
        oid="1.2.643.7.1.1.5.1.1",
        registry_ref="magma-ctr-acpkm",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x05\x01\x02": OidAttribution(
        oid="1.2.643.7.1.1.5.1.2",
        registry_ref="magma-ctr-acpkm-omac",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x05\x02\x01": OidAttribution(
        oid="1.2.643.7.1.1.5.2.1",
        registry_ref="kuznyechik-ctr-acpkm",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x05\x02\x02": OidAttribution(
        oid="1.2.643.7.1.1.5.2.2",
        registry_ref="kuznyechik-ctr-acpkm-omac",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x06\x01": OidAttribution(
        oid="1.2.643.7.1.1.6.1",
        registry_ref="tc26-agreement-gost-3410-2012-256",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x06\x02": OidAttribution(
        oid="1.2.643.7.1.1.6.2",
        registry_ref="tc26-agreement-gost-3410-2012-512",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x07\x01\x01": OidAttribution(
        oid="1.2.643.7.1.1.7.1.1",
        registry_ref="magma-kexp15",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x01\x07\x02\x01": OidAttribution(
        oid="1.2.643.7.1.1.7.2.1",
        registry_ref="kuznyechik-kexp15",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x01\x01": OidAttribution(
        oid="1.2.643.7.1.2.1.1.1",
        registry_ref="tc26-gost-3410-2012-256-paramseta",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x01\x02": OidAttribution(
        oid="1.2.643.7.1.2.1.1.2",
        registry_ref="tc26-gost-3410-2012-256-paramsetb",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x01\x03": OidAttribution(
        oid="1.2.643.7.1.2.1.1.3",
        registry_ref="tc26-gost-3410-2012-256-paramsetc",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x01\x04": OidAttribution(
        oid="1.2.643.7.1.2.1.1.4",
        registry_ref="tc26-gost-3410-2012-256-paramsetd",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x02\x00": OidAttribution(
        oid="1.2.643.7.1.2.1.2.0",
        registry_ref="tc26-gost-3410-2012-512-paramsettest",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x02\x01": OidAttribution(
        oid="1.2.643.7.1.2.1.2.1",
        registry_ref="tc26-gost-3410-2012-512-paramseta",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x02\x02": OidAttribution(
        oid="1.2.643.7.1.2.1.2.2",
        registry_ref="tc26-gost-3410-2012-512-paramsetb",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x01\x02\x03": OidAttribution(
        oid="1.2.643.7.1.2.1.2.3",
        registry_ref="tc26-gost-3410-2012-512-paramsetc",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x02": OidAttribution(
        oid="1.2.643.7.1.2.2",
        registry_ref="tc26-digest-constants",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x85\x03\x07\x01\x02\x05\x01\x01": OidAttribution(
        oid="1.2.643.7.1.2.5.1.1",
        registry_ref="tc26-gost-28147-param-z",
        source="objects.txt:GOST R 34.10-2012 / TC26",
    ),
    b"*\x86H\x86\xf6}\x07B\n": OidAttribution(
        oid="1.2.840.113533.7.66.10", registry_ref="cast5", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x01": OidAttribution(
        oid="1.2.840.113549.1.1.1", registry_ref="rsa", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x02": OidAttribution(
        oid="1.2.840.113549.1.1.2",
        registry_ref="rsa-md2",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x03": OidAttribution(
        oid="1.2.840.113549.1.1.3",
        registry_ref="rsa-md4",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x04": OidAttribution(
        oid="1.2.840.113549.1.1.4",
        registry_ref="rsa-md5",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x05": OidAttribution(
        oid="1.2.840.113549.1.1.5",
        registry_ref="rsa-sha1",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x06": OidAttribution(
        oid="1.2.840.113549.1.1.6",
        registry_ref="rsaoaepencryptionset",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x07": OidAttribution(
        oid="1.2.840.113549.1.1.7", registry_ref="rsa-oaep", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x08": OidAttribution(
        oid="1.2.840.113549.1.1.8",
        registry_ref="mgf1",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\t": OidAttribution(
        oid="1.2.840.113549.1.1.9",
        registry_ref="pspecified",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\n": OidAttribution(
        oid="1.2.840.113549.1.1.10", registry_ref="rsa-pss", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x0b": OidAttribution(
        oid="1.2.840.113549.1.1.11",
        registry_ref="rsa-sha256",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x0c": OidAttribution(
        oid="1.2.840.113549.1.1.12",
        registry_ref="rsa-sha384",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\r": OidAttribution(
        oid="1.2.840.113549.1.1.13",
        registry_ref="rsa-sha512",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x0e": OidAttribution(
        oid="1.2.840.113549.1.1.14",
        registry_ref="rsa-sha224",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x0f": OidAttribution(
        oid="1.2.840.113549.1.1.15",
        registry_ref="rsa-sha512/224",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x01\x10": OidAttribution(
        oid="1.2.840.113549.1.1.16",
        registry_ref="rsa-sha512/256",
        source="objects.txt:RFC 8017 / PKCS#1 — RSA signature and encryption schemes",
    ),
    b"*\x86H\x86\xf7\r\x01\x03\x01": OidAttribution(
        oid="1.2.840.113549.1.3.1",
        registry_ref="finite-field-diffie-hellman",
        source="collision:modp-group-14+modp-group-16",
    ),
    b"*\x86H\x86\xf7\r\x01\x05\x01": OidAttribution(
        oid="1.2.840.113549.1.5.1",
        registry_ref="pbe-md2-des",
        source="objects.txt:RFC 8018 / PKCS#5 — password-based KDFs",
    ),
    b"*\x86H\x86\xf7\r\x01\x05\x03": OidAttribution(
        oid="1.2.840.113549.1.5.3",
        registry_ref="pbe-md5-des",
        source="objects.txt:RFC 8018 / PKCS#5 — password-based KDFs",
    ),
    b"*\x86H\x86\xf7\r\x01\x05\x04": OidAttribution(
        oid="1.2.840.113549.1.5.4",
        registry_ref="pbe-md2-rc2-64",
        source="objects.txt:RFC 8018 / PKCS#5 — password-based KDFs",
    ),
    b"*\x86H\x86\xf7\r\x01\x05\x06": OidAttribution(
        oid="1.2.840.113549.1.5.6",
        registry_ref="pbe-md5-rc2-64",
        source="objects.txt:RFC 8018 / PKCS#5 — password-based KDFs",
    ),
    b"*\x86H\x86\xf7\r\x01\x05\n": OidAttribution(
        oid="1.2.840.113549.1.5.10",
        registry_ref="pbe-sha1-des",
        source="objects.txt:RFC 8018 / PKCS#5 — password-based KDFs",
    ),
    b"*\x86H\x86\xf7\r\x01\x05\x0b": OidAttribution(
        oid="1.2.840.113549.1.5.11",
        registry_ref="pbe-sha1-rc2-64",
        source="objects.txt:RFC 8018 / PKCS#5 — password-based KDFs",
    ),
    b"*\x86H\x86\xf7\r\x01\x05\x0c": OidAttribution(
        oid="1.2.840.113549.1.5.12", registry_ref="pbkdf2", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x02\x02": OidAttribution(
        oid="1.2.840.113549.2.2",
        registry_ref="md2",
        source="objects.txt:PKCS — digestAlgorithm (MD2/MD4/MD5, HMAC-SHA*)",
    ),
    b"*\x86H\x86\xf7\r\x02\x04": OidAttribution(
        oid="1.2.840.113549.2.4", registry_ref="md4", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x02\x05": OidAttribution(
        oid="1.2.840.113549.2.5", registry_ref="md5", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x03\x02": OidAttribution(
        oid="1.2.840.113549.3.2", registry_ref="rc2", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x03\x04": OidAttribution(
        oid="1.2.840.113549.3.4", registry_ref="rc4", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x03\x07": OidAttribution(
        oid="1.2.840.113549.3.7", registry_ref="des-ede3-cbc", source="profile"
    ),
    b"*\x86H\x86\xf7\r\x03\x08": OidAttribution(
        oid="1.2.840.113549.3.8",
        registry_ref="rc5-cbc",
        source="objects.txt:PKCS — encryptionAlgorithm (RC2/RC4/DES/3DES)",
    ),
    b"*\x86H\x86\xf7\r\x03\n": OidAttribution(
        oid="1.2.840.113549.3.10",
        registry_ref="des-cdmf",
        source="objects.txt:PKCS — encryptionAlgorithm (RC2/RC4/DES/3DES)",
    ),
    b"*\x86H\xce8\x02\x01": OidAttribution(
        oid="1.2.840.10040.2.1",
        registry_ref="holdinstructionnone",
        source="objects.txt:ANSI X9.57 — DSA",
    ),
    b"*\x86H\xce8\x02\x02": OidAttribution(
        oid="1.2.840.10040.2.2",
        registry_ref="holdinstructioncallissuer",
        source="objects.txt:ANSI X9.57 — DSA",
    ),
    b"*\x86H\xce8\x02\x03": OidAttribution(
        oid="1.2.840.10040.2.3",
        registry_ref="holdinstructionreject",
        source="objects.txt:ANSI X9.57 — DSA",
    ),
    b"*\x86H\xce8\x04\x01": OidAttribution(
        oid="1.2.840.10040.4.1", registry_ref="dsa", source="profile"
    ),
    b"*\x86H\xce8\x04\x03": OidAttribution(
        oid="1.2.840.10040.4.3", registry_ref="dsa-sha1", source="objects.txt:ANSI X9.57 — DSA"
    ),
    b"*\x86H\xce=\x01\x01": OidAttribution(
        oid="1.2.840.10045.1.1",
        registry_ref="prime-field",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x01\x02\x03\x01": OidAttribution(
        oid="1.2.840.10045.1.2.3.1",
        registry_ref="onbasis",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x01\x02\x03\x02": OidAttribution(
        oid="1.2.840.10045.1.2.3.2",
        registry_ref="tpbasis",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x01\x02\x03\x03": OidAttribution(
        oid="1.2.840.10045.1.2.3.3",
        registry_ref="ppbasis",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x02\x01": OidAttribution(
        oid="1.2.840.10045.2.1",
        registry_ref="ecpublickey",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x03\x00\x01": OidAttribution(
        oid="1.2.840.10045.3.0.1", registry_ref="c2pnb163v1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x02": OidAttribution(
        oid="1.2.840.10045.3.0.2", registry_ref="c2pnb163v2", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x03": OidAttribution(
        oid="1.2.840.10045.3.0.3", registry_ref="c2pnb163v3", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x04": OidAttribution(
        oid="1.2.840.10045.3.0.4", registry_ref="c2pnb176w1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x05": OidAttribution(
        oid="1.2.840.10045.3.0.5", registry_ref="c2tnb191v1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x06": OidAttribution(
        oid="1.2.840.10045.3.0.6", registry_ref="c2tnb191v2", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x07": OidAttribution(
        oid="1.2.840.10045.3.0.7", registry_ref="c2tnb191v3", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x08": OidAttribution(
        oid="1.2.840.10045.3.0.8", registry_ref="c2onb191v4", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\t": OidAttribution(
        oid="1.2.840.10045.3.0.9", registry_ref="c2onb191v5", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\n": OidAttribution(
        oid="1.2.840.10045.3.0.10", registry_ref="c2pnb208w1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x0b": OidAttribution(
        oid="1.2.840.10045.3.0.11", registry_ref="c2tnb239v1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x0c": OidAttribution(
        oid="1.2.840.10045.3.0.12", registry_ref="c2tnb239v2", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\r": OidAttribution(
        oid="1.2.840.10045.3.0.13", registry_ref="c2tnb239v3", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x0e": OidAttribution(
        oid="1.2.840.10045.3.0.14", registry_ref="c2onb239v4", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x0f": OidAttribution(
        oid="1.2.840.10045.3.0.15", registry_ref="c2onb239v5", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x10": OidAttribution(
        oid="1.2.840.10045.3.0.16", registry_ref="c2pnb272w1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x11": OidAttribution(
        oid="1.2.840.10045.3.0.17", registry_ref="c2pnb304w1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x12": OidAttribution(
        oid="1.2.840.10045.3.0.18", registry_ref="c2tnb359v1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x13": OidAttribution(
        oid="1.2.840.10045.3.0.19", registry_ref="c2pnb368w1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x00\x14": OidAttribution(
        oid="1.2.840.10045.3.0.20", registry_ref="c2tnb431r1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x01\x01": OidAttribution(
        oid="1.2.840.10045.3.1.1", registry_ref="p-192", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x01\x02": OidAttribution(
        oid="1.2.840.10045.3.1.2", registry_ref="prime192v2", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x01\x03": OidAttribution(
        oid="1.2.840.10045.3.1.3", registry_ref="prime192v3", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x01\x04": OidAttribution(
        oid="1.2.840.10045.3.1.4", registry_ref="prime239v1", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x01\x05": OidAttribution(
        oid="1.2.840.10045.3.1.5", registry_ref="prime239v2", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x01\x06": OidAttribution(
        oid="1.2.840.10045.3.1.6", registry_ref="prime239v3", source="std-curves"
    ),
    b"*\x86H\xce=\x03\x01\x07": OidAttribution(
        oid="1.2.840.10045.3.1.7", registry_ref="secp256r1", source="profile"
    ),
    b"*\x86H\xce=\x04\x01": OidAttribution(
        oid="1.2.840.10045.4.1",
        registry_ref="ecdsa-with-sha1",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x04\x02": OidAttribution(
        oid="1.2.840.10045.4.2",
        registry_ref="ecdsa-with-recommended",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x04\x03\x01": OidAttribution(
        oid="1.2.840.10045.4.3.1",
        registry_ref="ecdsa-with-sha224",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x04\x03\x02": OidAttribution(
        oid="1.2.840.10045.4.3.2",
        registry_ref="ecdsa-with-sha256",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x04\x03\x03": OidAttribution(
        oid="1.2.840.10045.4.3.3",
        registry_ref="ecdsa-with-sha384",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce=\x04\x03\x04": OidAttribution(
        oid="1.2.840.10045.4.3.4",
        registry_ref="ecdsa-with-sha512",
        source="objects.txt:ANSI X9.62 — ECDSA and prime/characteristic-2 curves",
    ),
    b"*\x86H\xce>\x02\x01": OidAttribution(
        oid="1.2.840.10046.2.1",
        registry_ref="dhpublicnumber",
        source="objects.txt:ANSI X9.42 — Diffie-Hellman",
    ),
    b"+\x06\x01\x04\x01\x81<\x07\x01\x01\x02": OidAttribution(
        oid="1.3.6.1.4.1.188.7.1.1.2", registry_ref="idea", source="profile"
    ),
    b"+\x06\x01\x04\x01\x97U\x01\x02": OidAttribution(
        oid="1.3.6.1.4.1.3029.1.2", registry_ref="blowfish", source="profile"
    ),
    b"+\x06\x01\x04\x01\xdaG\x04\x0b": OidAttribution(
        oid="1.3.6.1.4.1.11591.4.11", registry_ref="scrypt", source="profile"
    ),
    b"+\x06\x01\x05\x05\x08\x01\x01": OidAttribution(
        oid="1.3.6.1.5.5.8.1.1",
        registry_ref="hmac-md5",
        source="objects.txt:RFC 2857 — HMAC algorithms for ISAKMP",
    ),
    b"+\x06\x01\x05\x05\x08\x01\x02": OidAttribution(
        oid="1.3.6.1.5.5.8.1.2",
        registry_ref="hmac-sha1",
        source="objects.txt:RFC 2857 — HMAC algorithms for ISAKMP",
    ),
    b"+\x0e\x03\x02\x03": OidAttribution(
        oid="1.3.14.3.2.3",
        registry_ref="rsa-np-md5",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x06": OidAttribution(
        oid="1.3.14.3.2.6",
        registry_ref="des-ecb",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x07": OidAttribution(
        oid="1.3.14.3.2.7",
        registry_ref="des-cbc",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x08": OidAttribution(
        oid="1.3.14.3.2.8",
        registry_ref="des-ofb",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\t": OidAttribution(
        oid="1.3.14.3.2.9",
        registry_ref="des-cfb",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x0b": OidAttribution(
        oid="1.3.14.3.2.11",
        registry_ref="rsasignature",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x0c": OidAttribution(
        oid="1.3.14.3.2.12",
        registry_ref="dsa-old",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\r": OidAttribution(
        oid="1.3.14.3.2.13",
        registry_ref="dsa-sha",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x0f": OidAttribution(
        oid="1.3.14.3.2.15",
        registry_ref="rsa-sha",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x11": OidAttribution(
        oid="1.3.14.3.2.17",
        registry_ref="des-ede",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x12": OidAttribution(
        oid="1.3.14.3.2.18",
        registry_ref="sha",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x1a": OidAttribution(
        oid="1.3.14.3.2.26", registry_ref="sha-1", source="profile"
    ),
    b"+\x0e\x03\x02\x1b": OidAttribution(
        oid="1.3.14.3.2.27",
        registry_ref="dsa-sha1-old",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+\x0e\x03\x02\x1d": OidAttribution(
        oid="1.3.14.3.2.29",
        registry_ref="rsa-sha1-2",
        source="objects.txt:OIW secsig — DES modes, SHA-1, DSA-with-SHA",
    ),
    b"+$\x03\x02\x01": OidAttribution(
        oid="1.3.36.3.2.1", registry_ref="ripemd-160", source="profile"
    ),
    b"+$\x03\x03\x01\x02": OidAttribution(
        oid="1.3.36.3.3.1.2",
        registry_ref="rsa-ripemd160",
        source="objects.txt:TeleTrusT — RIPEMD and brainpool curves",
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x01": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.1", registry_ref="brainpoolp160r1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x02": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.2", registry_ref="brainpoolp160t1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x03": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.3", registry_ref="brainpoolp192r1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x04": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.4", registry_ref="brainpoolp192t1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x05": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.5", registry_ref="brainpoolp224r1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x06": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.6", registry_ref="brainpoolp224t1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x07": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.7", registry_ref="brainpoolp256r1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x08": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.8", registry_ref="brainpoolp256t1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\t": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.9", registry_ref="brainpoolp320r1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\n": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.10", registry_ref="brainpoolp320t1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x0b": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.11", registry_ref="brainpoolp384r1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x0c": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.12", registry_ref="brainpoolp384t1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\r": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.13", registry_ref="brainpoolp512r1", source="std-curves"
    ),
    b"+$\x03\x03\x02\x08\x01\x01\x0e": OidAttribution(
        oid="1.3.36.3.3.2.8.1.1.14", registry_ref="brainpoolp512t1", source="std-curves"
    ),
    b"+e\x01\x04\x01": OidAttribution(
        oid="1.3.101.1.4.1",
        registry_ref="sxnetid",
        source="objects.txt:IETF thawte arc — Ed25519/Ed448/X25519/X448",
    ),
    b"+en": OidAttribution(
        oid="1.3.101.110", registry_ref="montgomery-curve", source="collision:curve25519+x25519"
    ),
    b"+eo": OidAttribution(oid="1.3.101.111", registry_ref="x448", source="profile"),
    b"+ep": OidAttribution(oid="1.3.101.112", registry_ref="ed25519", source="profile"),
    b"+eq": OidAttribution(oid="1.3.101.113", registry_ref="ed448", source="profile"),
    b"+\x81\x04\x00\x01": OidAttribution(
        oid="1.3.132.0.1", registry_ref="k-163", source="std-curves"
    ),
    b"+\x81\x04\x00\x02": OidAttribution(
        oid="1.3.132.0.2", registry_ref="sect163r1", source="std-curves"
    ),
    b"+\x81\x04\x00\x03": OidAttribution(
        oid="1.3.132.0.3", registry_ref="sect239k1", source="std-curves"
    ),
    b"+\x81\x04\x00\x04": OidAttribution(
        oid="1.3.132.0.4", registry_ref="sect113r1", source="std-curves"
    ),
    b"+\x81\x04\x00\x05": OidAttribution(
        oid="1.3.132.0.5", registry_ref="sect113r2", source="std-curves"
    ),
    b"+\x81\x04\x00\x06": OidAttribution(
        oid="1.3.132.0.6", registry_ref="secp112r1", source="std-curves"
    ),
    b"+\x81\x04\x00\x07": OidAttribution(
        oid="1.3.132.0.7", registry_ref="secp112r2", source="std-curves"
    ),
    b"+\x81\x04\x00\x08": OidAttribution(
        oid="1.3.132.0.8", registry_ref="secp160r1", source="std-curves"
    ),
    b"+\x81\x04\x00\t": OidAttribution(
        oid="1.3.132.0.9", registry_ref="secp160k1", source="std-curves"
    ),
    b"+\x81\x04\x00\n": OidAttribution(
        oid="1.3.132.0.10", registry_ref="secp256k1", source="profile"
    ),
    b"+\x81\x04\x00\x0f": OidAttribution(
        oid="1.3.132.0.15", registry_ref="b-163", source="std-curves"
    ),
    b"+\x81\x04\x00\x10": OidAttribution(
        oid="1.3.132.0.16", registry_ref="k-283", source="std-curves"
    ),
    b"+\x81\x04\x00\x11": OidAttribution(
        oid="1.3.132.0.17", registry_ref="b-283", source="std-curves"
    ),
    b"+\x81\x04\x00\x16": OidAttribution(
        oid="1.3.132.0.22", registry_ref="sect131r1", source="std-curves"
    ),
    b"+\x81\x04\x00\x17": OidAttribution(
        oid="1.3.132.0.23", registry_ref="sect131r2", source="std-curves"
    ),
    b"+\x81\x04\x00\x18": OidAttribution(
        oid="1.3.132.0.24", registry_ref="sect193r1", source="std-curves"
    ),
    b"+\x81\x04\x00\x19": OidAttribution(
        oid="1.3.132.0.25", registry_ref="sect193r2", source="std-curves"
    ),
    b"+\x81\x04\x00\x1a": OidAttribution(
        oid="1.3.132.0.26", registry_ref="k-233", source="std-curves"
    ),
    b"+\x81\x04\x00\x1b": OidAttribution(
        oid="1.3.132.0.27", registry_ref="b-233", source="std-curves"
    ),
    b"+\x81\x04\x00\x1c": OidAttribution(
        oid="1.3.132.0.28", registry_ref="secp128r1", source="std-curves"
    ),
    b"+\x81\x04\x00\x1d": OidAttribution(
        oid="1.3.132.0.29", registry_ref="secp128r2", source="std-curves"
    ),
    b"+\x81\x04\x00\x1e": OidAttribution(
        oid="1.3.132.0.30", registry_ref="secp160r2", source="std-curves"
    ),
    b"+\x81\x04\x00\x1f": OidAttribution(
        oid="1.3.132.0.31", registry_ref="secp192k1", source="std-curves"
    ),
    b"+\x81\x04\x00 ": OidAttribution(
        oid="1.3.132.0.32", registry_ref="secp224k1", source="std-curves"
    ),
    b"+\x81\x04\x00!": OidAttribution(
        oid="1.3.132.0.33", registry_ref="p-224", source="std-curves"
    ),
    b'+\x81\x04\x00"': OidAttribution(
        oid="1.3.132.0.34", registry_ref="secp384r1", source="profile"
    ),
    b"+\x81\x04\x00#": OidAttribution(
        oid="1.3.132.0.35", registry_ref="secp521r1", source="profile"
    ),
    b"+\x81\x04\x00$": OidAttribution(
        oid="1.3.132.0.36", registry_ref="k-409", source="std-curves"
    ),
    b"+\x81\x04\x00%": OidAttribution(
        oid="1.3.132.0.37", registry_ref="b-409", source="std-curves"
    ),
    b"+\x81\x04\x00&": OidAttribution(
        oid="1.3.132.0.38", registry_ref="k-571", source="std-curves"
    ),
    b"+\x81\x04\x00'": OidAttribution(
        oid="1.3.132.0.39", registry_ref="b-571", source="std-curves"
    ),
    b"`\x86H\x01e\x03\x04\x01\x01": OidAttribution(
        oid="2.16.840.1.101.3.4.1.1",
        registry_ref="aes-128-ecb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x02": OidAttribution(
        oid="2.16.840.1.101.3.4.1.2",
        registry_ref="aes-128-cbc",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x03": OidAttribution(
        oid="2.16.840.1.101.3.4.1.3",
        registry_ref="aes-128-ofb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x04": OidAttribution(
        oid="2.16.840.1.101.3.4.1.4",
        registry_ref="aes-128-cfb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x05": OidAttribution(
        oid="2.16.840.1.101.3.4.1.5",
        registry_ref="aes128-wrap",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x06": OidAttribution(
        oid="2.16.840.1.101.3.4.1.6", registry_ref="aes-128-gcm", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x01\x07": OidAttribution(
        oid="2.16.840.1.101.3.4.1.7",
        registry_ref="aes128-ccm",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x08": OidAttribution(
        oid="2.16.840.1.101.3.4.1.8",
        registry_ref="aes128-wrap-pad",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x15": OidAttribution(
        oid="2.16.840.1.101.3.4.1.21",
        registry_ref="aes-192-ecb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x16": OidAttribution(
        oid="2.16.840.1.101.3.4.1.22",
        registry_ref="aes-192-cbc",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x17": OidAttribution(
        oid="2.16.840.1.101.3.4.1.23",
        registry_ref="aes-192-ofb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x18": OidAttribution(
        oid="2.16.840.1.101.3.4.1.24",
        registry_ref="aes-192-cfb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x19": OidAttribution(
        oid="2.16.840.1.101.3.4.1.25",
        registry_ref="aes192-wrap",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x1a": OidAttribution(
        oid="2.16.840.1.101.3.4.1.26", registry_ref="aes-192-gcm", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x01\x1b": OidAttribution(
        oid="2.16.840.1.101.3.4.1.27",
        registry_ref="aes192-ccm",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01\x1c": OidAttribution(
        oid="2.16.840.1.101.3.4.1.28",
        registry_ref="aes192-wrap-pad",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01)": OidAttribution(
        oid="2.16.840.1.101.3.4.1.41",
        registry_ref="aes-256-ecb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01*": OidAttribution(
        oid="2.16.840.1.101.3.4.1.42",
        registry_ref="aes-256-cbc",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01+": OidAttribution(
        oid="2.16.840.1.101.3.4.1.43",
        registry_ref="aes-256-ofb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01,": OidAttribution(
        oid="2.16.840.1.101.3.4.1.44",
        registry_ref="aes-256-cfb",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01-": OidAttribution(
        oid="2.16.840.1.101.3.4.1.45",
        registry_ref="aes256-wrap",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x01.": OidAttribution(
        oid="2.16.840.1.101.3.4.1.46", registry_ref="aes-256-gcm", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x01/": OidAttribution(
        oid="2.16.840.1.101.3.4.1.47",
        registry_ref="aes256-ccm",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x010": OidAttribution(
        oid="2.16.840.1.101.3.4.1.48",
        registry_ref="aes256-wrap-pad",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x01": OidAttribution(
        oid="2.16.840.1.101.3.4.2.1", registry_ref="sha-256", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\x02": OidAttribution(
        oid="2.16.840.1.101.3.4.2.2", registry_ref="sha-384", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\x03": OidAttribution(
        oid="2.16.840.1.101.3.4.2.3", registry_ref="sha-512", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\x04": OidAttribution(
        oid="2.16.840.1.101.3.4.2.4",
        registry_ref="sha224",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x05": OidAttribution(
        oid="2.16.840.1.101.3.4.2.5",
        registry_ref="sha512-224",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x06": OidAttribution(
        oid="2.16.840.1.101.3.4.2.6",
        registry_ref="sha512-256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x07": OidAttribution(
        oid="2.16.840.1.101.3.4.2.7", registry_ref="sha3-224", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\x08": OidAttribution(
        oid="2.16.840.1.101.3.4.2.8", registry_ref="sha3-256", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\t": OidAttribution(
        oid="2.16.840.1.101.3.4.2.9", registry_ref="sha3-384", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\n": OidAttribution(
        oid="2.16.840.1.101.3.4.2.10", registry_ref="sha3-512", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\x0b": OidAttribution(
        oid="2.16.840.1.101.3.4.2.11", registry_ref="shake-128", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\x0c": OidAttribution(
        oid="2.16.840.1.101.3.4.2.12", registry_ref="shake-256", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x02\r": OidAttribution(
        oid="2.16.840.1.101.3.4.2.13",
        registry_ref="hmacwithsha3-224",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x0e": OidAttribution(
        oid="2.16.840.1.101.3.4.2.14",
        registry_ref="hmacwithsha3-256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x0f": OidAttribution(
        oid="2.16.840.1.101.3.4.2.15",
        registry_ref="hmacwithsha3-384",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x10": OidAttribution(
        oid="2.16.840.1.101.3.4.2.16",
        registry_ref="hmacwithsha3-512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x13": OidAttribution(
        oid="2.16.840.1.101.3.4.2.19",
        registry_ref="kmac128",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x02\x14": OidAttribution(
        oid="2.16.840.1.101.3.4.2.20",
        registry_ref="kmac256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x01": OidAttribution(
        oid="2.16.840.1.101.3.4.3.1",
        registry_ref="dsa_with_sha224",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x02": OidAttribution(
        oid="2.16.840.1.101.3.4.3.2",
        registry_ref="dsa_with_sha256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x03": OidAttribution(
        oid="2.16.840.1.101.3.4.3.3",
        registry_ref="dsa-with-sha384",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x04": OidAttribution(
        oid="2.16.840.1.101.3.4.3.4",
        registry_ref="dsa-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x05": OidAttribution(
        oid="2.16.840.1.101.3.4.3.5",
        registry_ref="dsa-with-sha3-224",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x06": OidAttribution(
        oid="2.16.840.1.101.3.4.3.6",
        registry_ref="dsa-with-sha3-256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x07": OidAttribution(
        oid="2.16.840.1.101.3.4.3.7",
        registry_ref="dsa-with-sha3-384",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x08": OidAttribution(
        oid="2.16.840.1.101.3.4.3.8",
        registry_ref="dsa-with-sha3-512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\t": OidAttribution(
        oid="2.16.840.1.101.3.4.3.9",
        registry_ref="ecdsa-with-sha3-224",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\n": OidAttribution(
        oid="2.16.840.1.101.3.4.3.10",
        registry_ref="ecdsa-with-sha3-256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x0b": OidAttribution(
        oid="2.16.840.1.101.3.4.3.11",
        registry_ref="ecdsa-with-sha3-384",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x0c": OidAttribution(
        oid="2.16.840.1.101.3.4.3.12",
        registry_ref="ecdsa-with-sha3-512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\r": OidAttribution(
        oid="2.16.840.1.101.3.4.3.13",
        registry_ref="rsassa-pkcs1-v1_5-with-sha3-224",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x0e": OidAttribution(
        oid="2.16.840.1.101.3.4.3.14",
        registry_ref="rsassa-pkcs1-v1_5-with-sha3-256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x0f": OidAttribution(
        oid="2.16.840.1.101.3.4.3.15",
        registry_ref="rsassa-pkcs1-v1_5-with-sha3-384",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x10": OidAttribution(
        oid="2.16.840.1.101.3.4.3.16",
        registry_ref="rsassa-pkcs1-v1_5-with-sha3-512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x11": OidAttribution(
        oid="2.16.840.1.101.3.4.3.17", registry_ref="ml-dsa-44", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x03\x12": OidAttribution(
        oid="2.16.840.1.101.3.4.3.18", registry_ref="ml-dsa-65", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x03\x13": OidAttribution(
        oid="2.16.840.1.101.3.4.3.19", registry_ref="ml-dsa-87", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x03\x14": OidAttribution(
        oid="2.16.840.1.101.3.4.3.20", registry_ref="slh-dsa-sha2-128s", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x03\x15": OidAttribution(
        oid="2.16.840.1.101.3.4.3.21",
        registry_ref="slh-dsa-sha2-128f",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x16": OidAttribution(
        oid="2.16.840.1.101.3.4.3.22",
        registry_ref="slh-dsa-sha2-192s",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x17": OidAttribution(
        oid="2.16.840.1.101.3.4.3.23",
        registry_ref="slh-dsa-sha2-192f",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x18": OidAttribution(
        oid="2.16.840.1.101.3.4.3.24",
        registry_ref="slh-dsa-sha2-256s",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x19": OidAttribution(
        oid="2.16.840.1.101.3.4.3.25",
        registry_ref="slh-dsa-sha2-256f",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x1a": OidAttribution(
        oid="2.16.840.1.101.3.4.3.26",
        registry_ref="slh-dsa-shake-128s",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x1b": OidAttribution(
        oid="2.16.840.1.101.3.4.3.27",
        registry_ref="slh-dsa-shake-128f",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x1c": OidAttribution(
        oid="2.16.840.1.101.3.4.3.28",
        registry_ref="slh-dsa-shake-192s",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x1d": OidAttribution(
        oid="2.16.840.1.101.3.4.3.29",
        registry_ref="slh-dsa-shake-192f",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x1e": OidAttribution(
        oid="2.16.840.1.101.3.4.3.30",
        registry_ref="slh-dsa-shake-256s",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03\x1f": OidAttribution(
        oid="2.16.840.1.101.3.4.3.31",
        registry_ref="slh-dsa-shake-256f",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03 ": OidAttribution(
        oid="2.16.840.1.101.3.4.3.32",
        registry_ref="hash-ml-dsa-44-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03!": OidAttribution(
        oid="2.16.840.1.101.3.4.3.33",
        registry_ref="hash-ml-dsa-65-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b'`\x86H\x01e\x03\x04\x03"': OidAttribution(
        oid="2.16.840.1.101.3.4.3.34",
        registry_ref="hash-ml-dsa-87-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03#": OidAttribution(
        oid="2.16.840.1.101.3.4.3.35",
        registry_ref="hash-slh-dsa-sha2-128s-with-sha256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03$": OidAttribution(
        oid="2.16.840.1.101.3.4.3.36",
        registry_ref="hash-slh-dsa-sha2-128f-with-sha256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03%": OidAttribution(
        oid="2.16.840.1.101.3.4.3.37",
        registry_ref="hash-slh-dsa-sha2-192s-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03&": OidAttribution(
        oid="2.16.840.1.101.3.4.3.38",
        registry_ref="hash-slh-dsa-sha2-192f-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03'": OidAttribution(
        oid="2.16.840.1.101.3.4.3.39",
        registry_ref="hash-slh-dsa-sha2-256s-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03(": OidAttribution(
        oid="2.16.840.1.101.3.4.3.40",
        registry_ref="hash-slh-dsa-sha2-256f-with-sha512",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03)": OidAttribution(
        oid="2.16.840.1.101.3.4.3.41",
        registry_ref="hash-slh-dsa-shake-128s-with-shake128",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03*": OidAttribution(
        oid="2.16.840.1.101.3.4.3.42",
        registry_ref="hash-slh-dsa-shake-128f-with-shake128",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03+": OidAttribution(
        oid="2.16.840.1.101.3.4.3.43",
        registry_ref="hash-slh-dsa-shake-192s-with-shake256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03,": OidAttribution(
        oid="2.16.840.1.101.3.4.3.44",
        registry_ref="hash-slh-dsa-shake-192f-with-shake256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03-": OidAttribution(
        oid="2.16.840.1.101.3.4.3.45",
        registry_ref="hash-slh-dsa-shake-256s-with-shake256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x03.": OidAttribution(
        oid="2.16.840.1.101.3.4.3.46",
        registry_ref="hash-slh-dsa-shake-256f-with-shake256",
        source="objects.txt:NIST CSOR nistAlgorithms — AES, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA",
    ),
    b"`\x86H\x01e\x03\x04\x04\x01": OidAttribution(
        oid="2.16.840.1.101.3.4.4.1", registry_ref="ml-kem-512", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x04\x02": OidAttribution(
        oid="2.16.840.1.101.3.4.4.2", registry_ref="ml-kem-768", source="profile"
    ),
    b"`\x86H\x01e\x03\x04\x04\x03": OidAttribution(
        oid="2.16.840.1.101.3.4.4.3", registry_ref="ml-kem-1024", source="profile"
    ),
    b"g+\x01\x04\x01": OidAttribution(
        oid="2.23.43.1.4.1", registry_ref="wap-wsg-idm-ecid-wtls1", source="std-curves"
    ),
    b"g+\x01\x04\x03": OidAttribution(
        oid="2.23.43.1.4.3", registry_ref="k-163", source="std-curves"
    ),
    b"g+\x01\x04\x04": OidAttribution(
        oid="2.23.43.1.4.4", registry_ref="sect113r1", source="std-curves"
    ),
    b"g+\x01\x04\x05": OidAttribution(
        oid="2.23.43.1.4.5", registry_ref="c2pnb163v1", source="std-curves"
    ),
    b"g+\x01\x04\x06": OidAttribution(
        oid="2.23.43.1.4.6", registry_ref="secp112r1", source="std-curves"
    ),
    b"g+\x01\x04\x07": OidAttribution(
        oid="2.23.43.1.4.7", registry_ref="secp160r1", source="std-curves"
    ),
    b"g+\x01\x04\x08": OidAttribution(
        oid="2.23.43.1.4.8", registry_ref="wap-wsg-idm-ecid-wtls8", source="std-curves"
    ),
    b"g+\x01\x04\t": OidAttribution(
        oid="2.23.43.1.4.9", registry_ref="wap-wsg-idm-ecid-wtls9", source="std-curves"
    ),
    b"g+\x01\x04\n": OidAttribution(
        oid="2.23.43.1.4.10", registry_ref="k-233", source="std-curves"
    ),
    b"g+\x01\x04\x0b": OidAttribution(
        oid="2.23.43.1.4.11", registry_ref="b-233", source="std-curves"
    ),
    b"g+\x01\x04\x0c": OidAttribution(
        oid="2.23.43.1.4.12", registry_ref="p-224", source="std-curves"
    ),
}

# PRIMARY-tier standard curves, carrying only parameters the hand-authored
# profiles do not already scan. Scanned alongside `ALL_PROFILES` by N3b.
CURVE_SCAN_PROFILES: tuple[DetectionProfile, ...] = (
    DetectionProfile(
        registry_ref="curve25519",
        family="montgomery-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="gy",
                value=14781619447589544791020593568409986887264606134616475288964881837755586237401,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=7237005577332262213973186563042994240857116359379907606001950938285454250989,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="curve448",
        family="montgomery-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=726838724295606890549323807888004534353641360687318060281490199180612328166730772686396383698676545930088884461843637361053498018365439,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="gy",
                value=355293926785568175264127502063783334808976399387714271831880898435169088786967410002932673765864550910142774147268105838985595290606362,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=181709681073901722637330951972001133588410340171829515070372549795146003961539585716195755291692375963310293709091662304773755859649779,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="ed25519",
        family="twisted-edwards-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="a",
                value=57896044618658097711785492504343953926634992332820282019728792003956564819948,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="d",
                value=37095705934669439343138083508754565189542113879843219016388785533085940283555,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=15112221349535400772501151409588531511454012693041857206046113283949847762202,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=46316835694926478169428394003475163141307993866256225615783033603165251855960,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=7237005577332262213973186563042994240857116359379907606001950938285454250989,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="ed448",
        family="twisted-edwards-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="gx",
                value=345397493039729516374008604150537410266655260075183290216406970281645695073672344430481787759340633221708391583424041788924124567700732,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=363419362147803445274661903944002267176820680343659030140745099590306164083365386343198191849338272965044442230921818680526749009182721,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=181709681073901722637330951972001133588410340171829515070372549795146003961539585716195755291692375963310293709091662304773755859649779,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="frp256v1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=109454571331697278617670725030735128145969349647868738157201323556196022393859,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=109454571331697278617670725030735128145969349647868738157201323556196022393856,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=107744541122042688792155207242782455150382764043089114141096634497567301547839,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=82638672503301278923015998535776227331280144783487139112686874194432446389503,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=43992510890276411535679659957604584722077886330284298232193264058442323471611,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=109454571331697278617670725030735128146004546811402412653072203207726079563233,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="p-192",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=6277101735386680763835789423207666416083908700390324961279,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=6277101735386680763835789423207666416083908700390324961276,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=2455155546008943817740293915197451784769108058161191238065,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=602046282375688656758213480587526111916698976636884684818,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=174050332293622031404857552280219410364023488927386650641,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=6277101735386680763835789423176059013767194773182842284081,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="p-224",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=26959946667150639794667015087019630673557916260026308143510066298881,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=26959946667150639794667015087019630673557916260026308143510066298878,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=18958286285566608000408668544493926415504680968679321075787234672564,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=19277929113566293071110308034699488026831934219452440156649784352033,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=19926808758034470970197974370888749184205991990603949537637343198772,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=26959946667150639794667015087019625940457807714424391721682722368061,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="secp256r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="a",
                value=115792089210356248762697446949407573530086143415290314195533631308867097853948,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=48439561293906451759052585252797914202762949526041747995844080717082404635286,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=36134250956749795798585127919587881956611106672985015071877198253568414405109,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=115792089210356248762697446949407573529996955224135760342422259061068512044369,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="secp384r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="a",
                value=39402006196394479212279040100143613805079739270465446667948293404245721771496870329047266088258938001861606973112316,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=27580193559959705877849011840389048093056905856361568521428707301988689241309860865136260764883745107765439761230575,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=26247035095799689268623156744566981891852923491109213387815615900925518854738050089022388053975719786650872476732087,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=8325710961489029985546751289520108179287853048861315594709205902480503199884419224438643760392947333078086511627871,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=39402006196394479212279040100143613805079739270465446667946905279627659399113263569398956308152294913554433653942643,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="secp521r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="a",
                value=6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057148,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=1093849038073734274511112390766805569936207598951683748994586394495953116150735016013708737573759623248592132296706313309438452531591012912142327488478985984,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=2661740802050217063228768716723360960729859168756973147706671368418802944996427808491545080627771902352094241225065558662157113545570916814161637315895999846,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=3757180025770020463545507224491183603594455134769762486694567779615544477440556316691234405012945539562144444537289428522585666729196580810124344277578376784,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=6864797660130609714981900799081393217269435300143305409394463459185543183397655394245057746333217197532963996371363321113864768612440380340372808892707005449,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="brainpoolp160r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p", value=1332297598440044874827085558802491743757193798159, is_modulus=True
            ),
            BigIntegerConstant(
                name="a", value=297190522446607939568481567949428902921613329152, is_modulus=False
            ),
            BigIntegerConstant(
                name="b", value=173245649450172891208247283053495198538671808088, is_modulus=False
            ),
            BigIntegerConstant(
                name="gx", value=1089473557631435284577962539738532515920566082499, is_modulus=False
            ),
            BigIntegerConstant(
                name="gy", value=127912481829969033206777085249718746721365418785, is_modulus=False
            ),
            BigIntegerConstant(
                name="n", value=1332297598440044874827085038830181364212942568457, is_modulus=False
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="brainpoolp192r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=4781668983906166242955001894344923773259119655253013193367,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=2613009377683017747869391908421543348309181741502784219375,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=1731160591135112004210203499537764623771657619977468323273,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=4723188856514392935399337699153522173525168621081341681622,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=507884783101387741749746950209061101579755255809652136847,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=4781668983906166242955001894269038308119863659119834868929,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="brainpoolp224r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=22721622932454352787552537995910928073340732145944992304435472941311,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=11020725272625742361946480833014344015343456918668456061589001510723,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=3949606626053374030787926457695139766118442946052311411513528958987,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=1428364927244201726431498207475486496993067267318520844137448783997,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=9337555360448823227812410753177468631215558779020518084752618816205,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=22721622932454352787552537995910923612567546342330757191396560966559,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="brainpoolp256r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=76884956397045344220809746629001649093037950200943055203735601445031516197751,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=56698187605326110043627228396178346077120614539475214109386828188763884139993,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=17577232497321838841075697789794520262950426058923084567046852300633325438902,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=63243729749562333355292243550312970334778175571054726587095381623627144114786,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=38218615093753523893122277964030810387585405539772602581557831887485717997975,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=76884956397045344220809746629001649092737531784414529538755519063063536359079,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="brainpoolp320r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=1763593322239166354161909842446019520889512772719515192772960415288640868802149818095501499903527,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=524709318439392693105919717518043758943240164412117372990311331314771510648804065756354311491252,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=684460840191207052139729091116995410883497412720006364295713596062999867796741135919289734394278,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=565203972584199378547773331021708157952136817703497461781479793049434111597020229546183313458705,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=175146432689526447697480803229621572834859050903464782210773312572877763380340633688906597830369,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=1763593322239166354161909842446019520889512772717686063760686124016784784845843468355685258203921,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="brainpoolp384r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=21659270770119316173069236842332604979796116387017648600081618503821089934025961822236561982844534088440708417973331,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=19048979039598244295279281525021548448223459855185222892089532512446337024935426033638342846977861914875721218402342,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=717131854892629093329172042053689661426642816397448020844407951239049616491589607702456460799758882466071646850065,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=4480579927441533893329522230328287337018133311029754539518372936441756157459087304048546502931308754738349656551198,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=21354446258743982691371413536748675410974765754620216137225614281636810686961198361153695003859088327367976229294869,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=21659270770119316173069236842332604979796116387017648600075645274821611501358515537962695117368903252229601718723941,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="brainpoolp512r1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=8948962207650232551656602815159153422162609644098354511344597187200057010413552439917934304191956942765446530386427345937963894309923928536070534607816947,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="a",
                value=6294860557973063227666421306476379324074715770622746227136910445450301914281276098027990968407983962691151853678563877834221834027439718238065725844264138,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="b",
                value=3245789008328967059274849584342077916531909009637501918328323668736179176583263496463525128488282611559800773506973771797764811498834995234341530862286627,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gx",
                value=6792059140424575174435640431269195087843153390102521881468023012732047482579853077545647446272866794936371522410774532686582484617946013928874296844351522,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=6592244555240112873324748381429610341312712940326266331327445066687010545415256461097707483288650216992613090185042957716318301180159234788504307628509330,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=8948962207650232551656602815159153422162609644098354511344597187200057010413418528378981730643524959857451398370029280583094215613882043973354392115544169,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="secp192k1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=6277101735386680763835789423207666416102355444459739541047,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="gx",
                value=5377521262291226325198505011805525673063229037935769709693,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=3805108391982600717572440947423858335415441070543209377693,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=6277101735386680763835789423061264271957123915200845512077,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="secp224k1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="p",
                value=26959946667150639794667015087019630673637144422540572481099315275117,
                is_modulus=True,
            ),
            BigIntegerConstant(
                name="gx",
                value=16983810465656793445178183341822322175883642221536626637512293983324,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=13272896753306862154536785447615077600479862871316829862783613755813,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=26959946667150639794667015087019640346510327083120074548994958668279,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
    DetectionProfile(
        registry_ref="secp256k1",
        family="weierstrass-curve",
        quantum_risk=QuantumRisk.BROKEN,
        symbols=(),
        oids=(),
        big_integer_constants=(
            BigIntegerConstant(
                name="gx",
                value=55066263022277343669578718895168534326250603453777594175500187360389116729240,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="gy",
                value=32670510020758816978083085130507043184471273380659243275938904335757337482424,
                is_modulus=False,
            ),
            BigIntegerConstant(
                name="n",
                value=115792089237316195423570985008687907852837564279074904382605163141518161494337,
                is_modulus=False,
            ),
        ),
        fixed_byte_markers=(),
        sources=("vendor/std-curves/2026-09-09",),
    ),
)

# Symbol -> registry_ref for symbols exactly one profile claims.
SYMBOL_ATTRIBUTION: dict[str, str] = {
    "AES_cbc_encrypt": "aes",
    "AES_set_encrypt_key": "aes",
    "BF_cbc_encrypt": "blowfish",
    "BF_set_key": "blowfish",
    "CAST_S_table0": "cast5",
    "CAST_S_table1": "cast5",
    "Camellia_DecryptBlock": "camellia",
    "Camellia_EncryptBlock": "camellia",
    "ChaCha20_ctr32": "chacha20-poly1305",
    "DES_ecb_encrypt": "des",
    "DES_ede3_cbc_encrypt": "des-ede3-cbc",
    "DES_encrypt1": "des",
    "DES_encrypt2": "des",
    "DES_set_key_unchecked": "des-ede3-cbc",
    "DH_get_2048_256": "modp-group-14",
    "DH_get_4096_256": "modp-group-16",
    "DSA_SIG_get0": "dsa",
    "DSA_SIG_marshal": "dsa",
    "DSA_do_sign": "dsa",
    "ECDH_compute_key": "ecdh",
    "ECDSA_SIG_get0_r": "ecdsa",
    "ECDSA_do_sign": "ecdsa",
    "ECDSA_do_verify": "ecdsa",
    "ED25519_sign": "ed25519",
    "ED448_sign": "ed448",
    "EVP_PBE_scrypt": "scrypt",
    "EVP_PKEY_CTX_get0_ecdh_kdf_ukm": "ecdh",
    "EVP_PKEY_CTX_set1_hkdf_key": "hkdf",
    "EVP_PKEY_CTX_set1_hkdf_salt": "hkdf",
    "EVP_PKEY_CTX_set1_scrypt_salt": "scrypt",
    "EVP_aes_128_cbc": "aes",
    "EVP_aes_128_gcm": "aes-128-gcm",
    "EVP_aes_192_gcm": "aes-192-gcm",
    "EVP_aes_256_gcm": "aes-256-gcm",
    "EVP_aria_128_cbc": "aria",
    "EVP_aria_256_gcm": "aria",
    "EVP_bf_cbc": "blowfish",
    "EVP_camellia_128_cbc": "camellia",
    "EVP_chacha20": "chacha20-poly1305",
    "EVP_chacha20_poly1305": "chacha20-poly1305",
    "EVP_des_cbc": "des",
    "EVP_des_ede3_cbc": "des-ede3-cbc",
    "EVP_hpke_x25519_hkdf_sha256": "x25519",
    "EVP_idea_cbc": "idea",
    "EVP_idea_cfb": "idea",
    "EVP_idea_ecb": "idea",
    "EVP_md4": "md4",
    "EVP_md5": "md5",
    "EVP_pkey_x25519": "x25519",
    "EVP_rc2_40_cbc": "rc2",
    "EVP_rc2_64_cbc": "rc2",
    "EVP_rc2_cbc": "rc2",
    "EVP_rc4": "rc4",
    "EVP_rc4_40": "rc4",
    "EVP_ripemd160": "ripemd-160",
    "EVP_seed_cbc": "seed",
    "EVP_seed_cfb128": "seed",
    "EVP_seed_ecb": "seed",
    "EVP_seed_ofb": "seed",
    "EVP_sha1": "sha-1",
    "EVP_sha256": "sha-256",
    "EVP_sha384": "sha-384",
    "EVP_sha3_224": "sha3-224",
    "EVP_sha3_256": "sha3-256",
    "EVP_sha3_384": "sha3-384",
    "EVP_sha3_512": "sha3-512",
    "EVP_sha512": "sha-512",
    "EVP_shake128": "shake-128",
    "EVP_shake256": "shake-256",
    "EVP_sm4_cbc": "sm4",
    "EVP_sm4_cfb128": "sm4",
    "EVP_sm4_ecb": "sm4",
    "EVP_whirlpool": "whirlpool",
    "KeccakF1600": "keccak-f1600",
    "MD4_Final": "md4",
    "MD4_Update": "md4",
    "MD5_Final": "md5",
    "MD5_Init": "md5",
    "MD5_Update": "md5",
    "PKCS5_PBKDF2_HMAC": "pbkdf2",
    "PKCS5_pbkdf2_set": "pbkdf2",
    "PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair": "ml-dsa-44",
    "PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair": "ml-dsa-65",
    "PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair": "ml-dsa-87",
    "PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair": "ml-kem-1024",
    "PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair": "ml-kem-512",
    "PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair": "ml-kem-768",
    "PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_keypair": "slh-dsa-sha2-128s",
    "RC4_options": "rc4",
    "RC4_set_key": "rc4",
    "RIPEMD160_Final": "ripemd-160",
    "RIPEMD160_Init": "ripemd-160",
    "RSA_generate_key_ex": "rsa",
    "RSA_padding_add_PKCS1_OAEP": "rsa-oaep",
    "RSA_padding_add_PKCS1_PSS": "rsa-pss",
    "RSA_padding_check_PKCS1_OAEP": "rsa-oaep",
    "RSA_verify_PKCS1_PSS": "rsa-pss",
    "SHA1_Init": "sha-1",
    "SHA256_Init": "sha-256",
    "SHA384_Init": "sha-384",
    "SHA3_absorb": "keccak-f1600",
    "SHA512_Init": "sha-512",
    "WHIRLPOOL_BitUpdate": "whirlpool",
    "WHIRLPOOL_Final": "whirlpool",
    "X25519": "curve25519",
    "X448": "x448",
    "aes_desc": "aes",
    "aes_enc_desc": "aes",
    "aes_encrypt": "aes",
    "argon2_ctx": "argon2",
    "argon2_decode_string": "argon2",
    "argon2_encode_string": "argon2",
    "argon2_fill_memory_blocks": "argon2",
    "botan_privkey_create_dsa": "dsa",
    "botan_privkey_create_ecdh": "ecdh",
    "botan_privkey_create_ecdsa": "ecdsa",
    "botan_privkey_create_rsa": "rsa",
    "botan_privkey_load_rsa": "rsa",
    "botan_privkey_load_x25519": "x25519",
    "botan_scrypt": "scrypt",
    "camellia_desc": "camellia",
    "cast5_desc": "cast5",
    "cast5_ecb_encrypt": "cast5",
    "crypto_aead_chacha20poly1305_encrypt": "chacha20-poly1305",
    "crypto_hash_sha256": "sha-256",
    "crypto_hash_sha512": "sha-512",
    "crypto_kdf_hkdf_sha256_extract": "hkdf",
    "crypto_scalarmult_curve25519": "curve25519",
    "crypto_scalarmult_curve448": "x448",
    "crypto_sign_ed25519": "ed25519",
    "crypto_sign_ed448": "ed448",
    "curve25519_donna": "curve25519",
    "dsa_decrypt_key": "dsa",
    "dsa_encrypt_key": "dsa",
    "ed25519_sign": "ed25519",
    "ed448_sign": "ed448",
    "escrypt_PBKDF2_SHA256": "pbkdf2",
    "hkdf_expand": "hkdf",
    "hkdf_extract": "hkdf",
    "keccak_f1600": "keccak-f1600",
    "mbedtls_aes_setkey_enc": "aes",
    "mbedtls_aria_crypt_cbc": "aria",
    "mbedtls_aria_crypt_ctr": "aria",
    "mbedtls_aria_setkey_enc": "aria",
    "mbedtls_camellia_crypt_cbc": "camellia",
    "mbedtls_camellia_crypt_ctr": "camellia",
    "mbedtls_camellia_setkey_enc": "camellia",
    "mbedtls_chacha20_crypt": "chacha20-poly1305",
    "mbedtls_des_crypt_cbc": "des",
    "mbedtls_ecdh_calc_secret": "ecdh",
    "mbedtls_ecdh_compute_shared": "ecdh",
    "mbedtls_ecdsa_can_do": "ecdsa",
    "mbedtls_ecdsa_der_to_raw": "ecdsa",
    "mbedtls_hkdf_expand": "hkdf",
    "mbedtls_hkdf_extract": "hkdf",
    "mbedtls_internal_sha1_process": "sha-1",
    "mbedtls_md5": "md5",
    "mbedtls_md5_update": "md5",
    "mbedtls_pkcs5_pbkdf2_hmac": "pbkdf2",
    "mbedtls_ripemd160_clone": "ripemd-160",
    "mbedtls_ripemd160_finish": "ripemd-160",
    "mbedtls_sha1": "sha-1",
    "mbedtls_sha1_clone": "sha-1",
    "mbedtls_sha256": "sha-256",
    "mbedtls_sha512": "sha-512",
    "md4_done": "md4",
    "md4_init": "md4",
    "md5_block_asm_data_order": "md5",
    "md5_desc": "md5",
    "ml_dsa_44_keygen": "ml-dsa-44",
    "ml_dsa_65_keygen": "ml-dsa-65",
    "ml_dsa_87_keygen": "ml-dsa-87",
    "ml_kem_1024_keygen": "ml-kem-1024",
    "ml_kem_512_keygen": "ml-kem-512",
    "ml_kem_768_keygen": "ml-kem-768",
    "ossl_der_oid_id_X25519": "x25519",
    "ossl_der_oid_id_shake128": "shake-128",
    "ossl_der_oid_id_shake256": "shake-256",
    "prime256v1": "secp256r1",
    "rc2_desc": "rc2",
    "rc2_ecb_decrypt": "rc2",
    "rc4_desc": "rc4",
    "rsa_decrypt_key_ex": "rsa",
    "rsa_encrypt_key_ex": "rsa",
    "rsa_generate_key": "rsa",
    "secp256k1": "secp256k1",
    "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
    "sha1_block_data_order": "sha-1",
    "sha1_desc": "sha-1",
    "sha256_process": "sha-256",
    "sha384_desc": "sha-384",
    "sha384_done": "sha-384",
    "sha3_224_desc": "sha3-224",
    "sha3_224_init": "sha3-224",
    "sha3_256_desc": "sha3-256",
    "sha3_256_init": "sha3-256",
    "sha3_384_desc": "sha3-384",
    "sha3_384_init": "sha3-384",
    "sha3_512_desc": "sha3-512",
    "sha3_512_init": "sha3-512",
    "wc_AesSetKey": "aes",
    "wc_ChaCha20Poly1305_Encrypt": "chacha20-poly1305",
    "wc_HKDF_Expand": "hkdf",
    "wc_InitMd5": "md5",
    "wc_InitSha256": "sha-256",
    "wc_InitSha512": "sha-512",
    "wc_Md5Update": "md5",
    "wc_PBKDF2": "pbkdf2",
    "whirlpool_desc": "whirlpool",
    "whirlpool_done": "whirlpool",
}

# Claimed by two or more profiles: a generic entry point, reported as a
# marker but never attributed to a specific algorithm.
AMBIGUOUS_SYMBOLS: frozenset[str] = frozenset(
    ["EC_KEY_new_by_curve_name", "EVP_PKEY_CTX_set_dh_nid", "sha512_block_data_order"]
)
