"""Cryptographic identity — names, OIDs, families and TLS code points.

GENERATED, do not edit by hand. Regenerate with
`scripts/generate_identity.py`; CI's `generated` job fails when the
checked-in copy is stale.

Sources (vendored snapshots, see each MANIFEST.toml):
- cyclonedx-cryptography-defs: vendor/cyclonedx-cryptography-defs/2026-09-09
- iana-tls-parameters: vendor/iana-tls-parameters/2026-09-09
- openssl-objects: vendor/openssl-objects/2026-09-09

1348 OIDs, 98 algorithm families, 356 TLS cipher suites, 59 supported groups.

This module is identity only: it says what a name, OID or code point
*means*, never how to find one in a binary. Detection lives in the
profile tables, which is why importing everything here costs nothing
at scan time.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.schema import (
    AlgorithmFamilyDef,
    AlgorithmVariant,
    OidEntry,
    TlsCodePoint,
)

ALL_OIDS: tuple[OidEntry, ...] = (
    OidEntry(oid="0", short_name="ITU-T", long_name="itu-t"),
    OidEntry(oid="1", short_name="ISO", long_name="iso"),
    OidEntry(oid="2", short_name="JOINT-ISO-ITU-T", long_name="joint-iso-itu-t"),
    OidEntry(oid="1.2", short_name="member-body", long_name="ISO Member Body"),
    OidEntry(oid="1.3", short_name="identified-organization", long_name=None),
    OidEntry(oid="1.0.9797.3.4", short_name="GMAC", long_name="gmac"),
    OidEntry(oid="1.3.6.1.5.5.8.1.1", short_name="HMAC-MD5", long_name="hmac-md5"),
    OidEntry(oid="1.3.6.1.5.5.8.1.2", short_name="HMAC-SHA1", long_name="hmac-sha1"),
    OidEntry(
        oid="1.3.36.8.3.3",
        short_name="x509ExtAdmission",
        long_name="Professional Information or basis for Admission",
    ),
    OidEntry(oid="1.3.132", short_name="certicom-arc", long_name=None),
    OidEntry(oid="1.3.111", short_name="ieee", long_name=None),
    OidEntry(
        oid="1.3.111.2.1619",
        short_name="ieee-siswg",
        long_name="IEEE Security in Storage Working Group",
    ),
    OidEntry(
        oid="2.23",
        short_name="international-organizations",
        long_name="International Organizations",
    ),
    OidEntry(oid="2.23.43", short_name="wap", long_name=None),
    OidEntry(oid="2.23.43.1", short_name="wap-wsg", long_name=None),
    OidEntry(
        oid="2.5.1.5", short_name="selected-attribute-types", long_name="Selected Attribute Types"
    ),
    OidEntry(oid="2.5.1.5.55", short_name="clearance", long_name=None),
    OidEntry(oid="1.2.840", short_name="ISO-US", long_name="ISO US Member Body"),
    OidEntry(oid="1.2.840.10040", short_name="X9-57", long_name="X9.57"),
    OidEntry(oid="1.2.840.10040.4", short_name="X9cm", long_name="X9.57 CM ?"),
    OidEntry(oid="1.2.156", short_name="ISO-CN", long_name="ISO CN Member Body"),
    OidEntry(oid="1.2.156.10197", short_name="oscca", long_name=None),
    OidEntry(oid="1.2.156.10197.1", short_name="sm-scheme", long_name=None),
    OidEntry(oid="1.2.840.10040.4.1", short_name="DSA", long_name="dsaEncryption"),
    OidEntry(oid="1.2.840.10040.4.3", short_name="DSA-SHA1", long_name="dsaWithSHA1"),
    OidEntry(oid="1.2.840.10045", short_name="ansi-X9-62", long_name="ANSI X9.62"),
    OidEntry(oid="1.2.840.10045.1.1", short_name="prime-field", long_name=None),
    OidEntry(oid="1.2.840.10045.1.2", short_name="characteristic-two-field", long_name=None),
    OidEntry(oid="1.2.840.10045.1.2.3", short_name="id-characteristic-two-basis", long_name=None),
    OidEntry(oid="1.2.840.10045.1.2.3.1", short_name="onBasis", long_name=None),
    OidEntry(oid="1.2.840.10045.1.2.3.2", short_name="tpBasis", long_name=None),
    OidEntry(oid="1.2.840.10045.1.2.3.3", short_name="ppBasis", long_name=None),
    OidEntry(oid="1.2.840.10045.2.1", short_name="id-ecPublicKey", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.1", short_name="c2pnb163v1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.2", short_name="c2pnb163v2", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.3", short_name="c2pnb163v3", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.4", short_name="c2pnb176v1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.5", short_name="c2tnb191v1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.6", short_name="c2tnb191v2", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.7", short_name="c2tnb191v3", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.8", short_name="c2onb191v4", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.9", short_name="c2onb191v5", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.10", short_name="c2pnb208w1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.11", short_name="c2tnb239v1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.12", short_name="c2tnb239v2", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.13", short_name="c2tnb239v3", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.14", short_name="c2onb239v4", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.15", short_name="c2onb239v5", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.16", short_name="c2pnb272w1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.17", short_name="c2pnb304w1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.18", short_name="c2tnb359v1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.19", short_name="c2pnb368w1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.0.20", short_name="c2tnb431r1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.1.1", short_name="prime192v1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.1.2", short_name="prime192v2", long_name=None),
    OidEntry(oid="1.2.840.10045.3.1.3", short_name="prime192v3", long_name=None),
    OidEntry(oid="1.2.840.10045.3.1.4", short_name="prime239v1", long_name=None),
    OidEntry(oid="1.2.840.10045.3.1.5", short_name="prime239v2", long_name=None),
    OidEntry(oid="1.2.840.10045.3.1.6", short_name="prime239v3", long_name=None),
    OidEntry(oid="1.2.840.10045.3.1.7", short_name="prime256v1", long_name=None),
    OidEntry(oid="1.2.840.10045.4.1", short_name="ecdsa-with-SHA1", long_name=None),
    OidEntry(oid="1.2.840.10045.4.2", short_name="ecdsa-with-Recommended", long_name=None),
    OidEntry(oid="1.2.840.10045.4.3", short_name="ecdsa-with-Specified", long_name=None),
    OidEntry(oid="1.2.840.10045.4.3.1", short_name="ecdsa-with-SHA224", long_name=None),
    OidEntry(oid="1.2.840.10045.4.3.2", short_name="ecdsa-with-SHA256", long_name=None),
    OidEntry(oid="1.2.840.10045.4.3.3", short_name="ecdsa-with-SHA384", long_name=None),
    OidEntry(oid="1.2.840.10045.4.3.4", short_name="ecdsa-with-SHA512", long_name=None),
    OidEntry(oid="1.3.132.0.6", short_name="secp112r1", long_name=None),
    OidEntry(oid="1.3.132.0.7", short_name="secp112r2", long_name=None),
    OidEntry(oid="1.3.132.0.28", short_name="secp128r1", long_name=None),
    OidEntry(oid="1.3.132.0.29", short_name="secp128r2", long_name=None),
    OidEntry(oid="1.3.132.0.9", short_name="secp160k1", long_name=None),
    OidEntry(oid="1.3.132.0.8", short_name="secp160r1", long_name=None),
    OidEntry(oid="1.3.132.0.30", short_name="secp160r2", long_name=None),
    OidEntry(oid="1.3.132.0.31", short_name="secp192k1", long_name=None),
    OidEntry(oid="1.3.132.0.32", short_name="secp224k1", long_name=None),
    OidEntry(oid="1.3.132.0.33", short_name="secp224r1", long_name=None),
    OidEntry(oid="1.3.132.0.10", short_name="secp256k1", long_name=None),
    OidEntry(oid="1.3.132.0.34", short_name="secp384r1", long_name=None),
    OidEntry(oid="1.3.132.0.35", short_name="secp521r1", long_name=None),
    OidEntry(oid="1.3.132.0.4", short_name="sect113r1", long_name=None),
    OidEntry(oid="1.3.132.0.5", short_name="sect113r2", long_name=None),
    OidEntry(oid="1.3.132.0.22", short_name="sect131r1", long_name=None),
    OidEntry(oid="1.3.132.0.23", short_name="sect131r2", long_name=None),
    OidEntry(oid="1.3.132.0.1", short_name="sect163k1", long_name=None),
    OidEntry(oid="1.3.132.0.2", short_name="sect163r1", long_name=None),
    OidEntry(oid="1.3.132.0.15", short_name="sect163r2", long_name=None),
    OidEntry(oid="1.3.132.0.24", short_name="sect193r1", long_name=None),
    OidEntry(oid="1.3.132.0.25", short_name="sect193r2", long_name=None),
    OidEntry(oid="1.3.132.0.26", short_name="sect233k1", long_name=None),
    OidEntry(oid="1.3.132.0.27", short_name="sect233r1", long_name=None),
    OidEntry(oid="1.3.132.0.3", short_name="sect239k1", long_name=None),
    OidEntry(oid="1.3.132.0.16", short_name="sect283k1", long_name=None),
    OidEntry(oid="1.3.132.0.17", short_name="sect283r1", long_name=None),
    OidEntry(oid="1.3.132.0.36", short_name="sect409k1", long_name=None),
    OidEntry(oid="1.3.132.0.37", short_name="sect409r1", long_name=None),
    OidEntry(oid="1.3.132.0.38", short_name="sect571k1", long_name=None),
    OidEntry(oid="1.3.132.0.39", short_name="sect571r1", long_name=None),
    OidEntry(oid="2.23.43.1.4.1", short_name="wap-wsg-idm-ecid-wtls1", long_name=None),
    OidEntry(oid="2.23.43.1.4.3", short_name="wap-wsg-idm-ecid-wtls3", long_name=None),
    OidEntry(oid="2.23.43.1.4.4", short_name="wap-wsg-idm-ecid-wtls4", long_name=None),
    OidEntry(oid="2.23.43.1.4.5", short_name="wap-wsg-idm-ecid-wtls5", long_name=None),
    OidEntry(oid="2.23.43.1.4.6", short_name="wap-wsg-idm-ecid-wtls6", long_name=None),
    OidEntry(oid="2.23.43.1.4.7", short_name="wap-wsg-idm-ecid-wtls7", long_name=None),
    OidEntry(oid="2.23.43.1.4.8", short_name="wap-wsg-idm-ecid-wtls8", long_name=None),
    OidEntry(oid="2.23.43.1.4.9", short_name="wap-wsg-idm-ecid-wtls9", long_name=None),
    OidEntry(oid="2.23.43.1.4.10", short_name="wap-wsg-idm-ecid-wtls10", long_name=None),
    OidEntry(oid="2.23.43.1.4.11", short_name="wap-wsg-idm-ecid-wtls11", long_name=None),
    OidEntry(oid="2.23.43.1.4.12", short_name="wap-wsg-idm-ecid-wtls12", long_name=None),
    OidEntry(oid="1.2.840.113533.7.66.10", short_name="CAST5-CBC", long_name="cast5-cbc"),
    OidEntry(oid="1.2.840.113533.7.66.12", short_name=None, long_name="pbeWithMD5AndCast5CBC"),
    OidEntry(
        oid="1.2.840.113533.7.66.13",
        short_name="id-PasswordBasedMAC",
        long_name="password based MAC",
    ),
    OidEntry(
        oid="1.2.840.113533.7.66.30",
        short_name="id-DHBasedMac",
        long_name="Diffie-Hellman based MAC",
    ),
    OidEntry(oid="1.2.840.113549", short_name="rsadsi", long_name="RSA Data Security, Inc."),
    OidEntry(oid="1.2.840.113549.1", short_name="pkcs", long_name="RSA Data Security, Inc. PKCS"),
    OidEntry(oid="1.2.840.113549.1.1", short_name="pkcs1", long_name=None),
    OidEntry(oid="1.2.840.113549.1.1.1", short_name=None, long_name="rsaEncryption"),
    OidEntry(oid="1.2.840.113549.1.1.2", short_name="RSA-MD2", long_name="md2WithRSAEncryption"),
    OidEntry(oid="1.2.840.113549.1.1.3", short_name="RSA-MD4", long_name="md4WithRSAEncryption"),
    OidEntry(oid="1.2.840.113549.1.1.4", short_name="RSA-MD5", long_name="md5WithRSAEncryption"),
    OidEntry(oid="1.2.840.113549.1.1.5", short_name="RSA-SHA1", long_name="sha1WithRSAEncryption"),
    OidEntry(oid="1.2.840.113549.1.1.7", short_name="RSAES-OAEP", long_name="rsaesOaep"),
    OidEntry(oid="1.2.840.113549.1.1.8", short_name="MGF1", long_name="mgf1"),
    OidEntry(oid="1.2.840.113549.1.1.9", short_name="PSPECIFIED", long_name="pSpecified"),
    OidEntry(oid="1.2.840.113549.1.1.10", short_name="RSASSA-PSS", long_name="rsassaPss"),
    OidEntry(
        oid="1.2.840.113549.1.1.11", short_name="RSA-SHA256", long_name="sha256WithRSAEncryption"
    ),
    OidEntry(
        oid="1.2.840.113549.1.1.12", short_name="RSA-SHA384", long_name="sha384WithRSAEncryption"
    ),
    OidEntry(
        oid="1.2.840.113549.1.1.13", short_name="RSA-SHA512", long_name="sha512WithRSAEncryption"
    ),
    OidEntry(
        oid="1.2.840.113549.1.1.14", short_name="RSA-SHA224", long_name="sha224WithRSAEncryption"
    ),
    OidEntry(
        oid="1.2.840.113549.1.1.15",
        short_name="RSA-SHA512/224",
        long_name="sha512-224WithRSAEncryption",
    ),
    OidEntry(
        oid="1.2.840.113549.1.1.16",
        short_name="RSA-SHA512/256",
        long_name="sha512-256WithRSAEncryption",
    ),
    OidEntry(oid="1.2.840.113549.1.3", short_name="pkcs3", long_name=None),
    OidEntry(oid="1.2.840.113549.1.3.1", short_name=None, long_name="dhKeyAgreement"),
    OidEntry(oid="1.2.840.113549.1.5", short_name="pkcs5", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.5.1", short_name="PBE-MD2-DES", long_name="pbeWithMD2AndDES-CBC"
    ),
    OidEntry(
        oid="1.2.840.113549.1.5.3", short_name="PBE-MD5-DES", long_name="pbeWithMD5AndDES-CBC"
    ),
    OidEntry(
        oid="1.2.840.113549.1.5.4", short_name="PBE-MD2-RC2-64", long_name="pbeWithMD2AndRC2-CBC"
    ),
    OidEntry(
        oid="1.2.840.113549.1.5.6", short_name="PBE-MD5-RC2-64", long_name="pbeWithMD5AndRC2-CBC"
    ),
    OidEntry(
        oid="1.2.840.113549.1.5.10", short_name="PBE-SHA1-DES", long_name="pbeWithSHA1AndDES-CBC"
    ),
    OidEntry(
        oid="1.2.840.113549.1.5.11", short_name="PBE-SHA1-RC2-64", long_name="pbeWithSHA1AndRC2-CBC"
    ),
    OidEntry(oid="1.2.840.113549.1.5.12", short_name=None, long_name="PBKDF2"),
    OidEntry(oid="1.2.840.113549.1.5.13", short_name=None, long_name="PBES2"),
    OidEntry(oid="1.2.840.113549.1.5.14", short_name=None, long_name="PBMAC1"),
    OidEntry(oid="1.2.840.113549.1.7", short_name="pkcs7", long_name=None),
    OidEntry(oid="1.2.840.113549.1.7.1", short_name=None, long_name="pkcs7-data"),
    OidEntry(oid="1.2.840.113549.1.7.2", short_name=None, long_name="pkcs7-signedData"),
    OidEntry(oid="1.2.840.113549.1.7.3", short_name=None, long_name="pkcs7-envelopedData"),
    OidEntry(oid="1.2.840.113549.1.7.4", short_name=None, long_name="pkcs7-signedAndEnvelopedData"),
    OidEntry(oid="1.2.840.113549.1.7.5", short_name=None, long_name="pkcs7-digestData"),
    OidEntry(oid="1.2.840.113549.1.7.6", short_name=None, long_name="pkcs7-encryptedData"),
    OidEntry(oid="1.2.840.113549.1.9", short_name="pkcs9", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.1", short_name=None, long_name="emailAddress"),
    OidEntry(oid="1.2.840.113549.1.9.2", short_name=None, long_name="unstructuredName"),
    OidEntry(oid="1.2.840.113549.1.9.3", short_name=None, long_name="contentType"),
    OidEntry(oid="1.2.840.113549.1.9.4", short_name=None, long_name="messageDigest"),
    OidEntry(oid="1.2.840.113549.1.9.5", short_name=None, long_name="signingTime"),
    OidEntry(oid="1.2.840.113549.1.9.6", short_name=None, long_name="countersignature"),
    OidEntry(oid="1.2.840.113549.1.9.7", short_name=None, long_name="challengePassword"),
    OidEntry(oid="1.2.840.113549.1.9.8", short_name=None, long_name="unstructuredAddress"),
    OidEntry(
        oid="1.2.840.113549.1.9.9", short_name=None, long_name="extendedCertificateAttributes"
    ),
    OidEntry(oid="1.2.840.113549.1.9.14", short_name="extReq", long_name="Extension Request"),
    OidEntry(oid="1.2.840.113549.1.9.15", short_name="SMIME-CAPS", long_name="S/MIME Capabilities"),
    OidEntry(oid="1.2.840.113549.1.9.16", short_name="SMIME", long_name="S/MIME"),
    OidEntry(oid="1.2.840.113549.1.9.16.0", short_name="id-smime-mod", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1", short_name="id-smime-ct", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.2", short_name="id-smime-aa", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.3", short_name="id-smime-alg", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.4", short_name="id-smime-cd", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.5", short_name="id-smime-spq", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.6", short_name="id-smime-cti", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.13", short_name="id-smime-ori", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.0.1", short_name="id-smime-mod-cms", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.0.2", short_name="id-smime-mod-ess", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.0.3", short_name="id-smime-mod-oid", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.0.4", short_name="id-smime-mod-msg-v3", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.0.5", short_name="id-smime-mod-ets-eSignature-88", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.0.6", short_name="id-smime-mod-ets-eSignature-97", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.0.7", short_name="id-smime-mod-ets-eSigPolicy-88", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.0.8", short_name="id-smime-mod-ets-eSigPolicy-97", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.1.1", short_name="id-smime-ct-receipt", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.2", short_name="id-smime-ct-authData", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.3", short_name="id-smime-ct-publishCert", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.4", short_name="id-smime-ct-TSTInfo", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.5", short_name="id-smime-ct-TDTInfo", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.6", short_name="id-smime-ct-contentInfo", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.7", short_name="id-smime-ct-DVCSRequestData", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.8", short_name="id-smime-ct-DVCSResponseData", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.9", short_name="id-smime-ct-compressedData", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.19", short_name="id-smime-ct-contentCollection", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.23", short_name="id-smime-ct-authEnvelopedData", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.1.24", short_name="id-ct-routeOriginAuthz", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.26", short_name="id-ct-rpkiManifest", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.27", short_name="id-ct-asciiTextWithCRLF", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.1.28", short_name="id-ct-xml", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.35", short_name="id-ct-rpkiGhostbusters", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.36", short_name="id-ct-resourceTaggedAttest", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.47", short_name="id-ct-geofeedCSVwithCRLF", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.1.48", short_name="id-ct-signedChecklist", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.49", short_name="id-ct-ASPA", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.1.50", short_name="id-ct-signedTAL", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.1.51", short_name="id-ct-rpkiSignedPrefixList", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.1", short_name="id-smime-aa-receiptRequest", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.2", short_name="id-smime-aa-securityLabel", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.3", short_name="id-smime-aa-mlExpandHistory", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.2.4", short_name="id-smime-aa-contentHint", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.5", short_name="id-smime-aa-msgSigDigest", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.6", short_name="id-smime-aa-encapContentType", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.7", short_name="id-smime-aa-contentIdentifier", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.2.8", short_name="id-smime-aa-macValue", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.9", short_name="id-smime-aa-equivalentLabels", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.10", short_name="id-smime-aa-contentReference", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.11", short_name="id-smime-aa-encrypKeyPref", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.12",
        short_name="id-smime-aa-signingCertificate",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.13", short_name="id-smime-aa-smimeEncryptCerts", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.14", short_name="id-smime-aa-timeStampToken", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.15", short_name="id-smime-aa-ets-sigPolicyId", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.16",
        short_name="id-smime-aa-ets-commitmentType",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.17",
        short_name="id-smime-aa-ets-signerLocation",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.18", short_name="id-smime-aa-ets-signerAttr", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.19", short_name="id-smime-aa-ets-otherSigCert", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.20",
        short_name="id-smime-aa-ets-contentTimestamp",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.21",
        short_name="id-smime-aa-ets-CertificateRefs",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.22",
        short_name="id-smime-aa-ets-RevocationRefs",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.23", short_name="id-smime-aa-ets-certValues", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.24",
        short_name="id-smime-aa-ets-revocationValues",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.25", short_name="id-smime-aa-ets-escTimeStamp", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.26",
        short_name="id-smime-aa-ets-certCRLTimestamp",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.27",
        short_name="id-smime-aa-ets-archiveTimeStamp",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.28", short_name="id-smime-aa-signatureType", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.2.29", short_name="id-smime-aa-dvcs-dvc", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.44", short_name="id-aa-ets-attrCertificateRefs", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.45", short_name="id-aa-ets-attrRevocationRefs", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.47",
        short_name="id-smime-aa-signingCertificateV2",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.2.48", short_name="id-aa-ets-archiveTimestampV2", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.3.1", short_name="id-smime-alg-ESDHwith3DES", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.3.2", short_name="id-smime-alg-ESDHwithRC2", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.3.3", short_name="id-smime-alg-3DESwrap", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.3.4", short_name="id-smime-alg-RC2wrap", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.3.5", short_name="id-smime-alg-ESDH", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.3.6", short_name="id-smime-alg-CMS3DESwrap", long_name=None
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.3.7", short_name="id-smime-alg-CMSRC2wrap", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.3.9", short_name="id-alg-PWRI-KEK", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.16.3.17", short_name="id-alg-hss-lms-hashsig", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.3.28",
        short_name="id-alg-hkdf-with-sha256",
        long_name="HKDF-SHA256",
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.3.29",
        short_name="id-alg-hkdf-with-sha384",
        long_name="HKDF-SHA384",
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.3.30",
        short_name="id-alg-hkdf-with-sha512",
        long_name="HKDF-SHA512",
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.4.1", short_name="id-smime-cd-ldap", long_name=None),
    OidEntry(
        oid="1.2.840.113549.1.9.16.5.1", short_name="id-smime-spq-ets-sqt-uri", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.5.2", short_name="id-smime-spq-ets-sqt-unotice", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.6.1", short_name="id-smime-cti-ets-proofOfOrigin", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.6.2",
        short_name="id-smime-cti-ets-proofOfReceipt",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.6.3",
        short_name="id-smime-cti-ets-proofOfDelivery",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.6.4", short_name="id-smime-cti-ets-proofOfSender", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.6.5",
        short_name="id-smime-cti-ets-proofOfApproval",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.840.113549.1.9.16.6.6",
        short_name="id-smime-cti-ets-proofOfCreation",
        long_name=None,
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.13.3", short_name="id-smime-ori-kem", long_name=None),
    OidEntry(oid="1.2.840.113549.1.9.20", short_name=None, long_name="friendlyName"),
    OidEntry(oid="1.2.840.113549.1.9.21", short_name=None, long_name="localKeyID"),
    OidEntry(oid="1.3.6.1.4.1.311.17.1", short_name="CSPName", long_name="Microsoft CSP Name"),
    OidEntry(
        oid="1.3.6.1.4.1.311.17.2", short_name="LocalKeySet", long_name="Microsoft Local Key set"
    ),
    OidEntry(oid="1.2.840.113549.1.9.22.1", short_name=None, long_name="x509Certificate"),
    OidEntry(oid="1.2.840.113549.1.9.22.2", short_name=None, long_name="sdsiCertificate"),
    OidEntry(oid="1.2.840.113549.1.9.23.1", short_name=None, long_name="x509Crl"),
    OidEntry(
        oid="1.2.840.113549.1.9.52", short_name="id-aa-CMSAlgorithmProtection", long_name=None
    ),
    OidEntry(
        oid="1.2.840.113549.1.12.1.1",
        short_name="PBE-SHA1-RC4-128",
        long_name="pbeWithSHA1And128BitRC4",
    ),
    OidEntry(
        oid="1.2.840.113549.1.12.1.2",
        short_name="PBE-SHA1-RC4-40",
        long_name="pbeWithSHA1And40BitRC4",
    ),
    OidEntry(
        oid="1.2.840.113549.1.12.1.3",
        short_name="PBE-SHA1-3DES",
        long_name="pbeWithSHA1And3-KeyTripleDES-CBC",
    ),
    OidEntry(
        oid="1.2.840.113549.1.12.1.4",
        short_name="PBE-SHA1-2DES",
        long_name="pbeWithSHA1And2-KeyTripleDES-CBC",
    ),
    OidEntry(
        oid="1.2.840.113549.1.12.1.5",
        short_name="PBE-SHA1-RC2-128",
        long_name="pbeWithSHA1And128BitRC2-CBC",
    ),
    OidEntry(
        oid="1.2.840.113549.1.12.1.6",
        short_name="PBE-SHA1-RC2-40",
        long_name="pbeWithSHA1And40BitRC2-CBC",
    ),
    OidEntry(oid="1.2.840.113549.1.12.10.1.1", short_name=None, long_name="keyBag"),
    OidEntry(oid="1.2.840.113549.1.12.10.1.2", short_name=None, long_name="pkcs8ShroudedKeyBag"),
    OidEntry(oid="1.2.840.113549.1.12.10.1.3", short_name=None, long_name="certBag"),
    OidEntry(oid="1.2.840.113549.1.12.10.1.4", short_name=None, long_name="crlBag"),
    OidEntry(oid="1.2.840.113549.1.12.10.1.5", short_name=None, long_name="secretBag"),
    OidEntry(oid="1.2.840.113549.1.12.10.1.6", short_name=None, long_name="safeContentsBag"),
    OidEntry(oid="1.2.840.113549.2.2", short_name="MD2", long_name="md2"),
    OidEntry(oid="1.2.840.113549.2.4", short_name="MD4", long_name="md4"),
    OidEntry(oid="1.2.840.113549.2.5", short_name="MD5", long_name="md5"),
    OidEntry(oid="1.2.840.113549.2.6", short_name=None, long_name="hmacWithMD5"),
    OidEntry(oid="1.2.840.113549.2.7", short_name=None, long_name="hmacWithSHA1"),
    OidEntry(oid="1.2.156.10197.1.301", short_name="SM2", long_name="sm2"),
    OidEntry(oid="1.2.156.10197.1.401", short_name="SM3", long_name="sm3"),
    OidEntry(oid="1.2.156.10197.1.504", short_name="RSA-SM3", long_name="sm3WithRSAEncryption"),
    OidEntry(oid="1.2.156.10197.1.501", short_name="SM2-SM3", long_name="SM2-with-SM3"),
    OidEntry(oid="1.2.156.10197.1.401.3.1", short_name=None, long_name="hmacWithSM3"),
    OidEntry(oid="1.2.840.113549.2.8", short_name=None, long_name="hmacWithSHA224"),
    OidEntry(oid="1.2.840.113549.2.9", short_name=None, long_name="hmacWithSHA256"),
    OidEntry(oid="1.2.840.113549.2.10", short_name=None, long_name="hmacWithSHA384"),
    OidEntry(oid="1.2.840.113549.2.11", short_name=None, long_name="hmacWithSHA512"),
    OidEntry(oid="1.2.840.113549.2.12", short_name=None, long_name="hmacWithSHA512-224"),
    OidEntry(oid="1.2.840.113549.2.13", short_name=None, long_name="hmacWithSHA512-256"),
    OidEntry(oid="1.2.840.113549.3.2", short_name="RC2-CBC", long_name="rc2-cbc"),
    OidEntry(oid="1.2.840.113549.3.4", short_name="RC4", long_name="rc4"),
    OidEntry(oid="1.2.840.113549.3.7", short_name="DES-EDE3-CBC", long_name="des-ede3-cbc"),
    OidEntry(oid="1.2.840.113549.3.8", short_name="RC5-CBC", long_name="rc5-cbc"),
    OidEntry(
        oid="1.3.6.1.4.1.311.2.1.14", short_name="msExtReq", long_name="Microsoft Extension Request"
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.2.1.21",
        short_name="msCodeInd",
        long_name="Microsoft Individual Code Signing",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.2.1.22",
        short_name="msCodeCom",
        long_name="Microsoft Commercial Code Signing",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.10.3.1",
        short_name="msCTLSign",
        long_name="Microsoft Trust List Signing",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.10.3.3", short_name="msSGC", long_name="Microsoft Server Gated Crypto"
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.10.3.4",
        short_name="msEFS",
        long_name="Microsoft Encrypted File System",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.20.2.2",
        short_name="msSmartcardLogin",
        long_name="Microsoft Smartcard Login",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.20.2.3", short_name="msUPN", long_name="Microsoft User Principal Name"
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.25.2",
        short_name="ms-ntds-sec-ext",
        long_name="Microsoft NTDS CA Extension",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.25.2.1",
        short_name="ms-ntds-obj-sid",
        long_name="Microsoft NTDS AD objectSid",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.21.7",
        short_name="ms-cert-templ",
        long_name="Microsoft certificate template",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.21.10",
        short_name="ms-app-policies",
        long_name="Microsoft Application Policies Extension",
    ),
    OidEntry(oid="1.3.6.1.4.1.188.7.1.1.2", short_name="IDEA-CBC", long_name="idea-cbc"),
    OidEntry(oid="1.3.6.1.4.1.3029.1.2", short_name="BF-CBC", long_name="bf-cbc"),
    OidEntry(oid="1.3.6.1.5.5.7", short_name="PKIX", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0", short_name="id-pkix-mod", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.1", short_name="id-pe", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.2", short_name="id-qt", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.3", short_name="id-kp", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4", short_name="id-it", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5", short_name="id-pkip", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.6", short_name="id-alg", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7", short_name="id-cmc", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.8", short_name="id-on", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.9", short_name="id-pda", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.10", short_name="id-aca", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.11", short_name="id-qcs", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.14", short_name="id-cp", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.12", short_name="id-cct", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.21", short_name="id-ppl", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.25.1", short_name="id-rdna-unsigned", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.48", short_name="id-ad", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.1", short_name="id-pkix1-explicit-88", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.2", short_name="id-pkix1-implicit-88", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.3", short_name="id-pkix1-explicit-93", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.4", short_name="id-pkix1-implicit-93", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.5", short_name="id-mod-crmf", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.6", short_name="id-mod-cmc", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.7", short_name="id-mod-kea-profile-88", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.8", short_name="id-mod-kea-profile-93", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.9", short_name="id-mod-cmp", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.10", short_name="id-mod-qualified-cert-88", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.11", short_name="id-mod-qualified-cert-93", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.12", short_name="id-mod-attribute-cert", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.13", short_name="id-mod-timestamp-protocol", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.14", short_name="id-mod-ocsp", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.15", short_name="id-mod-dvcs", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.16", short_name="id-mod-cmp2000", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.50", short_name="id-mod-cmp2000-02", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.99", short_name="id-mod-cmp2021-88", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.0.100", short_name="id-mod-cmp2021-02", long_name=None),
    OidEntry(
        oid="1.3.6.1.5.5.7.1.1",
        short_name="authorityInfoAccess",
        long_name="Authority Information Access",
    ),
    OidEntry(oid="1.3.6.1.5.5.7.1.2", short_name="biometricInfo", long_name="Biometric Info"),
    OidEntry(oid="1.3.6.1.5.5.7.1.3", short_name="qcStatements", long_name=None),
    OidEntry(
        oid="1.3.6.1.5.5.7.1.4", short_name="ac-auditIdentity", long_name="X509v3 Audit Identity"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.1.5", short_name="ac-targeting", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.1.6", short_name="aaControls", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.1.7", short_name="sbgp-ipAddrBlock", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.1.8", short_name="sbgp-autonomousSysNum", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.1.9", short_name="sbgp-routerIdentifier", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.1.10", short_name="ac-proxying", long_name=None),
    OidEntry(
        oid="1.3.6.1.5.5.7.1.11",
        short_name="subjectInfoAccess",
        long_name="Subject Information Access",
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.1.14",
        short_name="proxyCertInfo",
        long_name="Proxy Certificate Information",
    ),
    OidEntry(oid="1.3.6.1.5.5.7.1.24", short_name="tlsfeature", long_name="TLS Feature"),
    OidEntry(oid="1.3.6.1.5.5.7.1.28", short_name="sbgp-ipAddrBlockv2", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.1.29", short_name="sbgp-autonomousSysNumv2", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.2.1", short_name="id-qt-cps", long_name="Policy Qualifier CPS"),
    OidEntry(
        oid="1.3.6.1.5.5.7.2.2",
        short_name="id-qt-unotice",
        long_name="Policy Qualifier User Notice",
    ),
    OidEntry(oid="1.3.6.1.5.5.7.2.3", short_name="textNotice", long_name=None),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.1", short_name="serverAuth", long_name="TLS Web Server Authentication"
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.2", short_name="clientAuth", long_name="TLS Web Client Authentication"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.3.3", short_name="codeSigning", long_name="Code Signing"),
    OidEntry(oid="1.3.6.1.5.5.7.3.4", short_name="emailProtection", long_name="E-mail Protection"),
    OidEntry(oid="1.3.6.1.5.5.7.3.5", short_name="ipsecEndSystem", long_name="IPSec End System"),
    OidEntry(oid="1.3.6.1.5.5.7.3.6", short_name="ipsecTunnel", long_name="IPSec Tunnel"),
    OidEntry(oid="1.3.6.1.5.5.7.3.7", short_name="ipsecUser", long_name="IPSec User"),
    OidEntry(oid="1.3.6.1.5.5.7.3.8", short_name="timeStamping", long_name="Time Stamping"),
    OidEntry(oid="1.3.6.1.5.5.7.3.9", short_name="OCSPSigning", long_name="OCSP Signing"),
    OidEntry(oid="1.3.6.1.5.5.7.3.10", short_name="DVCS", long_name="dvcs"),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.17", short_name="ipsecIKE", long_name="ipsec Internet Key Exchange"
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.18", short_name="capwapAC", long_name="Ctrl/provision WAP Access"
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.19", short_name="capwapWTP", long_name="Ctrl/Provision WAP Termination"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.3.21", short_name="secureShellClient", long_name="SSH Client"),
    OidEntry(oid="1.3.6.1.5.5.7.3.22", short_name="secureShellServer", long_name="SSH Server"),
    OidEntry(oid="1.3.6.1.5.5.7.3.23", short_name="sendRouter", long_name="Send Router"),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.24", short_name="sendProxiedRouter", long_name="Send Proxied Router"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.3.25", short_name="sendOwner", long_name="Send Owner"),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.26", short_name="sendProxiedOwner", long_name="Send Proxied Owner"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.3.27", short_name="cmcCA", long_name="CMC Certificate Authority"),
    OidEntry(oid="1.3.6.1.5.5.7.3.28", short_name="cmcRA", long_name="CMC Registration Authority"),
    OidEntry(oid="1.3.6.1.5.5.7.3.29", short_name="cmcArchive", long_name="CMC Archive Server"),
    OidEntry(oid="1.3.6.1.5.5.7.3.30", short_name="id-kp-bgpsec-router", long_name="BGPsec Router"),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.31",
        short_name="id-kp-BrandIndicatorforMessageIdentification",
        long_name="Brand Indicator for Message Identification",
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.3.32",
        short_name="cmKGA",
        long_name="Certificate Management Key Generation Authority",
    ),
    OidEntry(oid="1.3.6.1.5.5.7.4.1", short_name="id-it-caProtEncCert", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.2", short_name="id-it-signKeyPairTypes", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.3", short_name="id-it-encKeyPairTypes", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.4", short_name="id-it-preferredSymmAlg", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.5", short_name="id-it-caKeyUpdateInfo", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.6", short_name="id-it-currentCRL", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.7", short_name="id-it-unsupportedOIDs", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.8", short_name="id-it-subscriptionRequest", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.9", short_name="id-it-subscriptionResponse", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.10", short_name="id-it-keyPairParamReq", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.11", short_name="id-it-keyPairParamRep", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.12", short_name="id-it-revPassphrase", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.13", short_name="id-it-implicitConfirm", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.14", short_name="id-it-confirmWaitTime", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.15", short_name="id-it-origPKIMessage", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.16", short_name="id-it-suppLangTags", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.17", short_name="id-it-caCerts", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.18", short_name="id-it-rootCaKeyUpdate", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.19", short_name="id-it-certReqTemplate", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.20", short_name="id-it-rootCaCert", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.21", short_name="id-it-certProfile", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.22", short_name="id-it-crlStatusList", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.4.23", short_name="id-it-crls", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1", short_name="id-regCtrl", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.2", short_name="id-regInfo", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.1", short_name="id-regCtrl-regToken", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.2", short_name="id-regCtrl-authenticator", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.3", short_name="id-regCtrl-pkiPublicationInfo", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.4", short_name="id-regCtrl-pkiArchiveOptions", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.5", short_name="id-regCtrl-oldCertID", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.6", short_name="id-regCtrl-protocolEncrKey", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.7", short_name="id-regCtrl-altCertTemplate", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.11", short_name="id-regCtrl-algId", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.1.12", short_name="id-regCtrl-rsaKeyLen", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.2.1", short_name="id-regInfo-utf8Pairs", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.5.2.2", short_name="id-regInfo-certReq", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.6.1", short_name="id-alg-des40", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.6.2", short_name="id-alg-noSignature", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.6.3", short_name="id-alg-dh-sig-hmac-sha1", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.6.4", short_name="id-alg-dh-pop", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.6.36", short_name="id-alg-unsigned", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.1", short_name="id-cmc-statusInfo", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.2", short_name="id-cmc-identification", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.3", short_name="id-cmc-identityProof", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.4", short_name="id-cmc-dataReturn", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.5", short_name="id-cmc-transactionId", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.6", short_name="id-cmc-senderNonce", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.7", short_name="id-cmc-recipientNonce", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.8", short_name="id-cmc-addExtensions", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.9", short_name="id-cmc-encryptedPOP", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.10", short_name="id-cmc-decryptedPOP", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.11", short_name="id-cmc-lraPOPWitness", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.15", short_name="id-cmc-getCert", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.16", short_name="id-cmc-getCRL", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.17", short_name="id-cmc-revokeRequest", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.18", short_name="id-cmc-regInfo", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.19", short_name="id-cmc-responseInfo", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.21", short_name="id-cmc-queryPending", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.22", short_name="id-cmc-popLinkRandom", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.23", short_name="id-cmc-popLinkWitness", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.7.24", short_name="id-cmc-confirmCertAcceptance", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.8.1", short_name="id-on-personalData", long_name=None),
    OidEntry(
        oid="1.3.6.1.5.5.7.8.3",
        short_name="id-on-permanentIdentifier",
        long_name="Permanent Identifier",
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.8.4",
        short_name="id-on-hardwareModuleName",
        long_name="Hardware Module Name",
    ),
    OidEntry(oid="1.3.6.1.5.5.7.8.5", short_name="id-on-xmppAddr", long_name="XmppAddr"),
    OidEntry(oid="1.3.6.1.5.5.7.8.7", short_name="id-on-dnsSRV", long_name="SRVName"),
    OidEntry(oid="1.3.6.1.5.5.7.8.8", short_name="id-on-NAIRealm", long_name="NAIRealm"),
    OidEntry(
        oid="1.3.6.1.5.5.7.8.9", short_name="id-on-SmtpUTF8Mailbox", long_name="Smtp UTF8 Mailbox"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.9.1", short_name="id-pda-dateOfBirth", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.9.2", short_name="id-pda-placeOfBirth", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.9.3", short_name="id-pda-gender", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.9.4", short_name="id-pda-countryOfCitizenship", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.9.5", short_name="id-pda-countryOfResidence", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.10.1", short_name="id-aca-authenticationInfo", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.10.2", short_name="id-aca-accessIdentity", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.10.3", short_name="id-aca-chargingIdentity", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.10.4", short_name="id-aca-group", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.10.5", short_name="id-aca-role", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.10.6", short_name="id-aca-encAttrs", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.11.1", short_name="id-qcs-pkixQCSyntax-v1", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.14.2", short_name="ipAddr-asNumber", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.14.3", short_name="ipAddr-asNumberv2", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.12.1", short_name="id-cct-crs", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.12.2", short_name="id-cct-PKIData", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.12.3", short_name="id-cct-PKIResponse", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.21.0", short_name="id-ppl-anyLanguage", long_name="Any language"),
    OidEntry(oid="1.3.6.1.5.5.7.21.1", short_name="id-ppl-inheritAll", long_name="Inherit all"),
    OidEntry(oid="1.3.6.1.5.5.7.21.2", short_name="id-ppl-independent", long_name="Independent"),
    OidEntry(oid="1.3.6.1.5.5.7.48.1", short_name="OCSP", long_name="OCSP"),
    OidEntry(oid="1.3.6.1.5.5.7.48.2", short_name="caIssuers", long_name="CA Issuers"),
    OidEntry(oid="1.3.6.1.5.5.7.48.3", short_name="ad_timestamping", long_name="AD Time Stamping"),
    OidEntry(oid="1.3.6.1.5.5.7.48.4", short_name="AD_DVCS", long_name="ad dvcs"),
    OidEntry(oid="1.3.6.1.5.5.7.48.5", short_name="caRepository", long_name="CA Repository"),
    OidEntry(oid="1.3.6.1.5.5.7.48.10", short_name="rpkiManifest", long_name="RPKI Manifest"),
    OidEntry(oid="1.3.6.1.5.5.7.48.11", short_name="signedObject", long_name="Signed Object"),
    OidEntry(oid="1.3.6.1.5.5.7.48.13", short_name="rpkiNotify", long_name="RPKI Notify"),
    OidEntry(
        oid="1.3.6.1.5.5.7.48.1.1", short_name="basicOCSPResponse", long_name="Basic OCSP Response"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.48.1.2", short_name="Nonce", long_name="OCSP Nonce"),
    OidEntry(oid="1.3.6.1.5.5.7.48.1.3", short_name="CrlID", long_name="OCSP CRL ID"),
    OidEntry(
        oid="1.3.6.1.5.5.7.48.1.4",
        short_name="acceptableResponses",
        long_name="Acceptable OCSP Responses",
    ),
    OidEntry(oid="1.3.6.1.5.5.7.48.1.5", short_name="noCheck", long_name="OCSP No Check"),
    OidEntry(
        oid="1.3.6.1.5.5.7.48.1.6", short_name="archiveCutoff", long_name="OCSP Archive Cutoff"
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.48.1.7", short_name="serviceLocator", long_name="OCSP Service Locator"
    ),
    OidEntry(
        oid="1.3.6.1.5.5.7.48.1.8", short_name="extendedStatus", long_name="Extended OCSP Status"
    ),
    OidEntry(oid="1.3.6.1.5.5.7.48.1.9", short_name="valid", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.48.1.10", short_name="path", long_name=None),
    OidEntry(oid="1.3.6.1.5.5.7.48.1.11", short_name="trustRoot", long_name="Trust Root"),
    OidEntry(oid="1.3.14.3.2", short_name="algorithm", long_name="algorithm"),
    OidEntry(oid="1.3.14.3.2.3", short_name="RSA-NP-MD5", long_name="md5WithRSA"),
    OidEntry(oid="1.3.14.3.2.6", short_name="DES-ECB", long_name="des-ecb"),
    OidEntry(oid="1.3.14.3.2.7", short_name="DES-CBC", long_name="des-cbc"),
    OidEntry(oid="1.3.14.3.2.8", short_name="DES-OFB", long_name="des-ofb"),
    OidEntry(oid="1.3.14.3.2.9", short_name="DES-CFB", long_name="des-cfb"),
    OidEntry(oid="1.3.14.3.2.11", short_name="rsaSignature", long_name=None),
    OidEntry(oid="1.3.14.3.2.12", short_name="DSA-old", long_name="dsaEncryption-old"),
    OidEntry(oid="1.3.14.3.2.13", short_name="DSA-SHA", long_name="dsaWithSHA"),
    OidEntry(oid="1.3.14.3.2.15", short_name="RSA-SHA", long_name="shaWithRSAEncryption"),
    OidEntry(oid="1.3.14.3.2.17", short_name="DES-EDE", long_name="des-ede"),
    OidEntry(oid="1.3.14.3.2.18", short_name="SHA", long_name="sha"),
    OidEntry(oid="1.3.14.3.2.26", short_name="SHA1", long_name="sha1"),
    OidEntry(oid="1.3.14.3.2.27", short_name="DSA-SHA1-old", long_name="dsaWithSHA1-old"),
    OidEntry(oid="1.3.14.3.2.29", short_name="RSA-SHA1-2", long_name="sha1WithRSA"),
    OidEntry(oid="1.3.36.3.2.1", short_name="RIPEMD160", long_name="ripemd160"),
    OidEntry(oid="1.3.36.3.3.1.2", short_name="RSA-RIPEMD160", long_name="ripemd160WithRSA"),
    OidEntry(oid="1.3.6.1.4.1.1722.12.2.1", short_name="BLAKE2BMAC", long_name="blake2bmac"),
    OidEntry(oid="1.3.6.1.4.1.1722.12.2.2", short_name="BLAKE2SMAC", long_name="blake2smac"),
    OidEntry(oid="1.3.6.1.4.1.1722.12.2.1.16", short_name="BLAKE2b512", long_name="blake2b512"),
    OidEntry(oid="1.3.6.1.4.1.1722.12.2.2.8", short_name="BLAKE2s256", long_name="blake2s256"),
    OidEntry(oid="1.3.101.1.4.1", short_name="SXNetID", long_name="Strong Extranet ID"),
    OidEntry(oid="2.5", short_name="X500", long_name="directory services (X.500)"),
    OidEntry(oid="2.5.4", short_name="X509", long_name=None),
    OidEntry(oid="2.5.4.3", short_name="CN", long_name="commonName"),
    OidEntry(oid="2.5.4.4", short_name="SN", long_name="surname"),
    OidEntry(oid="2.5.4.5", short_name=None, long_name="serialNumber"),
    OidEntry(oid="2.5.4.6", short_name="C", long_name="countryName"),
    OidEntry(oid="2.5.4.7", short_name="L", long_name="localityName"),
    OidEntry(oid="2.5.4.8", short_name="ST", long_name="stateOrProvinceName"),
    OidEntry(oid="2.5.4.9", short_name="street", long_name="streetAddress"),
    OidEntry(oid="2.5.4.10", short_name="O", long_name="organizationName"),
    OidEntry(oid="2.5.4.11", short_name="OU", long_name="organizationalUnitName"),
    OidEntry(oid="2.5.4.12", short_name="title", long_name="title"),
    OidEntry(oid="2.5.4.13", short_name=None, long_name="description"),
    OidEntry(oid="2.5.4.14", short_name=None, long_name="searchGuide"),
    OidEntry(oid="2.5.4.15", short_name=None, long_name="businessCategory"),
    OidEntry(oid="2.5.4.16", short_name=None, long_name="postalAddress"),
    OidEntry(oid="2.5.4.17", short_name=None, long_name="postalCode"),
    OidEntry(oid="2.5.4.18", short_name=None, long_name="postOfficeBox"),
    OidEntry(oid="2.5.4.19", short_name=None, long_name="physicalDeliveryOfficeName"),
    OidEntry(oid="2.5.4.20", short_name=None, long_name="telephoneNumber"),
    OidEntry(oid="2.5.4.21", short_name=None, long_name="telexNumber"),
    OidEntry(oid="2.5.4.22", short_name=None, long_name="teletexTerminalIdentifier"),
    OidEntry(oid="2.5.4.23", short_name=None, long_name="facsimileTelephoneNumber"),
    OidEntry(oid="2.5.4.24", short_name=None, long_name="x121Address"),
    OidEntry(oid="2.5.4.25", short_name=None, long_name="internationaliSDNNumber"),
    OidEntry(oid="2.5.4.26", short_name=None, long_name="registeredAddress"),
    OidEntry(oid="2.5.4.27", short_name=None, long_name="destinationIndicator"),
    OidEntry(oid="2.5.4.28", short_name=None, long_name="preferredDeliveryMethod"),
    OidEntry(oid="2.5.4.29", short_name=None, long_name="presentationAddress"),
    OidEntry(oid="2.5.4.30", short_name=None, long_name="supportedApplicationContext"),
    OidEntry(oid="2.5.4.31", short_name="member", long_name=None),
    OidEntry(oid="2.5.4.32", short_name="owner", long_name=None),
    OidEntry(oid="2.5.4.33", short_name=None, long_name="roleOccupant"),
    OidEntry(oid="2.5.4.34", short_name="seeAlso", long_name=None),
    OidEntry(oid="2.5.4.35", short_name=None, long_name="userPassword"),
    OidEntry(oid="2.5.4.36", short_name=None, long_name="userCertificate"),
    OidEntry(oid="2.5.4.37", short_name=None, long_name="cACertificate"),
    OidEntry(oid="2.5.4.38", short_name=None, long_name="authorityRevocationList"),
    OidEntry(oid="2.5.4.39", short_name=None, long_name="certificateRevocationList"),
    OidEntry(oid="2.5.4.40", short_name=None, long_name="crossCertificatePair"),
    OidEntry(oid="2.5.4.41", short_name="name", long_name="name"),
    OidEntry(oid="2.5.4.42", short_name="GN", long_name="givenName"),
    OidEntry(oid="2.5.4.43", short_name="initials", long_name="initials"),
    OidEntry(oid="2.5.4.44", short_name=None, long_name="generationQualifier"),
    OidEntry(oid="2.5.4.45", short_name=None, long_name="x500UniqueIdentifier"),
    OidEntry(oid="2.5.4.46", short_name="dnQualifier", long_name="dnQualifier"),
    OidEntry(oid="2.5.4.47", short_name=None, long_name="enhancedSearchGuide"),
    OidEntry(oid="2.5.4.48", short_name=None, long_name="protocolInformation"),
    OidEntry(oid="2.5.4.49", short_name=None, long_name="distinguishedName"),
    OidEntry(oid="2.5.4.50", short_name=None, long_name="uniqueMember"),
    OidEntry(oid="2.5.4.51", short_name=None, long_name="houseIdentifier"),
    OidEntry(oid="2.5.4.52", short_name=None, long_name="supportedAlgorithms"),
    OidEntry(oid="2.5.4.53", short_name=None, long_name="deltaRevocationList"),
    OidEntry(oid="2.5.4.54", short_name="dmdName", long_name=None),
    OidEntry(oid="2.5.4.65", short_name=None, long_name="pseudonym"),
    OidEntry(oid="2.5.4.72", short_name="role", long_name="role"),
    OidEntry(oid="2.5.4.97", short_name=None, long_name="organizationIdentifier"),
    OidEntry(oid="2.5.4.98", short_name="c3", long_name="countryCode3c"),
    OidEntry(oid="2.5.4.99", short_name="n3", long_name="countryCode3n"),
    OidEntry(oid="2.5.4.100", short_name=None, long_name="dnsName"),
    OidEntry(oid="2.5.8", short_name="X500algorithms", long_name="directory services - algorithms"),
    OidEntry(oid="2.5.8.1.1", short_name="RSA", long_name="rsa"),
    OidEntry(oid="2.5.8.3.100", short_name="RSA-MDC2", long_name="mdc2WithRSA"),
    OidEntry(oid="2.5.8.3.101", short_name="MDC2", long_name="mdc2"),
    OidEntry(oid="2.5.29", short_name="id-ce", long_name=None),
    OidEntry(
        oid="2.5.29.9",
        short_name="subjectDirectoryAttributes",
        long_name="X509v3 Subject Directory Attributes",
    ),
    OidEntry(
        oid="2.5.29.14",
        short_name="subjectKeyIdentifier",
        long_name="X509v3 Subject Key Identifier",
    ),
    OidEntry(oid="2.5.29.15", short_name="keyUsage", long_name="X509v3 Key Usage"),
    OidEntry(
        oid="2.5.29.16",
        short_name="privateKeyUsagePeriod",
        long_name="X509v3 Private Key Usage Period",
    ),
    OidEntry(
        oid="2.5.29.17", short_name="subjectAltName", long_name="X509v3 Subject Alternative Name"
    ),
    OidEntry(
        oid="2.5.29.18", short_name="issuerAltName", long_name="X509v3 Issuer Alternative Name"
    ),
    OidEntry(oid="2.5.29.19", short_name="basicConstraints", long_name="X509v3 Basic Constraints"),
    OidEntry(oid="2.5.29.20", short_name="crlNumber", long_name="X509v3 CRL Number"),
    OidEntry(oid="2.5.29.21", short_name="CRLReason", long_name="X509v3 CRL Reason Code"),
    OidEntry(oid="2.5.29.24", short_name="invalidityDate", long_name="Invalidity Date"),
    OidEntry(oid="2.5.29.27", short_name="deltaCRL", long_name="X509v3 Delta CRL Indicator"),
    OidEntry(
        oid="2.5.29.28",
        short_name="issuingDistributionPoint",
        long_name="X509v3 Issuing Distribution Point",
    ),
    OidEntry(
        oid="2.5.29.29", short_name="certificateIssuer", long_name="X509v3 Certificate Issuer"
    ),
    OidEntry(oid="2.5.29.30", short_name="nameConstraints", long_name="X509v3 Name Constraints"),
    OidEntry(
        oid="2.5.29.31",
        short_name="crlDistributionPoints",
        long_name="X509v3 CRL Distribution Points",
    ),
    OidEntry(
        oid="2.5.29.32", short_name="certificatePolicies", long_name="X509v3 Certificate Policies"
    ),
    OidEntry(oid="2.5.29.32.0", short_name="anyPolicy", long_name="X509v3 Any Policy"),
    OidEntry(oid="2.5.29.33", short_name="policyMappings", long_name="X509v3 Policy Mappings"),
    OidEntry(
        oid="2.5.29.35",
        short_name="authorityKeyIdentifier",
        long_name="X509v3 Authority Key Identifier",
    ),
    OidEntry(
        oid="2.5.29.36", short_name="policyConstraints", long_name="X509v3 Policy Constraints"
    ),
    OidEntry(oid="2.5.29.37", short_name="extendedKeyUsage", long_name="X509v3 Extended Key Usage"),
    OidEntry(
        oid="2.5.29.38",
        short_name="authorityAttributeIdentifier",
        long_name="X509v3 Authority Attribute Identifier",
    ),
    OidEntry(
        oid="2.5.29.39",
        short_name="roleSpecCertIdentifier",
        long_name="X509v3 Role Specification Certificate Identifier",
    ),
    OidEntry(
        oid="2.5.29.41",
        short_name="basicAttConstraints",
        long_name="X509v3 Basic Attribute Certificate Constraints",
    ),
    OidEntry(
        oid="2.5.29.42",
        short_name="delegatedNameConstraints",
        long_name="X509v3 Delegated Name Constraints",
    ),
    OidEntry(
        oid="2.5.29.43", short_name="timeSpecification", long_name="X509v3 Time Specification"
    ),
    OidEntry(oid="2.5.29.46", short_name="freshestCRL", long_name="X509v3 Freshest CRL"),
    OidEntry(
        oid="2.5.29.48", short_name="attributeDescriptor", long_name="X509v3 Attribute Descriptor"
    ),
    OidEntry(oid="2.5.29.49", short_name="userNotice", long_name="X509v3 User Notice"),
    OidEntry(
        oid="2.5.29.50",
        short_name="sOAIdentifier",
        long_name="X509v3 Source of Authority Identifier",
    ),
    OidEntry(
        oid="2.5.29.52",
        short_name="acceptableCertPolicies",
        long_name="X509v3 Acceptable Certification Policies",
    ),
    OidEntry(oid="2.5.29.54", short_name="inhibitAnyPolicy", long_name="X509v3 Inhibit Any Policy"),
    OidEntry(oid="2.5.29.55", short_name="targetInformation", long_name="X509v3 AC Targeting"),
    OidEntry(oid="2.5.29.56", short_name="noRevAvail", long_name="X509v3 No Revocation Available"),
    OidEntry(
        oid="2.5.29.57",
        short_name="acceptablePrivPolicies",
        long_name="X509v3 Acceptable Privilege Policies",
    ),
    OidEntry(oid="2.5.29.61", short_name="indirectIssuer", long_name="X509v3 Indirect Issuer"),
    OidEntry(oid="2.5.29.62", short_name="noAssertion", long_name="X509v3 No Assertion"),
    OidEntry(
        oid="2.5.29.63",
        short_name="aAissuingDistributionPoint",
        long_name="X509v3 Attribute Authority Issuing Distribution Point",
    ),
    OidEntry(
        oid="2.5.29.64", short_name="issuedOnBehalfOf", long_name="X509v3 Issued On Behalf Of"
    ),
    OidEntry(oid="2.5.29.65", short_name="singleUse", long_name="X509v3 Single Use"),
    OidEntry(oid="2.5.29.66", short_name="groupAC", long_name="X509v3 Group Attribute Certificate"),
    OidEntry(
        oid="2.5.29.67",
        short_name="allowedAttributeAssignments",
        long_name="X509v3 Allowed Attribute Assignments",
    ),
    OidEntry(
        oid="2.5.29.68", short_name="attributeMappings", long_name="X509v3 Attribute Mappings"
    ),
    OidEntry(
        oid="2.5.29.69",
        short_name="holderNameConstraints",
        long_name="X509v3 Holder Name Constraints",
    ),
    OidEntry(
        oid="2.5.29.70",
        short_name="authorizationValidation",
        long_name="X509v3 Authorization Validation",
    ),
    OidEntry(oid="2.5.29.71", short_name="protRestrict", long_name="X509v3 Protocol Restriction"),
    OidEntry(
        oid="2.5.29.72",
        short_name="subjectAltPublicKeyInfo",
        long_name="X509v3 Subject Alternative Public Key Info",
    ),
    OidEntry(
        oid="2.5.29.73",
        short_name="altSignatureAlgorithm",
        long_name="X509v3 Alternative Signature Algorithm",
    ),
    OidEntry(
        oid="2.5.29.74",
        short_name="altSignatureValue",
        long_name="X509v3 Alternative Signature Value",
    ),
    OidEntry(
        oid="2.5.29.75",
        short_name="associatedInformation",
        long_name="X509v3 Associated Information",
    ),
    OidEntry(
        oid="2.5.29.37.0", short_name="anyExtendedKeyUsage", long_name="Any Extended Key Usage"
    ),
    OidEntry(
        oid="2.16.840.1.113730", short_name="Netscape", long_name="Netscape Communications Corp."
    ),
    OidEntry(
        oid="2.16.840.1.113730.1",
        short_name="nsCertExt",
        long_name="Netscape Certificate Extension",
    ),
    OidEntry(oid="2.16.840.1.113730.2", short_name="nsDataType", long_name="Netscape Data Type"),
    OidEntry(oid="2.16.840.1.113730.1.1", short_name="nsCertType", long_name="Netscape Cert Type"),
    OidEntry(oid="2.16.840.1.113730.1.2", short_name="nsBaseUrl", long_name="Netscape Base Url"),
    OidEntry(
        oid="2.16.840.1.113730.1.3",
        short_name="nsRevocationUrl",
        long_name="Netscape Revocation Url",
    ),
    OidEntry(
        oid="2.16.840.1.113730.1.4",
        short_name="nsCaRevocationUrl",
        long_name="Netscape CA Revocation Url",
    ),
    OidEntry(
        oid="2.16.840.1.113730.1.7", short_name="nsRenewalUrl", long_name="Netscape Renewal Url"
    ),
    OidEntry(
        oid="2.16.840.1.113730.1.8", short_name="nsCaPolicyUrl", long_name="Netscape CA Policy Url"
    ),
    OidEntry(
        oid="2.16.840.1.113730.1.12",
        short_name="nsSslServerName",
        long_name="Netscape SSL Server Name",
    ),
    OidEntry(oid="2.16.840.1.113730.1.13", short_name="nsComment", long_name="Netscape Comment"),
    OidEntry(
        oid="2.16.840.1.113730.2.5",
        short_name="nsCertSequence",
        long_name="Netscape Certificate Sequence",
    ),
    OidEntry(
        oid="2.16.840.1.113730.4.1", short_name="nsSGC", long_name="Netscape Server Gated Crypto"
    ),
    OidEntry(oid="1.3", short_name="ORG", long_name="org"),
    OidEntry(oid="1.3.6", short_name="DOD", long_name="dod"),
    OidEntry(oid="1.3.6.1", short_name="IANA", long_name="iana"),
    OidEntry(oid="1.3.6.1.1", short_name="directory", long_name="Directory"),
    OidEntry(oid="1.3.6.1.2", short_name="mgmt", long_name="Management"),
    OidEntry(oid="1.3.6.1.3", short_name="experimental", long_name="Experimental"),
    OidEntry(oid="1.3.6.1.4", short_name="private", long_name="Private"),
    OidEntry(oid="1.3.6.1.5", short_name="security", long_name="Security"),
    OidEntry(oid="1.3.6.1.6", short_name="snmpv2", long_name="SNMPv2"),
    OidEntry(oid="1.3.6.1.7", short_name=None, long_name="Mail"),
    OidEntry(oid="1.3.6.1.4.1", short_name="enterprises", long_name="Enterprises"),
    OidEntry(oid="1.3.6.1.4.1.1466.344", short_name="dcobject", long_name="dcObject"),
    OidEntry(
        oid="1.3.6.1.4.1.45605.1",
        short_name="id-kp-wisun-fan-device",
        long_name="Wi-SUN Alliance Field Area Network (FAN)",
    ),
    OidEntry(oid="1.3.6.1.7.1", short_name="mime-mhs", long_name="MIME MHS"),
    OidEntry(oid="1.3.6.1.7.1.1", short_name="mime-mhs-headings", long_name="mime-mhs-headings"),
    OidEntry(oid="1.3.6.1.7.1.2", short_name="mime-mhs-bodies", long_name="mime-mhs-bodies"),
    OidEntry(
        oid="1.3.6.1.7.1.1.1",
        short_name="id-hex-partial-message",
        long_name="id-hex-partial-message",
    ),
    OidEntry(
        oid="1.3.6.1.7.1.1.2",
        short_name="id-hex-multipart-message",
        long_name="id-hex-multipart-message",
    ),
    OidEntry(oid="1.2.840.113549.1.9.16.3.8", short_name="ZLIB", long_name="zlib compression"),
    OidEntry(oid="2.16.840.1.101.3.4.1.1", short_name="AES-128-ECB", long_name="aes-128-ecb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.2", short_name="AES-128-CBC", long_name="aes-128-cbc"),
    OidEntry(oid="2.16.840.1.101.3.4.1.3", short_name="AES-128-OFB", long_name="aes-128-ofb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.4", short_name="AES-128-CFB", long_name="aes-128-cfb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.5", short_name="id-aes128-wrap", long_name=None),
    OidEntry(oid="2.16.840.1.101.3.4.1.6", short_name="id-aes128-GCM", long_name="aes-128-gcm"),
    OidEntry(oid="2.16.840.1.101.3.4.1.7", short_name="id-aes128-CCM", long_name="aes-128-ccm"),
    OidEntry(oid="2.16.840.1.101.3.4.1.8", short_name="id-aes128-wrap-pad", long_name=None),
    OidEntry(oid="2.16.840.1.101.3.4.1.21", short_name="AES-192-ECB", long_name="aes-192-ecb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.22", short_name="AES-192-CBC", long_name="aes-192-cbc"),
    OidEntry(oid="2.16.840.1.101.3.4.1.23", short_name="AES-192-OFB", long_name="aes-192-ofb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.24", short_name="AES-192-CFB", long_name="aes-192-cfb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.25", short_name="id-aes192-wrap", long_name=None),
    OidEntry(oid="2.16.840.1.101.3.4.1.26", short_name="id-aes192-GCM", long_name="aes-192-gcm"),
    OidEntry(oid="2.16.840.1.101.3.4.1.27", short_name="id-aes192-CCM", long_name="aes-192-ccm"),
    OidEntry(oid="2.16.840.1.101.3.4.1.28", short_name="id-aes192-wrap-pad", long_name=None),
    OidEntry(oid="2.16.840.1.101.3.4.1.41", short_name="AES-256-ECB", long_name="aes-256-ecb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.42", short_name="AES-256-CBC", long_name="aes-256-cbc"),
    OidEntry(oid="2.16.840.1.101.3.4.1.43", short_name="AES-256-OFB", long_name="aes-256-ofb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.44", short_name="AES-256-CFB", long_name="aes-256-cfb"),
    OidEntry(oid="2.16.840.1.101.3.4.1.45", short_name="id-aes256-wrap", long_name=None),
    OidEntry(oid="2.16.840.1.101.3.4.1.46", short_name="id-aes256-GCM", long_name="aes-256-gcm"),
    OidEntry(oid="2.16.840.1.101.3.4.1.47", short_name="id-aes256-CCM", long_name="aes-256-ccm"),
    OidEntry(oid="2.16.840.1.101.3.4.1.48", short_name="id-aes256-wrap-pad", long_name=None),
    OidEntry(oid="1.3.111.2.1619.0.1.1", short_name="AES-128-XTS", long_name="aes-128-xts"),
    OidEntry(oid="1.3.111.2.1619.0.1.2", short_name="AES-256-XTS", long_name="aes-256-xts"),
    OidEntry(oid="2.16.840.1.101.3.4.2.1", short_name="SHA256", long_name="sha256"),
    OidEntry(oid="2.16.840.1.101.3.4.2.2", short_name="SHA384", long_name="sha384"),
    OidEntry(oid="2.16.840.1.101.3.4.2.3", short_name="SHA512", long_name="sha512"),
    OidEntry(oid="2.16.840.1.101.3.4.2.4", short_name="SHA224", long_name="sha224"),
    OidEntry(oid="2.16.840.1.101.3.4.2.5", short_name="SHA512-224", long_name="sha512-224"),
    OidEntry(oid="2.16.840.1.101.3.4.2.6", short_name="SHA512-256", long_name="sha512-256"),
    OidEntry(oid="2.16.840.1.101.3.4.2.7", short_name="SHA3-224", long_name="sha3-224"),
    OidEntry(oid="2.16.840.1.101.3.4.2.8", short_name="SHA3-256", long_name="sha3-256"),
    OidEntry(oid="2.16.840.1.101.3.4.2.9", short_name="SHA3-384", long_name="sha3-384"),
    OidEntry(oid="2.16.840.1.101.3.4.2.10", short_name="SHA3-512", long_name="sha3-512"),
    OidEntry(oid="2.16.840.1.101.3.4.2.11", short_name="SHAKE128", long_name="shake128"),
    OidEntry(oid="2.16.840.1.101.3.4.2.12", short_name="SHAKE256", long_name="shake256"),
    OidEntry(
        oid="2.16.840.1.101.3.4.2.13", short_name="id-hmacWithSHA3-224", long_name="hmac-sha3-224"
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.2.14", short_name="id-hmacWithSHA3-256", long_name="hmac-sha3-256"
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.2.15", short_name="id-hmacWithSHA3-384", long_name="hmac-sha3-384"
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.2.16", short_name="id-hmacWithSHA3-512", long_name="hmac-sha3-512"
    ),
    OidEntry(oid="2.16.840.1.101.3.4.2.19", short_name="KMAC128", long_name="kmac128"),
    OidEntry(oid="2.16.840.1.101.3.4.2.20", short_name="KMAC256", long_name="kmac256"),
    OidEntry(oid="2.16.840.1.101.3.4.3.1", short_name="dsa_with_SHA224", long_name=None),
    OidEntry(oid="2.16.840.1.101.3.4.3.2", short_name="dsa_with_SHA256", long_name=None),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.3", short_name="id-dsa-with-sha384", long_name="dsa_with_SHA384"
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.4", short_name="id-dsa-with-sha512", long_name="dsa_with_SHA512"
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.5",
        short_name="id-dsa-with-sha3-224",
        long_name="dsa_with_SHA3-224",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.6",
        short_name="id-dsa-with-sha3-256",
        long_name="dsa_with_SHA3-256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.7",
        short_name="id-dsa-with-sha3-384",
        long_name="dsa_with_SHA3-384",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.8",
        short_name="id-dsa-with-sha3-512",
        long_name="dsa_with_SHA3-512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.9",
        short_name="id-ecdsa-with-sha3-224",
        long_name="ecdsa_with_SHA3-224",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.10",
        short_name="id-ecdsa-with-sha3-256",
        long_name="ecdsa_with_SHA3-256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.11",
        short_name="id-ecdsa-with-sha3-384",
        long_name="ecdsa_with_SHA3-384",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.12",
        short_name="id-ecdsa-with-sha3-512",
        long_name="ecdsa_with_SHA3-512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.13",
        short_name="id-rsassa-pkcs1-v1_5-with-sha3-224",
        long_name="RSA-SHA3-224",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.14",
        short_name="id-rsassa-pkcs1-v1_5-with-sha3-256",
        long_name="RSA-SHA3-256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.15",
        short_name="id-rsassa-pkcs1-v1_5-with-sha3-384",
        long_name="RSA-SHA3-384",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.16",
        short_name="id-rsassa-pkcs1-v1_5-with-sha3-512",
        long_name="RSA-SHA3-512",
    ),
    OidEntry(oid="2.16.840.1.101.3.4.3.17", short_name="id-ml-dsa-44", long_name="ML-DSA-44"),
    OidEntry(oid="2.16.840.1.101.3.4.3.18", short_name="id-ml-dsa-65", long_name="ML-DSA-65"),
    OidEntry(oid="2.16.840.1.101.3.4.3.19", short_name="id-ml-dsa-87", long_name="ML-DSA-87"),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.20",
        short_name="id-slh-dsa-sha2-128s",
        long_name="SLH-DSA-SHA2-128s",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.21",
        short_name="id-slh-dsa-sha2-128f",
        long_name="SLH-DSA-SHA2-128f",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.22",
        short_name="id-slh-dsa-sha2-192s",
        long_name="SLH-DSA-SHA2-192s",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.23",
        short_name="id-slh-dsa-sha2-192f",
        long_name="SLH-DSA-SHA2-192f",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.24",
        short_name="id-slh-dsa-sha2-256s",
        long_name="SLH-DSA-SHA2-256s",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.25",
        short_name="id-slh-dsa-sha2-256f",
        long_name="SLH-DSA-SHA2-256f",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.26",
        short_name="id-slh-dsa-shake-128s",
        long_name="SLH-DSA-SHAKE-128s",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.27",
        short_name="id-slh-dsa-shake-128f",
        long_name="SLH-DSA-SHAKE-128f",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.28",
        short_name="id-slh-dsa-shake-192s",
        long_name="SLH-DSA-SHAKE-192s",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.29",
        short_name="id-slh-dsa-shake-192f",
        long_name="SLH-DSA-SHAKE-192f",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.30",
        short_name="id-slh-dsa-shake-256s",
        long_name="SLH-DSA-SHAKE-256s",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.31",
        short_name="id-slh-dsa-shake-256f",
        long_name="SLH-DSA-SHAKE-256f",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.32",
        short_name="id-hash-ml-dsa-44-with-sha512",
        long_name="HASH-ML-DSA-44-WITH-SHA512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.33",
        short_name="id-hash-ml-dsa-65-with-sha512",
        long_name="HASH-ML-DSA-65-WITH-SHA512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.34",
        short_name="id-hash-ml-dsa-87-with-sha512",
        long_name="HASH-ML-DSA-87-WITH-SHA512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.35",
        short_name="id-hash-slh-dsa-sha2-128s-with-sha256",
        long_name="SLH-DSA-SHA2-128s-WITH-SHA256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.36",
        short_name="id-hash-slh-dsa-sha2-128f-with-sha256",
        long_name="SLH-DSA-SHA2-128f-WITH-SHA256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.37",
        short_name="id-hash-slh-dsa-sha2-192s-with-sha512",
        long_name="SLH-DSA-SHA2-192s-WITH-SHA512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.38",
        short_name="id-hash-slh-dsa-sha2-192f-with-sha512",
        long_name="SLH-DSA-SHA2-192f-WITH-SHA512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.39",
        short_name="id-hash-slh-dsa-sha2-256s-with-sha512",
        long_name="SLH-DSA-SHA2-256s-WITH-SHA512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.40",
        short_name="id-hash-slh-dsa-sha2-256f-with-sha512",
        long_name="SLH-DSA-SHA2-256f-WITH-SHA512",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.41",
        short_name="id-hash-slh-dsa-shake-128s-with-shake128",
        long_name="SLH-DSA-SHAKE-128s-WITH-SHAKE128",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.42",
        short_name="id-hash-slh-dsa-shake-128f-with-shake128",
        long_name="SLH-DSA-SHAKE-128f-WITH-SHAKE128",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.43",
        short_name="id-hash-slh-dsa-shake-192s-with-shake256",
        long_name="SLH-DSA-SHAKE-192s-WITH-SHAKE256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.44",
        short_name="id-hash-slh-dsa-shake-192f-with-shake256",
        long_name="SLH-DSA-SHAKE-192f-WITH-SHAKE256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.45",
        short_name="id-hash-slh-dsa-shake-256s-with-shake256",
        long_name="SLH-DSA-SHAKE-256s-WITH-SHAKE256",
    ),
    OidEntry(
        oid="2.16.840.1.101.3.4.3.46",
        short_name="id-hash-slh-dsa-shake-256f-with-shake256",
        long_name="SLH-DSA-SHAKE-256f-WITH-SHAKE256",
    ),
    OidEntry(oid="2.5.29.23", short_name="holdInstructionCode", long_name="Hold Instruction Code"),
    OidEntry(
        oid="1.2.840.10040.2.1", short_name="holdInstructionNone", long_name="Hold Instruction None"
    ),
    OidEntry(
        oid="1.2.840.10040.2.2",
        short_name="holdInstructionCallIssuer",
        long_name="Hold Instruction Call Issuer",
    ),
    OidEntry(
        oid="1.2.840.10040.2.3",
        short_name="holdInstructionReject",
        long_name="Hold Instruction Reject",
    ),
    OidEntry(oid="0.4", short_name="itu-t-identified-organization", long_name=None),
    OidEntry(oid="0.4.0", short_name="etsi", long_name=None),
    OidEntry(oid="0.4.0.1733", short_name="electronic-signature-standard", long_name=None),
    OidEntry(oid="0.4.0.1733.2", short_name="ess-attributes", long_name=None),
    OidEntry(oid="0.4.0.1733.2.1", short_name="id-aa-ets-mimeType", long_name=None),
    OidEntry(oid="0.4.0.1733.2.2", short_name="id-aa-ets-longTermValidation", long_name=None),
    OidEntry(oid="0.4.0.1733.2.3", short_name="id-aa-ets-SignaturePolicyDocument", long_name=None),
    OidEntry(oid="0.4.0.1733.2.4", short_name="id-aa-ets-archiveTimestampV3", long_name=None),
    OidEntry(oid="0.4.0.1733.2.5", short_name="id-aa-ATSHashIndex", long_name=None),
    OidEntry(oid="0.4.0.19122", short_name="cades", long_name=None),
    OidEntry(oid="0.4.0.19122.1", short_name="cades-attributes", long_name=None),
    OidEntry(oid="0.4.0.19122.1.1", short_name="id-aa-ets-signerAttrV2", long_name=None),
    OidEntry(oid="0.4.0.19122.1.3", short_name="id-aa-ets-sigPolicyStore", long_name=None),
    OidEntry(oid="0.4.0.19122.1.4", short_name="id-aa-ATSHashIndex-v2", long_name=None),
    OidEntry(oid="0.4.0.19122.1.5", short_name="id-aa-ATSHashIndex-v3", long_name=None),
    OidEntry(oid="0.4.0.19122.1.6", short_name="signedAssertion", long_name=None),
    OidEntry(oid="0.9", short_name="data", long_name=None),
    OidEntry(oid="0.9.2342", short_name="pss", long_name=None),
    OidEntry(oid="0.9.2342.19200300", short_name="ucl", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100", short_name="pilot", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.1", short_name=None, long_name="pilotAttributeType"),
    OidEntry(oid="0.9.2342.19200300.100.3", short_name=None, long_name="pilotAttributeSyntax"),
    OidEntry(oid="0.9.2342.19200300.100.4", short_name=None, long_name="pilotObjectClass"),
    OidEntry(oid="0.9.2342.19200300.100.10", short_name=None, long_name="pilotGroups"),
    OidEntry(oid="0.9.2342.19200300.100.3.4", short_name=None, long_name="iA5StringSyntax"),
    OidEntry(
        oid="0.9.2342.19200300.100.3.5", short_name=None, long_name="caseIgnoreIA5StringSyntax"
    ),
    OidEntry(oid="0.9.2342.19200300.100.4.3", short_name=None, long_name="pilotObject"),
    OidEntry(oid="0.9.2342.19200300.100.4.4", short_name=None, long_name="pilotPerson"),
    OidEntry(oid="0.9.2342.19200300.100.4.5", short_name="account", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.4.6", short_name="document", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.4.7", short_name="room", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.4.9", short_name=None, long_name="documentSeries"),
    OidEntry(oid="0.9.2342.19200300.100.4.13", short_name="domain", long_name="Domain"),
    OidEntry(oid="0.9.2342.19200300.100.4.14", short_name=None, long_name="rFC822localPart"),
    OidEntry(oid="0.9.2342.19200300.100.4.15", short_name=None, long_name="dNSDomain"),
    OidEntry(oid="0.9.2342.19200300.100.4.17", short_name=None, long_name="domainRelatedObject"),
    OidEntry(oid="0.9.2342.19200300.100.4.18", short_name=None, long_name="friendlyCountry"),
    OidEntry(oid="0.9.2342.19200300.100.4.19", short_name=None, long_name="simpleSecurityObject"),
    OidEntry(oid="0.9.2342.19200300.100.4.20", short_name=None, long_name="pilotOrganization"),
    OidEntry(oid="0.9.2342.19200300.100.4.21", short_name=None, long_name="pilotDSA"),
    OidEntry(oid="0.9.2342.19200300.100.4.22", short_name=None, long_name="qualityLabelledData"),
    OidEntry(oid="0.9.2342.19200300.100.1.1", short_name="UID", long_name="userId"),
    OidEntry(oid="0.9.2342.19200300.100.1.2", short_name=None, long_name="textEncodedORAddress"),
    OidEntry(oid="0.9.2342.19200300.100.1.3", short_name="mail", long_name="rfc822Mailbox"),
    OidEntry(oid="0.9.2342.19200300.100.1.4", short_name="info", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.1.5", short_name=None, long_name="favouriteDrink"),
    OidEntry(oid="0.9.2342.19200300.100.1.6", short_name=None, long_name="roomNumber"),
    OidEntry(oid="0.9.2342.19200300.100.1.7", short_name="photo", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.1.8", short_name=None, long_name="userClass"),
    OidEntry(oid="0.9.2342.19200300.100.1.9", short_name="host", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.1.10", short_name="manager", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.1.11", short_name=None, long_name="documentIdentifier"),
    OidEntry(oid="0.9.2342.19200300.100.1.12", short_name=None, long_name="documentTitle"),
    OidEntry(oid="0.9.2342.19200300.100.1.13", short_name=None, long_name="documentVersion"),
    OidEntry(oid="0.9.2342.19200300.100.1.14", short_name=None, long_name="documentAuthor"),
    OidEntry(oid="0.9.2342.19200300.100.1.15", short_name=None, long_name="documentLocation"),
    OidEntry(oid="0.9.2342.19200300.100.1.20", short_name=None, long_name="homeTelephoneNumber"),
    OidEntry(oid="0.9.2342.19200300.100.1.21", short_name="secretary", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.1.22", short_name=None, long_name="otherMailbox"),
    OidEntry(oid="0.9.2342.19200300.100.1.23", short_name=None, long_name="lastModifiedTime"),
    OidEntry(oid="0.9.2342.19200300.100.1.24", short_name=None, long_name="lastModifiedBy"),
    OidEntry(oid="0.9.2342.19200300.100.1.25", short_name="DC", long_name="domainComponent"),
    OidEntry(oid="0.9.2342.19200300.100.1.26", short_name=None, long_name="aRecord"),
    OidEntry(oid="0.9.2342.19200300.100.1.27", short_name=None, long_name="pilotAttributeType27"),
    OidEntry(oid="0.9.2342.19200300.100.1.28", short_name=None, long_name="mXRecord"),
    OidEntry(oid="0.9.2342.19200300.100.1.29", short_name=None, long_name="nSRecord"),
    OidEntry(oid="0.9.2342.19200300.100.1.30", short_name=None, long_name="sOARecord"),
    OidEntry(oid="0.9.2342.19200300.100.1.31", short_name=None, long_name="cNAMERecord"),
    OidEntry(oid="0.9.2342.19200300.100.1.37", short_name=None, long_name="associatedDomain"),
    OidEntry(oid="0.9.2342.19200300.100.1.38", short_name=None, long_name="associatedName"),
    OidEntry(oid="0.9.2342.19200300.100.1.39", short_name=None, long_name="homePostalAddress"),
    OidEntry(oid="0.9.2342.19200300.100.1.40", short_name=None, long_name="personalTitle"),
    OidEntry(oid="0.9.2342.19200300.100.1.41", short_name=None, long_name="mobileTelephoneNumber"),
    OidEntry(oid="0.9.2342.19200300.100.1.42", short_name=None, long_name="pagerTelephoneNumber"),
    OidEntry(oid="0.9.2342.19200300.100.1.43", short_name=None, long_name="friendlyCountryName"),
    OidEntry(oid="0.9.2342.19200300.100.1.44", short_name="uid", long_name="uniqueIdentifier"),
    OidEntry(oid="0.9.2342.19200300.100.1.45", short_name=None, long_name="organizationalStatus"),
    OidEntry(oid="0.9.2342.19200300.100.1.46", short_name=None, long_name="janetMailbox"),
    OidEntry(oid="0.9.2342.19200300.100.1.47", short_name=None, long_name="mailPreferenceOption"),
    OidEntry(oid="0.9.2342.19200300.100.1.48", short_name=None, long_name="buildingName"),
    OidEntry(oid="0.9.2342.19200300.100.1.49", short_name=None, long_name="dSAQuality"),
    OidEntry(oid="0.9.2342.19200300.100.1.50", short_name=None, long_name="singleLevelQuality"),
    OidEntry(oid="0.9.2342.19200300.100.1.51", short_name=None, long_name="subtreeMinimumQuality"),
    OidEntry(oid="0.9.2342.19200300.100.1.52", short_name=None, long_name="subtreeMaximumQuality"),
    OidEntry(oid="0.9.2342.19200300.100.1.53", short_name=None, long_name="personalSignature"),
    OidEntry(oid="0.9.2342.19200300.100.1.54", short_name=None, long_name="dITRedirect"),
    OidEntry(oid="0.9.2342.19200300.100.1.55", short_name="audio", long_name=None),
    OidEntry(oid="0.9.2342.19200300.100.1.56", short_name=None, long_name="documentPublisher"),
    OidEntry(oid="2.23.42", short_name="id-set", long_name="Secure Electronic Transactions"),
    OidEntry(oid="2.23.42.0", short_name="set-ctype", long_name="content types"),
    OidEntry(oid="2.23.42.1", short_name="set-msgExt", long_name="message extensions"),
    OidEntry(oid="2.23.42.3", short_name="set-attr", long_name=None),
    OidEntry(oid="2.23.42.5", short_name="set-policy", long_name=None),
    OidEntry(oid="2.23.42.7", short_name="set-certExt", long_name="certificate extensions"),
    OidEntry(oid="2.23.42.8", short_name="set-brand", long_name=None),
    OidEntry(oid="2.23.42.0.0", short_name="setct-PANData", long_name=None),
    OidEntry(oid="2.23.42.0.1", short_name="setct-PANToken", long_name=None),
    OidEntry(oid="2.23.42.0.2", short_name="setct-PANOnly", long_name=None),
    OidEntry(oid="2.23.42.0.3", short_name="setct-OIData", long_name=None),
    OidEntry(oid="2.23.42.0.4", short_name="setct-PI", long_name=None),
    OidEntry(oid="2.23.42.0.5", short_name="setct-PIData", long_name=None),
    OidEntry(oid="2.23.42.0.6", short_name="setct-PIDataUnsigned", long_name=None),
    OidEntry(oid="2.23.42.0.7", short_name="setct-HODInput", long_name=None),
    OidEntry(oid="2.23.42.0.8", short_name="setct-AuthResBaggage", long_name=None),
    OidEntry(oid="2.23.42.0.9", short_name="setct-AuthRevReqBaggage", long_name=None),
    OidEntry(oid="2.23.42.0.10", short_name="setct-AuthRevResBaggage", long_name=None),
    OidEntry(oid="2.23.42.0.11", short_name="setct-CapTokenSeq", long_name=None),
    OidEntry(oid="2.23.42.0.12", short_name="setct-PInitResData", long_name=None),
    OidEntry(oid="2.23.42.0.13", short_name="setct-PI-TBS", long_name=None),
    OidEntry(oid="2.23.42.0.14", short_name="setct-PResData", long_name=None),
    OidEntry(oid="2.23.42.0.16", short_name="setct-AuthReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.17", short_name="setct-AuthResTBS", long_name=None),
    OidEntry(oid="2.23.42.0.18", short_name="setct-AuthResTBSX", long_name=None),
    OidEntry(oid="2.23.42.0.19", short_name="setct-AuthTokenTBS", long_name=None),
    OidEntry(oid="2.23.42.0.20", short_name="setct-CapTokenData", long_name=None),
    OidEntry(oid="2.23.42.0.21", short_name="setct-CapTokenTBS", long_name=None),
    OidEntry(oid="2.23.42.0.22", short_name="setct-AcqCardCodeMsg", long_name=None),
    OidEntry(oid="2.23.42.0.23", short_name="setct-AuthRevReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.24", short_name="setct-AuthRevResData", long_name=None),
    OidEntry(oid="2.23.42.0.25", short_name="setct-AuthRevResTBS", long_name=None),
    OidEntry(oid="2.23.42.0.26", short_name="setct-CapReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.27", short_name="setct-CapReqTBSX", long_name=None),
    OidEntry(oid="2.23.42.0.28", short_name="setct-CapResData", long_name=None),
    OidEntry(oid="2.23.42.0.29", short_name="setct-CapRevReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.30", short_name="setct-CapRevReqTBSX", long_name=None),
    OidEntry(oid="2.23.42.0.31", short_name="setct-CapRevResData", long_name=None),
    OidEntry(oid="2.23.42.0.32", short_name="setct-CredReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.33", short_name="setct-CredReqTBSX", long_name=None),
    OidEntry(oid="2.23.42.0.34", short_name="setct-CredResData", long_name=None),
    OidEntry(oid="2.23.42.0.35", short_name="setct-CredRevReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.36", short_name="setct-CredRevReqTBSX", long_name=None),
    OidEntry(oid="2.23.42.0.37", short_name="setct-CredRevResData", long_name=None),
    OidEntry(oid="2.23.42.0.38", short_name="setct-PCertReqData", long_name=None),
    OidEntry(oid="2.23.42.0.39", short_name="setct-PCertResTBS", long_name=None),
    OidEntry(oid="2.23.42.0.40", short_name="setct-BatchAdminReqData", long_name=None),
    OidEntry(oid="2.23.42.0.41", short_name="setct-BatchAdminResData", long_name=None),
    OidEntry(oid="2.23.42.0.42", short_name="setct-CardCInitResTBS", long_name=None),
    OidEntry(oid="2.23.42.0.43", short_name="setct-MeAqCInitResTBS", long_name=None),
    OidEntry(oid="2.23.42.0.44", short_name="setct-RegFormResTBS", long_name=None),
    OidEntry(oid="2.23.42.0.45", short_name="setct-CertReqData", long_name=None),
    OidEntry(oid="2.23.42.0.46", short_name="setct-CertReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.47", short_name="setct-CertResData", long_name=None),
    OidEntry(oid="2.23.42.0.48", short_name="setct-CertInqReqTBS", long_name=None),
    OidEntry(oid="2.23.42.0.49", short_name="setct-ErrorTBS", long_name=None),
    OidEntry(oid="2.23.42.0.50", short_name="setct-PIDualSignedTBE", long_name=None),
    OidEntry(oid="2.23.42.0.51", short_name="setct-PIUnsignedTBE", long_name=None),
    OidEntry(oid="2.23.42.0.52", short_name="setct-AuthReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.53", short_name="setct-AuthResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.54", short_name="setct-AuthResTBEX", long_name=None),
    OidEntry(oid="2.23.42.0.55", short_name="setct-AuthTokenTBE", long_name=None),
    OidEntry(oid="2.23.42.0.56", short_name="setct-CapTokenTBE", long_name=None),
    OidEntry(oid="2.23.42.0.57", short_name="setct-CapTokenTBEX", long_name=None),
    OidEntry(oid="2.23.42.0.58", short_name="setct-AcqCardCodeMsgTBE", long_name=None),
    OidEntry(oid="2.23.42.0.59", short_name="setct-AuthRevReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.60", short_name="setct-AuthRevResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.61", short_name="setct-AuthRevResTBEB", long_name=None),
    OidEntry(oid="2.23.42.0.62", short_name="setct-CapReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.63", short_name="setct-CapReqTBEX", long_name=None),
    OidEntry(oid="2.23.42.0.64", short_name="setct-CapResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.65", short_name="setct-CapRevReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.66", short_name="setct-CapRevReqTBEX", long_name=None),
    OidEntry(oid="2.23.42.0.67", short_name="setct-CapRevResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.68", short_name="setct-CredReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.69", short_name="setct-CredReqTBEX", long_name=None),
    OidEntry(oid="2.23.42.0.70", short_name="setct-CredResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.71", short_name="setct-CredRevReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.72", short_name="setct-CredRevReqTBEX", long_name=None),
    OidEntry(oid="2.23.42.0.73", short_name="setct-CredRevResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.74", short_name="setct-BatchAdminReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.75", short_name="setct-BatchAdminResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.76", short_name="setct-RegFormReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.77", short_name="setct-CertReqTBE", long_name=None),
    OidEntry(oid="2.23.42.0.78", short_name="setct-CertReqTBEX", long_name=None),
    OidEntry(oid="2.23.42.0.79", short_name="setct-CertResTBE", long_name=None),
    OidEntry(oid="2.23.42.0.80", short_name="setct-CRLNotificationTBS", long_name=None),
    OidEntry(oid="2.23.42.0.81", short_name="setct-CRLNotificationResTBS", long_name=None),
    OidEntry(oid="2.23.42.0.82", short_name="setct-BCIDistributionTBS", long_name=None),
    OidEntry(oid="2.23.42.1.1", short_name="setext-genCrypt", long_name="generic cryptogram"),
    OidEntry(oid="2.23.42.1.3", short_name="setext-miAuth", long_name="merchant initiated auth"),
    OidEntry(oid="2.23.42.1.4", short_name="setext-pinSecure", long_name=None),
    OidEntry(oid="2.23.42.1.5", short_name="setext-pinAny", long_name=None),
    OidEntry(oid="2.23.42.1.7", short_name="setext-track2", long_name=None),
    OidEntry(oid="2.23.42.1.8", short_name="setext-cv", long_name="additional verification"),
    OidEntry(oid="2.23.42.5.0", short_name="set-policy-root", long_name=None),
    OidEntry(oid="2.23.42.7.0", short_name="setCext-hashedRoot", long_name=None),
    OidEntry(oid="2.23.42.7.1", short_name="setCext-certType", long_name=None),
    OidEntry(oid="2.23.42.7.2", short_name="setCext-merchData", long_name=None),
    OidEntry(oid="2.23.42.7.3", short_name="setCext-cCertRequired", long_name=None),
    OidEntry(oid="2.23.42.7.4", short_name="setCext-tunneling", long_name=None),
    OidEntry(oid="2.23.42.7.5", short_name="setCext-setExt", long_name=None),
    OidEntry(oid="2.23.42.7.6", short_name="setCext-setQualf", long_name=None),
    OidEntry(oid="2.23.42.7.7", short_name="setCext-PGWYcapabilities", long_name=None),
    OidEntry(oid="2.23.42.7.8", short_name="setCext-TokenIdentifier", long_name=None),
    OidEntry(oid="2.23.42.7.9", short_name="setCext-Track2Data", long_name=None),
    OidEntry(oid="2.23.42.7.10", short_name="setCext-TokenType", long_name=None),
    OidEntry(oid="2.23.42.7.11", short_name="setCext-IssuerCapabilities", long_name=None),
    OidEntry(oid="2.23.42.3.0", short_name="setAttr-Cert", long_name=None),
    OidEntry(
        oid="2.23.42.3.1", short_name="setAttr-PGWYcap", long_name="payment gateway capabilities"
    ),
    OidEntry(oid="2.23.42.3.2", short_name="setAttr-TokenType", long_name=None),
    OidEntry(oid="2.23.42.3.3", short_name="setAttr-IssCap", long_name="issuer capabilities"),
    OidEntry(oid="2.23.42.3.0.0", short_name="set-rootKeyThumb", long_name=None),
    OidEntry(oid="2.23.42.3.0.1", short_name="set-addPolicy", long_name=None),
    OidEntry(oid="2.23.42.3.2.1", short_name="setAttr-Token-EMV", long_name=None),
    OidEntry(oid="2.23.42.3.2.2", short_name="setAttr-Token-B0Prime", long_name=None),
    OidEntry(oid="2.23.42.3.3.3", short_name="setAttr-IssCap-CVM", long_name=None),
    OidEntry(oid="2.23.42.3.3.4", short_name="setAttr-IssCap-T2", long_name=None),
    OidEntry(oid="2.23.42.3.3.5", short_name="setAttr-IssCap-Sig", long_name=None),
    OidEntry(
        oid="2.23.42.3.3.3.1", short_name="setAttr-GenCryptgrm", long_name="generate cryptogram"
    ),
    OidEntry(oid="2.23.42.3.3.4.1", short_name="setAttr-T2Enc", long_name="encrypted track 2"),
    OidEntry(oid="2.23.42.3.3.4.2", short_name="setAttr-T2cleartxt", long_name="cleartext track 2"),
    OidEntry(
        oid="2.23.42.3.3.5.1", short_name="setAttr-TokICCsig", long_name="ICC or token signature"
    ),
    OidEntry(
        oid="2.23.42.3.3.5.2", short_name="setAttr-SecDevSig", long_name="secure device signature"
    ),
    OidEntry(oid="2.23.42.8.1", short_name="set-brand-IATA-ATA", long_name=None),
    OidEntry(oid="2.23.42.8.30", short_name="set-brand-Diners", long_name=None),
    OidEntry(oid="2.23.42.8.34", short_name="set-brand-AmericanExpress", long_name=None),
    OidEntry(oid="2.23.42.8.35", short_name="set-brand-JCB", long_name=None),
    OidEntry(oid="2.23.42.8.4", short_name="set-brand-Visa", long_name=None),
    OidEntry(oid="2.23.42.8.5", short_name="set-brand-MasterCard", long_name=None),
    OidEntry(oid="2.23.42.8.6011", short_name="set-brand-Novus", long_name=None),
    OidEntry(oid="1.2.840.113549.3.10", short_name="DES-CDMF", long_name="des-cdmf"),
    OidEntry(oid="1.2.840.113549.1.1.6", short_name="rsaOAEPEncryptionSET", long_name=None),
    OidEntry(oid="1.0.10118.3.0.55", short_name="whirlpool", long_name=None),
    OidEntry(oid="1.2.643.2.2", short_name="cryptopro", long_name=None),
    OidEntry(oid="1.2.643.2.9", short_name="cryptocom", long_name=None),
    OidEntry(oid="1.2.643.7.1", short_name="id-tc26", long_name=None),
    OidEntry(
        oid="1.2.643.2.2.3",
        short_name="id-GostR3411-94-with-GostR3410-2001",
        long_name="GOST R 34.11-94 with GOST R 34.10-2001",
    ),
    OidEntry(
        oid="1.2.643.2.2.4",
        short_name="id-GostR3411-94-with-GostR3410-94",
        long_name="GOST R 34.11-94 with GOST R 34.10-94",
    ),
    OidEntry(oid="1.2.643.2.2.9", short_name="md_gost94", long_name="GOST R 34.11-94"),
    OidEntry(
        oid="1.2.643.2.2.10", short_name="id-HMACGostR3411-94", long_name="HMAC GOST 34.11-94"
    ),
    OidEntry(oid="1.2.643.2.2.19", short_name="gost2001", long_name="GOST R 34.10-2001"),
    OidEntry(oid="1.2.643.2.2.20", short_name="gost94", long_name="GOST R 34.10-94"),
    OidEntry(oid="1.2.643.2.2.21", short_name="gost89", long_name="GOST 28147-89"),
    OidEntry(oid="1.2.643.2.2.22", short_name="gost-mac", long_name="GOST 28147-89 MAC"),
    OidEntry(oid="1.2.643.2.2.23", short_name="prf-gostr3411-94", long_name="GOST R 34.11-94 PRF"),
    OidEntry(
        oid="1.2.643.2.2.98", short_name="id-GostR3410-2001DH", long_name="GOST R 34.10-2001 DH"
    ),
    OidEntry(oid="1.2.643.2.2.99", short_name="id-GostR3410-94DH", long_name="GOST R 34.10-94 DH"),
    OidEntry(
        oid="1.2.643.2.2.14.1", short_name="id-Gost28147-89-CryptoPro-KeyMeshing", long_name=None
    ),
    OidEntry(oid="1.2.643.2.2.14.0", short_name="id-Gost28147-89-None-KeyMeshing", long_name=None),
    OidEntry(oid="1.2.643.2.2.30.0", short_name="id-GostR3411-94-TestParamSet", long_name=None),
    OidEntry(
        oid="1.2.643.2.2.30.1", short_name="id-GostR3411-94-CryptoProParamSet", long_name=None
    ),
    OidEntry(oid="1.2.643.2.2.31.0", short_name="id-Gost28147-89-TestParamSet", long_name=None),
    OidEntry(
        oid="1.2.643.2.2.31.1", short_name="id-Gost28147-89-CryptoPro-A-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.31.2", short_name="id-Gost28147-89-CryptoPro-B-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.31.3", short_name="id-Gost28147-89-CryptoPro-C-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.31.4", short_name="id-Gost28147-89-CryptoPro-D-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.31.5",
        short_name="id-Gost28147-89-CryptoPro-Oscar-1-1-ParamSet",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.643.2.2.31.6",
        short_name="id-Gost28147-89-CryptoPro-Oscar-1-0-ParamSet",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.643.2.2.31.7",
        short_name="id-Gost28147-89-CryptoPro-RIC-1-ParamSet",
        long_name=None,
    ),
    OidEntry(oid="1.2.643.2.2.32.0", short_name="id-GostR3410-94-TestParamSet", long_name=None),
    OidEntry(
        oid="1.2.643.2.2.32.2", short_name="id-GostR3410-94-CryptoPro-A-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.32.3", short_name="id-GostR3410-94-CryptoPro-B-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.32.4", short_name="id-GostR3410-94-CryptoPro-C-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.32.5", short_name="id-GostR3410-94-CryptoPro-D-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.33.1", short_name="id-GostR3410-94-CryptoPro-XchA-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.33.2", short_name="id-GostR3410-94-CryptoPro-XchB-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.33.3", short_name="id-GostR3410-94-CryptoPro-XchC-ParamSet", long_name=None
    ),
    OidEntry(oid="1.2.643.2.2.35.0", short_name="id-GostR3410-2001-TestParamSet", long_name=None),
    OidEntry(
        oid="1.2.643.2.2.35.1", short_name="id-GostR3410-2001-CryptoPro-A-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.35.2", short_name="id-GostR3410-2001-CryptoPro-B-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.35.3", short_name="id-GostR3410-2001-CryptoPro-C-ParamSet", long_name=None
    ),
    OidEntry(
        oid="1.2.643.2.2.36.0",
        short_name="id-GostR3410-2001-CryptoPro-XchA-ParamSet",
        long_name=None,
    ),
    OidEntry(
        oid="1.2.643.2.2.36.1",
        short_name="id-GostR3410-2001-CryptoPro-XchB-ParamSet",
        long_name=None,
    ),
    OidEntry(oid="1.2.643.2.2.20.1", short_name="id-GostR3410-94-a", long_name=None),
    OidEntry(oid="1.2.643.2.2.20.2", short_name="id-GostR3410-94-aBis", long_name=None),
    OidEntry(oid="1.2.643.2.2.20.3", short_name="id-GostR3410-94-b", long_name=None),
    OidEntry(oid="1.2.643.2.2.20.4", short_name="id-GostR3410-94-bBis", long_name=None),
    OidEntry(
        oid="1.2.643.2.9.1.6.1",
        short_name="id-Gost28147-89-cc",
        long_name="GOST 28147-89 Cryptocom ParamSet",
    ),
    OidEntry(oid="1.2.643.2.9.1.5.3", short_name="gost94cc", long_name="GOST 34.10-94 Cryptocom"),
    OidEntry(
        oid="1.2.643.2.9.1.5.4", short_name="gost2001cc", long_name="GOST 34.10-2001 Cryptocom"
    ),
    OidEntry(
        oid="1.2.643.2.9.1.3.3",
        short_name="id-GostR3411-94-with-GostR3410-94-cc",
        long_name="GOST R 34.11-94 with GOST R 34.10-94 Cryptocom",
    ),
    OidEntry(
        oid="1.2.643.2.9.1.3.4",
        short_name="id-GostR3411-94-with-GostR3410-2001-cc",
        long_name="GOST R 34.11-94 with GOST R 34.10-2001 Cryptocom",
    ),
    OidEntry(
        oid="1.2.643.2.9.1.8.1",
        short_name="id-GostR3410-2001-ParamSet-cc",
        long_name="GOST R 3410-2001 Parameter Set Cryptocom",
    ),
    OidEntry(oid="1.2.643.7.1.1", short_name="id-tc26-algorithms", long_name=None),
    OidEntry(oid="1.2.643.7.1.1.1", short_name="id-tc26-sign", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.1.1",
        short_name="gost2012_256",
        long_name="GOST R 34.10-2012 with 256 bit modulus",
    ),
    OidEntry(
        oid="1.2.643.7.1.1.1.2",
        short_name="gost2012_512",
        long_name="GOST R 34.10-2012 with 512 bit modulus",
    ),
    OidEntry(oid="1.2.643.7.1.1.2", short_name="id-tc26-digest", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.2.2",
        short_name="md_gost12_256",
        long_name="GOST R 34.11-2012 with 256 bit hash",
    ),
    OidEntry(
        oid="1.2.643.7.1.1.2.3",
        short_name="md_gost12_512",
        long_name="GOST R 34.11-2012 with 512 bit hash",
    ),
    OidEntry(oid="1.2.643.7.1.1.3", short_name="id-tc26-signwithdigest", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.3.2",
        short_name="id-tc26-signwithdigest-gost3410-2012-256",
        long_name="GOST R 34.10-2012 with GOST R 34.11-2012 (256 bit)",
    ),
    OidEntry(
        oid="1.2.643.7.1.1.3.3",
        short_name="id-tc26-signwithdigest-gost3410-2012-512",
        long_name="GOST R 34.10-2012 with GOST R 34.11-2012 (512 bit)",
    ),
    OidEntry(oid="1.2.643.7.1.1.4", short_name="id-tc26-mac", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.4.1",
        short_name="id-tc26-hmac-gost-3411-2012-256",
        long_name="HMAC GOST 34.11-2012 256 bit",
    ),
    OidEntry(
        oid="1.2.643.7.1.1.4.2",
        short_name="id-tc26-hmac-gost-3411-2012-512",
        long_name="HMAC GOST 34.11-2012 512 bit",
    ),
    OidEntry(oid="1.2.643.7.1.1.5", short_name="id-tc26-cipher", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.5.1", short_name="id-tc26-cipher-gostr3412-2015-magma", long_name=None
    ),
    OidEntry(oid="1.2.643.7.1.1.5.1.1", short_name="magma-ctr-acpkm", long_name=None),
    OidEntry(oid="1.2.643.7.1.1.5.1.2", short_name="magma-ctr-acpkm-omac", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.5.2",
        short_name="id-tc26-cipher-gostr3412-2015-kuznyechik",
        long_name=None,
    ),
    OidEntry(oid="1.2.643.7.1.1.5.2.1", short_name="kuznyechik-ctr-acpkm", long_name=None),
    OidEntry(oid="1.2.643.7.1.1.5.2.2", short_name="kuznyechik-ctr-acpkm-omac", long_name=None),
    OidEntry(oid="1.2.643.7.1.1.6", short_name="id-tc26-agreement", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.6.1", short_name="id-tc26-agreement-gost-3410-2012-256", long_name=None
    ),
    OidEntry(
        oid="1.2.643.7.1.1.6.2", short_name="id-tc26-agreement-gost-3410-2012-512", long_name=None
    ),
    OidEntry(oid="1.2.643.7.1.1.7", short_name="id-tc26-wrap", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.7.1", short_name="id-tc26-wrap-gostr3412-2015-magma", long_name=None
    ),
    OidEntry(oid="1.2.643.7.1.1.7.1.1", short_name="magma-kexp15", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.1.7.2", short_name="id-tc26-wrap-gostr3412-2015-kuznyechik", long_name=None
    ),
    OidEntry(oid="1.2.643.7.1.1.7.2.1", short_name="kuznyechik-kexp15", long_name=None),
    OidEntry(oid="1.2.643.7.1.2", short_name="id-tc26-constants", long_name=None),
    OidEntry(oid="1.2.643.7.1.2.1", short_name="id-tc26-sign-constants", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.2.1.1", short_name="id-tc26-gost-3410-2012-256-constants", long_name=None
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.1.1",
        short_name="id-tc26-gost-3410-2012-256-paramSetA",
        long_name="GOST R 34.10-2012 (256 bit) ParamSet A",
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.1.2",
        short_name="id-tc26-gost-3410-2012-256-paramSetB",
        long_name="GOST R 34.10-2012 (256 bit) ParamSet B",
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.1.3",
        short_name="id-tc26-gost-3410-2012-256-paramSetC",
        long_name="GOST R 34.10-2012 (256 bit) ParamSet C",
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.1.4",
        short_name="id-tc26-gost-3410-2012-256-paramSetD",
        long_name="GOST R 34.10-2012 (256 bit) ParamSet D",
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.2", short_name="id-tc26-gost-3410-2012-512-constants", long_name=None
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.2.0",
        short_name="id-tc26-gost-3410-2012-512-paramSetTest",
        long_name="GOST R 34.10-2012 (512 bit) testing parameter set",
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.2.1",
        short_name="id-tc26-gost-3410-2012-512-paramSetA",
        long_name="GOST R 34.10-2012 (512 bit) ParamSet A",
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.2.2",
        short_name="id-tc26-gost-3410-2012-512-paramSetB",
        long_name="GOST R 34.10-2012 (512 bit) ParamSet B",
    ),
    OidEntry(
        oid="1.2.643.7.1.2.1.2.3",
        short_name="id-tc26-gost-3410-2012-512-paramSetC",
        long_name="GOST R 34.10-2012 (512 bit) ParamSet C",
    ),
    OidEntry(oid="1.2.643.7.1.2.2", short_name="id-tc26-digest-constants", long_name=None),
    OidEntry(oid="1.2.643.7.1.2.5", short_name="id-tc26-cipher-constants", long_name=None),
    OidEntry(oid="1.2.643.7.1.2.5.1", short_name="id-tc26-gost-28147-constants", long_name=None),
    OidEntry(
        oid="1.2.643.7.1.2.5.1.1",
        short_name="id-tc26-gost-28147-param-Z",
        long_name="GOST 28147-89 TC26 parameter set",
    ),
    OidEntry(oid="1.2.643.3.131.1.1", short_name="INN", long_name="INN"),
    OidEntry(oid="1.2.643.100.1", short_name="OGRN", long_name="OGRN"),
    OidEntry(oid="1.2.643.100.3", short_name="SNILS", long_name="SNILS"),
    OidEntry(oid="1.2.643.100.5", short_name="OGRNIP", long_name="OGRNIP"),
    OidEntry(
        oid="1.2.643.100.111", short_name="subjectSignTool", long_name="Signing Tool of Subject"
    ),
    OidEntry(
        oid="1.2.643.100.112", short_name="issuerSignTool", long_name="Signing Tool of Issuer"
    ),
    OidEntry(oid="1.2.643.100.113", short_name="classSignTool", long_name="Class of Signing Tool"),
    OidEntry(
        oid="1.2.643.100.113.1",
        short_name="classSignToolKC1",
        long_name="Class of Signing Tool KC1",
    ),
    OidEntry(
        oid="1.2.643.100.113.2",
        short_name="classSignToolKC2",
        long_name="Class of Signing Tool KC2",
    ),
    OidEntry(
        oid="1.2.643.100.113.3",
        short_name="classSignToolKC3",
        long_name="Class of Signing Tool KC3",
    ),
    OidEntry(
        oid="1.2.643.100.113.4",
        short_name="classSignToolKB1",
        long_name="Class of Signing Tool KB1",
    ),
    OidEntry(
        oid="1.2.643.100.113.5",
        short_name="classSignToolKB2",
        long_name="Class of Signing Tool KB2",
    ),
    OidEntry(
        oid="1.2.643.100.113.6",
        short_name="classSignToolKA1",
        long_name="Class of Signing Tool KA1",
    ),
    OidEntry(
        oid="1.2.392.200011.61.1.1.1.2", short_name="CAMELLIA-128-CBC", long_name="camellia-128-cbc"
    ),
    OidEntry(
        oid="1.2.392.200011.61.1.1.1.3", short_name="CAMELLIA-192-CBC", long_name="camellia-192-cbc"
    ),
    OidEntry(
        oid="1.2.392.200011.61.1.1.1.4", short_name="CAMELLIA-256-CBC", long_name="camellia-256-cbc"
    ),
    OidEntry(oid="1.2.392.200011.61.1.1.3.2", short_name="id-camellia128-wrap", long_name=None),
    OidEntry(oid="1.2.392.200011.61.1.1.3.3", short_name="id-camellia192-wrap", long_name=None),
    OidEntry(oid="1.2.392.200011.61.1.1.3.4", short_name="id-camellia256-wrap", long_name=None),
    OidEntry(oid="0.3.4401.5.3.1.9.1", short_name="CAMELLIA-128-ECB", long_name="camellia-128-ecb"),
    OidEntry(oid="0.3.4401.5.3.1.9.3", short_name="CAMELLIA-128-OFB", long_name="camellia-128-ofb"),
    OidEntry(oid="0.3.4401.5.3.1.9.4", short_name="CAMELLIA-128-CFB", long_name="camellia-128-cfb"),
    OidEntry(oid="0.3.4401.5.3.1.9.6", short_name="CAMELLIA-128-GCM", long_name="camellia-128-gcm"),
    OidEntry(oid="0.3.4401.5.3.1.9.7", short_name="CAMELLIA-128-CCM", long_name="camellia-128-ccm"),
    OidEntry(oid="0.3.4401.5.3.1.9.9", short_name="CAMELLIA-128-CTR", long_name="camellia-128-ctr"),
    OidEntry(
        oid="0.3.4401.5.3.1.9.10", short_name="CAMELLIA-128-CMAC", long_name="camellia-128-cmac"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.21", short_name="CAMELLIA-192-ECB", long_name="camellia-192-ecb"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.23", short_name="CAMELLIA-192-OFB", long_name="camellia-192-ofb"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.24", short_name="CAMELLIA-192-CFB", long_name="camellia-192-cfb"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.26", short_name="CAMELLIA-192-GCM", long_name="camellia-192-gcm"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.27", short_name="CAMELLIA-192-CCM", long_name="camellia-192-ccm"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.29", short_name="CAMELLIA-192-CTR", long_name="camellia-192-ctr"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.30", short_name="CAMELLIA-192-CMAC", long_name="camellia-192-cmac"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.41", short_name="CAMELLIA-256-ECB", long_name="camellia-256-ecb"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.43", short_name="CAMELLIA-256-OFB", long_name="camellia-256-ofb"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.44", short_name="CAMELLIA-256-CFB", long_name="camellia-256-cfb"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.46", short_name="CAMELLIA-256-GCM", long_name="camellia-256-gcm"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.47", short_name="CAMELLIA-256-CCM", long_name="camellia-256-ccm"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.49", short_name="CAMELLIA-256-CTR", long_name="camellia-256-ctr"
    ),
    OidEntry(
        oid="0.3.4401.5.3.1.9.50", short_name="CAMELLIA-256-CMAC", long_name="camellia-256-cmac"
    ),
    OidEntry(oid="1.2.410.200046.1.1.1", short_name="ARIA-128-ECB", long_name="aria-128-ecb"),
    OidEntry(oid="1.2.410.200046.1.1.2", short_name="ARIA-128-CBC", long_name="aria-128-cbc"),
    OidEntry(oid="1.2.410.200046.1.1.3", short_name="ARIA-128-CFB", long_name="aria-128-cfb"),
    OidEntry(oid="1.2.410.200046.1.1.4", short_name="ARIA-128-OFB", long_name="aria-128-ofb"),
    OidEntry(oid="1.2.410.200046.1.1.5", short_name="ARIA-128-CTR", long_name="aria-128-ctr"),
    OidEntry(oid="1.2.410.200046.1.1.6", short_name="ARIA-192-ECB", long_name="aria-192-ecb"),
    OidEntry(oid="1.2.410.200046.1.1.7", short_name="ARIA-192-CBC", long_name="aria-192-cbc"),
    OidEntry(oid="1.2.410.200046.1.1.8", short_name="ARIA-192-CFB", long_name="aria-192-cfb"),
    OidEntry(oid="1.2.410.200046.1.1.9", short_name="ARIA-192-OFB", long_name="aria-192-ofb"),
    OidEntry(oid="1.2.410.200046.1.1.10", short_name="ARIA-192-CTR", long_name="aria-192-ctr"),
    OidEntry(oid="1.2.410.200046.1.1.11", short_name="ARIA-256-ECB", long_name="aria-256-ecb"),
    OidEntry(oid="1.2.410.200046.1.1.12", short_name="ARIA-256-CBC", long_name="aria-256-cbc"),
    OidEntry(oid="1.2.410.200046.1.1.13", short_name="ARIA-256-CFB", long_name="aria-256-cfb"),
    OidEntry(oid="1.2.410.200046.1.1.14", short_name="ARIA-256-OFB", long_name="aria-256-ofb"),
    OidEntry(oid="1.2.410.200046.1.1.15", short_name="ARIA-256-CTR", long_name="aria-256-ctr"),
    OidEntry(oid="1.2.410.200046.1.1.37", short_name="ARIA-128-CCM", long_name="aria-128-ccm"),
    OidEntry(oid="1.2.410.200046.1.1.38", short_name="ARIA-192-CCM", long_name="aria-192-ccm"),
    OidEntry(oid="1.2.410.200046.1.1.39", short_name="ARIA-256-CCM", long_name="aria-256-ccm"),
    OidEntry(oid="1.2.410.200046.1.1.34", short_name="ARIA-128-GCM", long_name="aria-128-gcm"),
    OidEntry(oid="1.2.410.200046.1.1.35", short_name="ARIA-192-GCM", long_name="aria-192-gcm"),
    OidEntry(oid="1.2.410.200046.1.1.36", short_name="ARIA-256-GCM", long_name="aria-256-gcm"),
    OidEntry(oid="1.2.410.200004", short_name="KISA", long_name="kisa"),
    OidEntry(oid="1.2.410.200004.1.3", short_name="SEED-ECB", long_name="seed-ecb"),
    OidEntry(oid="1.2.410.200004.1.4", short_name="SEED-CBC", long_name="seed-cbc"),
    OidEntry(oid="1.2.410.200004.1.5", short_name="SEED-CFB", long_name="seed-cfb"),
    OidEntry(oid="1.2.410.200004.1.6", short_name="SEED-OFB", long_name="seed-ofb"),
    OidEntry(oid="1.2.156.10197.1.104.1", short_name="SM4-ECB", long_name="sm4-ecb"),
    OidEntry(oid="1.2.156.10197.1.104.2", short_name="SM4-CBC", long_name="sm4-cbc"),
    OidEntry(oid="1.2.156.10197.1.104.3", short_name="SM4-OFB", long_name="sm4-ofb"),
    OidEntry(oid="1.2.156.10197.1.104.4", short_name="SM4-CFB", long_name="sm4-cfb"),
    OidEntry(oid="1.2.156.10197.1.104.5", short_name="SM4-CFB1", long_name="sm4-cfb1"),
    OidEntry(oid="1.2.156.10197.1.104.6", short_name="SM4-CFB8", long_name="sm4-cfb8"),
    OidEntry(oid="1.2.156.10197.1.104.7", short_name="SM4-CTR", long_name="sm4-ctr"),
    OidEntry(oid="1.2.156.10197.1.104.8", short_name="SM4-GCM", long_name="sm4-gcm"),
    OidEntry(oid="1.2.156.10197.1.104.9", short_name="SM4-CCM", long_name="sm4-ccm"),
    OidEntry(oid="1.2.156.10197.1.104.10", short_name="SM4-XTS", long_name="sm4-xts"),
    OidEntry(oid="1.2.840.10046.2.1", short_name="dhpublicnumber", long_name="X9.42 DH"),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.1", short_name="brainpoolP160r1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.2", short_name="brainpoolP160t1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.3", short_name="brainpoolP192r1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.4", short_name="brainpoolP192t1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.5", short_name="brainpoolP224r1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.6", short_name="brainpoolP224t1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.7", short_name="brainpoolP256r1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.8", short_name="brainpoolP256t1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.9", short_name="brainpoolP320r1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.10", short_name="brainpoolP320t1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.11", short_name="brainpoolP384r1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.12", short_name="brainpoolP384t1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.13", short_name="brainpoolP512r1", long_name=None),
    OidEntry(oid="1.3.36.3.3.2.8.1.1.14", short_name="brainpoolP512t1", long_name=None),
    OidEntry(
        oid="1.3.133.16.840.63.0.2", short_name="dhSinglePass-stdDH-sha1kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.132.1.11.0", short_name="dhSinglePass-stdDH-sha224kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.132.1.11.1", short_name="dhSinglePass-stdDH-sha256kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.132.1.11.2", short_name="dhSinglePass-stdDH-sha384kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.132.1.11.3", short_name="dhSinglePass-stdDH-sha512kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.133.16.840.63.0.3",
        short_name="dhSinglePass-cofactorDH-sha1kdf-scheme",
        long_name=None,
    ),
    OidEntry(
        oid="1.3.132.1.14.0", short_name="dhSinglePass-cofactorDH-sha224kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.132.1.14.1", short_name="dhSinglePass-cofactorDH-sha256kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.132.1.14.2", short_name="dhSinglePass-cofactorDH-sha384kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.132.1.14.3", short_name="dhSinglePass-cofactorDH-sha512kdf-scheme", long_name=None
    ),
    OidEntry(
        oid="1.3.6.1.4.1.11129.2.4.2",
        short_name="ct_precert_scts",
        long_name="CT Precertificate SCTs",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.11129.2.4.3",
        short_name="ct_precert_poison",
        long_name="CT Precertificate Poison",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.11129.2.4.4",
        short_name="ct_precert_signer",
        long_name="CT Precertificate Signer",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.11129.2.4.5", short_name="ct_cert_scts", long_name="CT Certificate SCTs"
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.60.2.1.1",
        short_name="jurisdictionL",
        long_name="jurisdictionLocalityName",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.60.2.1.2",
        short_name="jurisdictionST",
        long_name="jurisdictionStateOrProvinceName",
    ),
    OidEntry(
        oid="1.3.6.1.4.1.311.60.2.1.3",
        short_name="jurisdictionC",
        long_name="jurisdictionCountryName",
    ),
    OidEntry(oid="1.3.6.1.4.1.11591.4.11", short_name="id-scrypt", long_name="scrypt"),
    OidEntry(oid="1.3.6.1.5.2.3", short_name="id-pkinit", long_name=None),
    OidEntry(oid="1.3.6.1.5.2.3.4", short_name="pkInitClientAuth", long_name="PKINIT Client Auth"),
    OidEntry(oid="1.3.6.1.5.2.3.5", short_name="pkInitKDC", long_name="Signing KDC Response"),
    OidEntry(oid="1.3.101.110", short_name="X25519", long_name=None),
    OidEntry(oid="1.3.101.111", short_name="X448", long_name=None),
    OidEntry(oid="1.3.101.112", short_name="ED25519", long_name=None),
    OidEntry(oid="1.3.101.113", short_name="ED448", long_name=None),
    OidEntry(oid="1.2.804", short_name="ISO-UA", long_name=None),
    OidEntry(oid="1.2.804.2.1.1.1", short_name="ua-pki", long_name=None),
    OidEntry(oid="1.2.804.2.1.1.1.1.1.1", short_name="dstu28147", long_name="DSTU Gost 28147-2009"),
    OidEntry(
        oid="1.2.804.2.1.1.1.1.1.1.2",
        short_name="dstu28147-ofb",
        long_name="DSTU Gost 28147-2009 OFB mode",
    ),
    OidEntry(
        oid="1.2.804.2.1.1.1.1.1.1.3",
        short_name="dstu28147-cfb",
        long_name="DSTU Gost 28147-2009 CFB mode",
    ),
    OidEntry(
        oid="1.2.804.2.1.1.1.1.1.1.5",
        short_name="dstu28147-wrap",
        long_name="DSTU Gost 28147-2009 key wrap",
    ),
    OidEntry(
        oid="1.2.804.2.1.1.1.1.1.2",
        short_name="hmacWithDstu34311",
        long_name="HMAC DSTU Gost 34311-95",
    ),
    OidEntry(oid="1.2.804.2.1.1.1.1.2.1", short_name="dstu34311", long_name="DSTU Gost 34311-95"),
    OidEntry(
        oid="1.2.804.2.1.1.1.1.3.1.1",
        short_name="dstu4145le",
        long_name="DSTU 4145-2002 little endian",
    ),
    OidEntry(
        oid="1.2.804.2.1.1.1.1.3.1.1.1.1",
        short_name="dstu4145be",
        long_name="DSTU 4145-2002 big endian",
    ),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.0", short_name="uacurve0", long_name="DSTU curve 0"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.1", short_name="uacurve1", long_name="DSTU curve 1"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.2", short_name="uacurve2", long_name="DSTU curve 2"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.3", short_name="uacurve3", long_name="DSTU curve 3"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.4", short_name="uacurve4", long_name="DSTU curve 4"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.5", short_name="uacurve5", long_name="DSTU curve 5"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.6", short_name="uacurve6", long_name="DSTU curve 6"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.7", short_name="uacurve7", long_name="DSTU curve 7"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.8", short_name="uacurve8", long_name="DSTU curve 8"),
    OidEntry(oid="1.2.804.2.1.1.1.1.3.1.1.2.9", short_name="uacurve9", long_name="DSTU curve 9"),
    OidEntry(
        oid="2.16.840.1.113894", short_name="oracle-organization", long_name="Oracle organization"
    ),
    OidEntry(
        oid="2.16.840.1.113894.746875.1.1",
        short_name="oracle-jdk-trustedkeyusage",
        long_name="Trusted key usage (Oracle)",
    ),
    OidEntry(oid="2.23.133", short_name="tcg", long_name="Trusted Computing Group"),
    OidEntry(oid="2.23.133.1", short_name="tcg-tcpaSpecVersion", long_name=None),
    OidEntry(
        oid="2.23.133.2", short_name="tcg-attribute", long_name="Trusted Computing Group Attributes"
    ),
    OidEntry(
        oid="2.23.133.3", short_name="tcg-protocol", long_name="Trusted Computing Group Protocols"
    ),
    OidEntry(
        oid="2.23.133.4", short_name="tcg-algorithm", long_name="Trusted Computing Group Algorithms"
    ),
    OidEntry(
        oid="2.23.133.5",
        short_name="tcg-platformClass",
        long_name="Trusted Computing Group Platform Classes",
    ),
    OidEntry(
        oid="2.23.133.6",
        short_name="tcg-ce",
        long_name="Trusted Computing Group Certificate Extensions",
    ),
    OidEntry(
        oid="2.23.133.8", short_name="tcg-kp", long_name="Trusted Computing Group Key Purposes"
    ),
    OidEntry(
        oid="2.23.133.11",
        short_name="tcg-ca",
        long_name="Trusted Computing Group Certificate Policies",
    ),
    OidEntry(
        oid="2.23.133.17",
        short_name="tcg-address",
        long_name="Trusted Computing Group Address Formats",
    ),
    OidEntry(
        oid="2.23.133.18", short_name="tcg-registry", long_name="Trusted Computing Group Registry"
    ),
    OidEntry(
        oid="2.23.133.19", short_name="tcg-traits", long_name="Trusted Computing Group Traits"
    ),
    OidEntry(
        oid="2.23.133.5.1", short_name="tcg-common", long_name="Trusted Computing Group Common"
    ),
    OidEntry(
        oid="2.23.133.5.1.1",
        short_name="tcg-at-platformManufacturerStr",
        long_name="TCG Platform Manufacturer String",
    ),
    OidEntry(
        oid="2.23.133.5.1.2",
        short_name="tcg-at-platformManufacturerId",
        long_name="TCG Platform Manufacturer ID",
    ),
    OidEntry(
        oid="2.23.133.5.1.3",
        short_name="tcg-at-platformConfigUri",
        long_name="TCG Platform Configuration URI",
    ),
    OidEntry(
        oid="2.23.133.5.1.4", short_name="tcg-at-platformModel", long_name="TCG Platform Model"
    ),
    OidEntry(
        oid="2.23.133.5.1.5", short_name="tcg-at-platformVersion", long_name="TCG Platform Version"
    ),
    OidEntry(
        oid="2.23.133.5.1.6",
        short_name="tcg-at-platformSerial",
        long_name="TCG Platform Serial Number",
    ),
    OidEntry(
        oid="2.23.133.5.1.7",
        short_name="tcg-at-platformConfiguration",
        long_name="TCG Platform Configuration",
    ),
    OidEntry(
        oid="2.23.133.5.1.8",
        short_name="tcg-at-platformIdentifier",
        long_name="TCG Platform Identifier",
    ),
    OidEntry(oid="2.23.133.2.1", short_name="tcg-at-tpmManufacturer", long_name="TPM Manufacturer"),
    OidEntry(oid="2.23.133.2.2", short_name="tcg-at-tpmModel", long_name="TPM Model"),
    OidEntry(oid="2.23.133.2.3", short_name="tcg-at-tpmVersion", long_name="TPM Version"),
    OidEntry(
        oid="2.23.133.2.10", short_name="tcg-at-securityQualities", long_name="Security Qualities"
    ),
    OidEntry(
        oid="2.23.133.2.11",
        short_name="tcg-at-tpmProtectionProfile",
        long_name="TPM Protection Profile",
    ),
    OidEntry(
        oid="2.23.133.2.12", short_name="tcg-at-tpmSecurityTarget", long_name="TPM Security Target"
    ),
    OidEntry(
        oid="2.23.133.2.13",
        short_name="tcg-at-tbbProtectionProfile",
        long_name="TBB Protection Profile",
    ),
    OidEntry(
        oid="2.23.133.2.14", short_name="tcg-at-tbbSecurityTarget", long_name="TBB Security Target"
    ),
    OidEntry(oid="2.23.133.2.15", short_name="tcg-at-tpmIdLabel", long_name="TPM ID Label"),
    OidEntry(
        oid="2.23.133.2.16", short_name="tcg-at-tpmSpecification", long_name="TPM Specification"
    ),
    OidEntry(
        oid="2.23.133.2.17",
        short_name="tcg-at-tcgPlatformSpecification",
        long_name="TPM Platform Specification",
    ),
    OidEntry(
        oid="2.23.133.2.18",
        short_name="tcg-at-tpmSecurityAssertions",
        long_name="TPM Security Assertions",
    ),
    OidEntry(
        oid="2.23.133.2.19",
        short_name="tcg-at-tbbSecurityAssertions",
        long_name="TBB Security Assertions",
    ),
    OidEntry(
        oid="2.23.133.2.23",
        short_name="tcg-at-tcgCredentialSpecification",
        long_name="TCG Credential Specification",
    ),
    OidEntry(
        oid="2.23.133.2.25", short_name="tcg-at-tcgCredentialType", long_name="TCG Credential Type"
    ),
    OidEntry(
        oid="2.23.133.2.26",
        short_name="tcg-at-previousPlatformCertificates",
        long_name="TCG Previous Platform Certificates",
    ),
    OidEntry(
        oid="2.23.133.2.27",
        short_name="tcg-at-tbbSecurityAssertions-v3",
        long_name="TCG TBB Security Assertions V3",
    ),
    OidEntry(
        oid="2.23.133.2.28",
        short_name="tcg-at-cryptographicAnchors",
        long_name="TCG Cryptographic Anchors",
    ),
    OidEntry(
        oid="2.23.133.5.1.7.1",
        short_name="tcg-at-platformConfiguration-v1",
        long_name="Platform Configuration Version 1",
    ),
    OidEntry(
        oid="2.23.133.5.1.7.2",
        short_name="tcg-at-platformConfiguration-v2",
        long_name="Platform Configuration Version 2",
    ),
    OidEntry(
        oid="2.23.133.5.1.7.3",
        short_name="tcg-at-platformConfiguration-v3",
        long_name="Platform Configuration Version 3",
    ),
    OidEntry(
        oid="2.23.133.5.1.7.4",
        short_name="tcg-at-platformConfigUri-v3",
        long_name="Platform Configuration URI Version 3",
    ),
    OidEntry(oid="2.23.133.4.1", short_name="tcg-algorithm-null", long_name="TCG NULL Algorithm"),
    OidEntry(
        oid="2.23.133.8.1",
        short_name="tcg-kp-EKCertificate",
        long_name="Endorsement Key Certificate",
    ),
    OidEntry(
        oid="2.23.133.8.2",
        short_name="tcg-kp-PlatformAttributeCertificate",
        long_name="Platform Attribute Certificate",
    ),
    OidEntry(
        oid="2.23.133.8.3",
        short_name="tcg-kp-AIKCertificate",
        long_name="Attestation Identity Key Certificate",
    ),
    OidEntry(
        oid="2.23.133.8.4",
        short_name="tcg-kp-PlatformKeyCertificate",
        long_name="Platform Key Certificate",
    ),
    OidEntry(
        oid="2.23.133.8.5",
        short_name="tcg-kp-DeltaPlatformAttributeCertificate",
        long_name="Delta Platform Attribute Certificate",
    ),
    OidEntry(
        oid="2.23.133.8.6",
        short_name="tcg-kp-DeltaPlatformKeyCertificate",
        long_name="Delta Platform Key Certificate",
    ),
    OidEntry(
        oid="2.23.133.8.7",
        short_name="tcg-kp-AdditionalPlatformAttributeCertificate",
        long_name="Additional Platform Attribute Certificate",
    ),
    OidEntry(
        oid="2.23.133.8.8",
        short_name="tcg-kp-AdditionalPlatformKeyCertificate",
        long_name="Additional Platform Key Certificate",
    ),
    OidEntry(
        oid="2.23.133.6.2",
        short_name="tcg-ce-relevantCredentials",
        long_name="Relevant Credentials",
    ),
    OidEntry(
        oid="2.23.133.6.3", short_name="tcg-ce-relevantManifests", long_name="Relevant Manifests"
    ),
    OidEntry(
        oid="2.23.133.6.4",
        short_name="tcg-ce-virtualPlatformAttestationService",
        long_name="Virtual Platform Attestation Service",
    ),
    OidEntry(
        oid="2.23.133.6.5",
        short_name="tcg-ce-migrationControllerAttestationService",
        long_name="Migration Controller Attestation Service",
    ),
    OidEntry(
        oid="2.23.133.6.6",
        short_name="tcg-ce-migrationControllerRegistrationService",
        long_name="Migration Controller Registration Service",
    ),
    OidEntry(
        oid="2.23.133.6.7",
        short_name="tcg-ce-virtualPlatformBackupService",
        long_name="Virtual Platform Backup Service",
    ),
    OidEntry(oid="2.23.133.3.1", short_name="tcg-prt-tpmIdProtocol", long_name="TCG TPM Protocol"),
    OidEntry(
        oid="2.23.133.17.1", short_name="tcg-address-ethernetmac", long_name="Ethernet MAC Address"
    ),
    OidEntry(oid="2.23.133.17.2", short_name="tcg-address-wlanmac", long_name="WLAN MAC Address"),
    OidEntry(
        oid="2.23.133.17.3",
        short_name="tcg-address-bluetoothmac",
        long_name="Bluetooth MAC Address",
    ),
    OidEntry(
        oid="2.23.133.18.3",
        short_name="tcg-registry-componentClass",
        long_name="TCG Component Class",
    ),
    OidEntry(
        oid="2.23.133.18.3.1",
        short_name="tcg-registry-componentClass-tcg",
        long_name="Trusted Computed Group Registry",
    ),
    OidEntry(
        oid="2.23.133.18.3.2",
        short_name="tcg-registry-componentClass-ietf",
        long_name="Internet Engineering Task Force Registry",
    ),
    OidEntry(
        oid="2.23.133.18.3.3",
        short_name="tcg-registry-componentClass-dmtf",
        long_name="Distributed Management Task Force Registry",
    ),
    OidEntry(
        oid="2.23.133.18.3.4",
        short_name="tcg-registry-componentClass-pcie",
        long_name="PCIE Component Class",
    ),
    OidEntry(
        oid="2.23.133.18.3.5",
        short_name="tcg-registry-componentClass-disk",
        long_name="Disk Component Class",
    ),
    OidEntry(
        oid="2.23.133.11.4",
        short_name="tcg-cap-verifiedPlatformCertificate",
        long_name="TCG Verified Platform Certificate CA Policy",
    ),
    OidEntry(oid="2.23.133.19.1", short_name="tcg-tr-ID", long_name="TCG Trait Identifiers"),
    OidEntry(oid="2.23.133.19.2", short_name="tcg-tr-category", long_name="TCG Trait Categories"),
    OidEntry(oid="2.23.133.19.3", short_name="tcg-tr-registry", long_name="TCG Trait Registries"),
    OidEntry(oid="2.23.133.19.1.1", short_name="tcg-tr-ID-Boolean", long_name="Boolean Trait"),
    OidEntry(
        oid="2.23.133.19.1.2",
        short_name="tcg-tr-ID-CertificateIdentifier",
        long_name="Certificate Identifier Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.3",
        short_name="tcg-tr-ID-CommonCriteria",
        long_name="Common Criteria Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.4",
        short_name="tcg-tr-ID-componentClass",
        long_name="Component Class Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.5",
        short_name="tcg-tr-ID-componentIdentifierV11",
        long_name="Component Identifier V1.1 Trait",
    ),
    OidEntry(oid="2.23.133.19.1.6", short_name="tcg-tr-ID-FIPSLevel", long_name="FIPS Level Trait"),
    OidEntry(
        oid="2.23.133.19.1.7", short_name="tcg-tr-ID-ISO9000Level", long_name="ISO 9000 Level Trait"
    ),
    OidEntry(
        oid="2.23.133.19.1.8", short_name="tcg-tr-ID-networkMAC", long_name="Network MAC Trait"
    ),
    OidEntry(
        oid="2.23.133.19.1.9", short_name="tcg-tr-ID-OID", long_name="Object Identifier Trait"
    ),
    OidEntry(
        oid="2.23.133.19.1.10",
        short_name="tcg-tr-ID-PEN",
        long_name="Private Enterprise Number Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.11",
        short_name="tcg-tr-ID-platformFirmwareCapabilities",
        long_name="Platform Firmware Capabilities Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.12",
        short_name="tcg-tr-ID-platformFirmwareSignatureVerification",
        long_name="Platform Firmware Signature Verification Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.13",
        short_name="tcg-tr-ID-platformFirmwareUpdateCompliance",
        long_name="Platform Firmware Update Compliance Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.14",
        short_name="tcg-tr-ID-platformHardwareCapabilities",
        long_name="Platform Hardware Capabilities Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.15",
        short_name="tcg-tr-ID-RTM",
        long_name="Root of Trust for Measurement Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.16", short_name="tcg-tr-ID-status", long_name="Attribute Status Trait"
    ),
    OidEntry(
        oid="2.23.133.19.1.17",
        short_name="tcg-tr-ID-URI",
        long_name="Uniform Resource Identifier Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.18", short_name="tcg-tr-ID-UTF8String", long_name="UTF8String Trait"
    ),
    OidEntry(oid="2.23.133.19.1.19", short_name="tcg-tr-ID-IA5String", long_name="IA5String Trait"),
    OidEntry(
        oid="2.23.133.19.1.20",
        short_name="tcg-tr-ID-PEMCertString",
        long_name="PEM-Encoded Certificate String Trait",
    ),
    OidEntry(
        oid="2.23.133.19.1.21", short_name="tcg-tr-ID-PublicKey", long_name="Public Key Trait"
    ),
    OidEntry(
        oid="2.23.133.19.2.1",
        short_name="tcg-tr-cat-platformManufacturer",
        long_name="Platform Manufacturer Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.2",
        short_name="tcg-tr-cat-platformModel",
        long_name="Platform Model Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.3",
        short_name="tcg-tr-cat-platformVersion",
        long_name="Platform Version Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.4",
        short_name="tcg-tr-cat-platformSerial",
        long_name="Platform Serial Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.5",
        short_name="tcg-tr-cat-platformManufacturerIdentifier",
        long_name="Platform Manufacturer Identifier Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.6",
        short_name="tcg-tr-cat-platformOwnership",
        long_name="Platform Ownership Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.7",
        short_name="tcg-tr-cat-componentClass",
        long_name="Component Class Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.8",
        short_name="tcg-tr-cat-componentManufacturer",
        long_name="Component Manufacturer Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.9",
        short_name="tcg-tr-cat-componentModel",
        long_name="Component Model Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.10",
        short_name="tcg-tr-cat-componentSerial",
        long_name="Component Serial Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.11",
        short_name="tcg-tr-cat-componentStatus",
        long_name="Component Status Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.12",
        short_name="tcg-tr-cat-componentLocation",
        long_name="Component Location Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.13",
        short_name="tcg-tr-cat-componentRevision",
        long_name="Component Revision Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.14",
        short_name="tcg-tr-cat-componentFieldReplaceable",
        long_name="Component Field Replaceable Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.15",
        short_name="tcg-tr-cat-EKCertificate",
        long_name="EK Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.16",
        short_name="tcg-tr-cat-IAKCertificate",
        long_name="IAK Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.17",
        short_name="tcg-tr-cat-IDevIDCertificate",
        long_name="IDevID Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.18",
        short_name="tcg-tr-cat-DICECertificate",
        long_name="DICE Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.19",
        short_name="tcg-tr-cat-SPDMCertificate",
        long_name="SPDM Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.20",
        short_name="tcg-tr-cat-PEMCertificate",
        long_name="PEM Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.21",
        short_name="tcg-tr-cat-PlatformCertificate",
        long_name="Platform Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.22",
        short_name="tcg-tr-cat-DeltaPlatformCertificate",
        long_name="Delta Platform Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.23",
        short_name="tcg-tr-cat-RebasePlatformCertificate",
        long_name="Rebase Platform Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.24",
        short_name="tcg-tr-cat-genericCertificate",
        long_name="Generic Certificate Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.25",
        short_name="tcg-tr-cat-CommonCriteria",
        long_name="Common Criteria Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.26",
        short_name="tcg-tr-cat-componentIdentifierV11",
        long_name="Component Identifier V1.1 Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.27",
        short_name="tcg-tr-cat-FIPSLevel",
        long_name="FIPS Level Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.28", short_name="tcg-tr-cat-ISO9000", long_name="ISO 9000 Trait Category"
    ),
    OidEntry(
        oid="2.23.133.19.2.29",
        short_name="tcg-tr-cat-networkMAC",
        long_name="Network MAC Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.30",
        short_name="tcg-tr-cat-attestationProtocol",
        long_name="Attestation Protocol Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.31",
        short_name="tcg-tr-cat-PEN",
        long_name="Private Enterprise Number Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.32",
        short_name="tcg-tr-cat-platformFirmwareCapabilities",
        long_name="Platform Firmware Capabilities Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.33",
        short_name="tcg-tr-cat-platformHardwareCapabilities",
        long_name="Platform Hardware Capabilities Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.34",
        short_name="tcg-tr-cat-platformFirmwareSignatureVerification",
        long_name="Platform Firmware Signature Verification Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.35",
        short_name="tcg-tr-cat-platformFirmwareUpdateCompliance",
        long_name="Platform Firmware Update Compliance Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.36",
        short_name="tcg-tr-cat-RTM",
        long_name="Root of Trust of Measurement Trait Category",
    ),
    OidEntry(
        oid="2.23.133.19.2.37",
        short_name="tcg-tr-cat-PublicKey",
        long_name="Public Key Trait Category",
    ),
    OidEntry(oid="2.16.840.1.101.3.4.4.1", short_name="id-alg-ml-kem-512", long_name="ML-KEM-512"),
    OidEntry(oid="2.16.840.1.101.3.4.4.2", short_name="id-alg-ml-kem-768", long_name="ML-KEM-768"),
    OidEntry(
        oid="2.16.840.1.101.3.4.4.3", short_name="id-alg-ml-kem-1024", long_name="ML-KEM-1024"
    ),
)

ALGORITHM_FAMILY_DEFS: tuple[AlgorithmFamilyDef, ...] = (
    AlgorithmFamilyDef(
        family="3DES",
        standards=(
            ("RFC1851", "https://doi.org/10.17487/RFC1851"),
            ("FIPS PUB 46-3", "https://csrc.nist.gov/pubs/fips/46-3/final"),
        ),
        variants=(
            AlgorithmVariant(pattern="3DES[-{keyLength}][-{mode}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="3GPP-XOR",
        standards=(
            (
                "Legacy XOR-based AV generation algorithm (3GPP TS 35.201)",
                "https://www.3gpp.org/ftp/Specs/archive/35_series/35.201/35201-i00.zip",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="3GPP-XOR[-MAC]", primitive="mac"),
            AlgorithmVariant(pattern="3GPP-XOR[-KDF]", primitive="kdf"),
        ),
    ),
    AlgorithmFamilyDef(
        family="A5/1",
        standards=(),
        variants=(AlgorithmVariant(pattern="A5/1", primitive="stream-cipher"),),
    ),
    AlgorithmFamilyDef(
        family="A5/2",
        standards=(
            (
                "ETSI ETR 278",
                "https://www.etsi.org/deliver/etsi_etr/200_299/278/01_60/etr_278e01p.pdf",
            ),
        ),
        variants=(AlgorithmVariant(pattern="A5/2", primitive="stream-cipher"),),
    ),
    AlgorithmFamilyDef(
        family="AES",
        standards=(
            ("FIPS197", "https://doi.org/10.6028/NIST.FIPS.197-upd1"),
            ("SP800-38A", "https://doi.org/10.6028/NIST.SP.800-38A"),
            ("SP800-38E", "https://doi.org/10.6028/NIST.SP.800-38E"),
            ("RFC5116", "https://doi.org/10.17487/RFC5116"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="AES[-(128|192|256)][-(ECB|CBC|CFB(1|8|64|128)|OFB|CTR|XTS|CTS)][-{padding}][-{ivlen}]",
                primitive="block-cipher",
            ),
            AlgorithmVariant(
                pattern="AES[-(128|192|256)][-(GCM|CCM)][-{tagLength}][-{ivLength}]", primitive="ae"
            ),
            AlgorithmVariant(
                pattern="AES[-(128|192|256)]-GCM-SIV[-{tagLength}][-{ivLength}]", primitive="ae"
            ),
            AlgorithmVariant(pattern="AES[-(128|192|256)]-OCB[-{tagLength}]", primitive="ae"),
            AlgorithmVariant(pattern="AES[-(128|192|256)]-CTR-HMAC-SHA1[-96]", primitive="ae"),
            AlgorithmVariant(pattern="AES[-(128|192|256)]-SIV", primitive="ae"),
            AlgorithmVariant(pattern="AES[-(128|192|256)][-(KW|KWP)]", primitive="key-wrap"),
            AlgorithmVariant(pattern="AES[-(128|192|256)]-Wrap[-PKCS7]", primitive="key-wrap"),
            AlgorithmVariant(pattern="AES[-(128|192|256)][-(GMAC|CMAC)]", primitive="mac"),
            AlgorithmVariant(pattern="AES-CMAC-PRF-128", primitive="mac"),
            AlgorithmVariant(pattern="AES[-(128|192|256)][-(XCBC_MAC[_96])]", primitive="mac"),
        ),
    ),
    AlgorithmFamilyDef(
        family="ANSI-KDF",
        standards=(
            ("X9.42", "https://webstore.ansi.org/standards/ASCX9/ansix9422003r2013"),
            ("X9.63", "https://webstore.ansi.org/standards/ASCX9/ansix9632011r2017"),
        ),
        variants=(
            AlgorithmVariant(pattern="ANSI-KDF-X9.42[-{hashAlgorithm}]", primitive="kdf"),
            AlgorithmVariant(pattern="ANSI-KDF-X9.63[-{hashAlgorithm}]", primitive="kdf"),
        ),
    ),
    AlgorithmFamilyDef(
        family="ARIA",
        standards=(("RFC5794", "https://doi.org/10.17487/RFC5794"),),
        variants=(
            AlgorithmVariant(
                pattern="ARIA-(128|192|256)[-{mode}][-{padding}]", primitive="block-cipher"
            ),
            AlgorithmVariant(pattern="ARIA-(128|192|256)[-{authmode}][-{padding}]", primitive="ae"),
        ),
    ),
    AlgorithmFamilyDef(
        family="Argon2",
        standards=(("RFC9106", "https://doi.org/10.17487/RFC9106"),),
        variants=(
            AlgorithmVariant(
                pattern="Argon2(id|i|d)[-{memoryKiB}][-{passes}][-{parallelism}][-{saltLenBytes}][-{secretLenBytes}][-{associatedDataLenBytes}][-{tagLenBytes}]",
                primitive="kdf",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="Ascon",
        standards=(("NIST SP 800-232", "https://doi.org/10.6028/NIST.SP.800-232"),),
        variants=(
            AlgorithmVariant(pattern="Ascon-AEAD128", primitive="ae"),
            AlgorithmVariant(pattern="Ascon-Hash256", primitive="hash"),
            AlgorithmVariant(pattern="Ascon-XOF128", primitive="xof"),
            AlgorithmVariant(pattern="Ascon-CXOF128", primitive="xof"),
        ),
    ),
    AlgorithmFamilyDef(
        family="BLAKE2",
        standards=(("RFC7693", "https://doi.org/10.17487/RFC7693"),),
        variants=(
            AlgorithmVariant(pattern="BLAKE2b-(160|256|384|512)", primitive="hash"),
            AlgorithmVariant(pattern="BLAKE2b-(160|256|384|512)-HMAC", primitive="mac"),
            AlgorithmVariant(pattern="BLAKE2s-(160|256)", primitive="hash"),
            AlgorithmVariant(pattern="BLAKE2s-(160|256)-HMAC", primitive="mac"),
        ),
    ),
    AlgorithmFamilyDef(
        family="BLAKE3",
        standards=(
            ("BLAKE3 Spec", "https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf"),
        ),
        variants=(AlgorithmVariant(pattern="BLAKE3[-{outputLength}]", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="BLS",
        standards=(
            (
                "Short Signatures from the Weil Pairing",
                "https://dx.doi.org/10.1007/3-540-45682-1_30",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="BLS(12-381|12-377|BN254)", primitive="signature"),
            AlgorithmVariant(pattern="BLS[-{ellipticCurve}]", primitive="signature"),
        ),
    ),
    AlgorithmFamilyDef(
        family="Blowfish",
        standards=(
            (
                "Description of a new variable-length key, 64-bit block cipher (Blowfish)",
                "https://doi.org/10.1007/3-540-58108-1_24",
            ),
        ),
        variants=(
            AlgorithmVariant(
                pattern="Blowfish[-{keyLength}][-{mode}][-{padding}]", primitive="block-cipher"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="CAMELLIA",
        standards=(("RFC3713", "https://doi.org/10.17487/RFC3713"),),
        variants=(
            AlgorithmVariant(
                pattern="CAMELLIA-(128|192|256)[-{mode}][-{padding}]", primitive="block-cipher"
            ),
            AlgorithmVariant(
                pattern="CAMELLIA-(128|192|256)[-{authmode}][-{padding}]", primitive="ae"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="CAST5",
        standards=(("RFC2144", "https://doi.org/10.17487/RFC2144"),),
        variants=(
            AlgorithmVariant(pattern="CAST5[-{keyLength}][-{mode}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="CAST6",
        standards=(("RFC2612", "https://doi.org/10.17487/RFC2612"),),
        variants=(
            AlgorithmVariant(pattern="CAST6[-{keyLength}][-{mode}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="CMAC",
        standards=(("SP800-38B", "https://doi.org/10.6028/NIST.SP.800-38B"),),
        variants=(
            AlgorithmVariant(pattern="CMAC[-{cipherAlgorithm}][-{length}]", primitive="mac"),
        ),
    ),
    AlgorithmFamilyDef(
        family="CMEA",
        standards=(("TIA TR45.0.A", "https://patents.google.com/patent/US5159634"),),
        variants=(AlgorithmVariant(pattern="CMEA", primitive="block-cipher"),),
    ),
    AlgorithmFamilyDef(
        family="CTR_DRBG",
        standards=(("SP800-90Ar1", "https://doi.org/10.6028/NIST.SP.800-90Ar1"),),
        variants=(
            AlgorithmVariant(
                pattern="CTR_DRBG[-{cipherAlgorithm}][-{keyLength}]", primitive="drbg"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="ChaCha",
        standards=(("RFC8439", "https://doi.org/10.17487/RFC8439"),),
        variants=(
            AlgorithmVariant(
                pattern="ChaCha20[-(AES|{otherBlockCipher})]", primitive="stream-cipher"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="ChaCha20",
        standards=(("RFC8439", "https://doi.org/10.17487/RFC8439"),),
        variants=(
            AlgorithmVariant(pattern="ChaCha20", primitive="stream-cipher"),
            AlgorithmVariant(pattern="ChaCha20-Poly1305", primitive="ae"),
            AlgorithmVariant(pattern="XChaCha20-Poly1305", primitive="ae"),
        ),
    ),
    AlgorithmFamilyDef(
        family="DES",
        standards=(
            ("FIPS PUB 46-3", "https://csrc.nist.gov/pubs/fips/46-3/final"),
            (
                "ANSI INCITS 92-1981",
                "https://webstore.ansi.org/standards/incits/ansiincits921981r2003",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="DES[-{keyLength}][-{mode}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="DSA",
        standards=(("FIPS186-4", "https://doi.org/10.6028/NIST.FIPS.186-4"),),
        variants=(
            AlgorithmVariant(pattern="DSA[-{length}][-{hashAlgorithm}]", primitive="signature"),
        ),
    ),
    AlgorithmFamilyDef(
        family="ECDH",
        standards=(
            ("SP800-56A", "https://doi.org/10.6028/NIST.SP.800-56Ar3"),
            ("IEEE1363", "https://doi.org/10.1109/IEEESTD.2000.92290"),
            ("X9.63", "https://webstore.ansi.org/standards/ASCX9/ansix9632011r2017"),
        ),
        variants=(
            AlgorithmVariant(pattern="ECDH[E][-{ellipticCurve}]", primitive="key-agree"),
            AlgorithmVariant(pattern="x25519|x448", primitive="key-agree"),
        ),
    ),
    AlgorithmFamilyDef(
        family="ECDSA",
        standards=(
            ("FIPS186-4", "https://doi.org/10.6028/NIST.FIPS.186-4"),
            ("X9.62", "https://standards.globalspec.com/std/1955141/ansi-x9-62"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="ECDSA[-{ellipticCurve}][-{hashAlgorithm}]", primitive="signature"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="ECIES",
        standards=(
            ("SEC1", "https://www.secg.org/sec1-v2.pdf"),
            ("ISO/IEC 18033-2", "https://www.iso.org/standard/37971.html"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="ECIES[-{ellipticCurve}][-{kdf}][-{symmetricCipher}][-{mac}]",
                primitive="pke",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="EdDSA",
        standards=(("RFC8032", "https://doi.org/10.17487/RFC8032"),),
        variants=(AlgorithmVariant(pattern="Ed(25519|448)[(ph|ctx)]", primitive="signature"),),
    ),
    AlgorithmFamilyDef(
        family="ElGamal",
        standards=(("ISO/IEC 18033-2", "https://www.iso.org/standard/37971.html"),),
        variants=(
            AlgorithmVariant(pattern="ElGamal[-{keyLength}]", primitive="pke"),
            AlgorithmVariant(pattern="EC-ElGamal[-{ellipticCurve}]", primitive="pke"),
        ),
    ),
    AlgorithmFamilyDef(
        family="FFDH",
        standards=(
            ("RFC7919", "https://doi.org/10.17487/RFC7919"),
            ("SP800-56A", "https://doi.org/10.6028/NIST.SP.800-56Ar3"),
        ),
        variants=(AlgorithmVariant(pattern="FFDH(E)[-{namedGroup}]", primitive="key-agree"),),
    ),
    AlgorithmFamilyDef(
        family="Fortuna",
        standards=(
            (
                "Fortuna - A secure pseudorandom number generator",
                "https://www.schneier.com/academic/fortuna",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="Fortuna[-{blockCipher}][-{hashAlgorithm}]", primitive="drbg"),
        ),
    ),
    AlgorithmFamilyDef(
        family="GOST",
        standards=(),
        variants=(
            AlgorithmVariant(pattern="GOSTR3410", primitive="signature"),
            AlgorithmVariant(pattern="GOSTR3411", primitive="hash"),
            AlgorithmVariant(pattern="GOSTR3411_HMAC", primitive="mac"),
            AlgorithmVariant(pattern="GOST28147[-{mode}][-{padding}]", primitive="block-cipher"),
            AlgorithmVariant(pattern="GOST28147_MAC", primitive="mac"),
        ),
    ),
    AlgorithmFamilyDef(
        family="HC",
        standards=(("eSTREAM", "https://www.ecrypt.eu.org/stream/"),),
        variants=(
            AlgorithmVariant(pattern="HC-128", primitive="stream-cipher"),
            AlgorithmVariant(pattern="HC-256", primitive="stream-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="HKDF",
        standards=(("RFC5869", "https://doi.org/10.17487/RFC5869"),),
        variants=(AlgorithmVariant(pattern="HKDF[-{hashAlgorithm}]", primitive="kdf"),),
    ),
    AlgorithmFamilyDef(
        family="HMAC",
        standards=(
            ("SP800-224", "https://doi.org/10.6028/NIST.SP.800-224.ipd"),
            ("RFC2104", "https://doi.org/10.17487/RFC2104"),
        ),
        variants=(
            AlgorithmVariant(pattern="HMAC[-{hashAlgorithm}][-{tagLength}]", primitive="mac"),
        ),
    ),
    AlgorithmFamilyDef(
        family="HMAC_DRBG",
        standards=(("SP800-90Ar1", "https://doi.org/10.6028/NIST.SP.800-90Ar1"),),
        variants=(AlgorithmVariant(pattern="HMAC_DRBG[-{hashAlgorithm}]", primitive="drbg"),),
    ),
    AlgorithmFamilyDef(
        family="HPKE",
        standards=(("RFC9180", "https://doi.org/10.17487/RFC9180"),),
        variants=(
            AlgorithmVariant(
                pattern="HPKE[-(mode_base|mode_psk|mode_auth|mode_auth_psk)]-{kem}-{kdf}-{aead}",
                primitive="pke",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="Hash_DRBG",
        standards=(("SP800-90Ar1", "https://doi.org/10.6028/NIST.SP.800-90Ar1"),),
        variants=(AlgorithmVariant(pattern="Hash_DRBG[-{hashAlgorithm}]", primitive="drbg"),),
    ),
    AlgorithmFamilyDef(
        family="IDEA",
        standards=(
            (
                "A Proposal for a New Block Encryption Standard",
                "https://doi.org/10.1007%2F3-540-46877-3_35",
            ),
        ),
        variants=(AlgorithmVariant(pattern="IDEA[-{mode}]", primitive="block-cipher"),),
    ),
    AlgorithmFamilyDef(
        family="IKE-PRF",
        standards=(
            ("RFC2409", "https://doi.org/10.17487/RFC2409"),
            ("RFC5996", "https://doi.org/10.17487/RFC5996"),
        ),
        variants=(
            AlgorithmVariant(pattern="IKE_PRF_DERIVE[-{hashAlgorithm}]", primitive="kdf"),
            AlgorithmVariant(
                pattern="IKE1_(PRF|Extended)_DERIVE[-{hashAlgorithm}]", primitive="kdf"
            ),
            AlgorithmVariant(pattern="IKE2_PRF_PLUS_DERIVE[-{hashAlgorithm}]", primitive="kdf"),
        ),
    ),
    AlgorithmFamilyDef(
        family="J-PAKE",
        standards=(("RFC8236", "https://doi.org/10.17487/RFC8236"),),
        variants=(
            AlgorithmVariant(
                pattern="J-PAKE[-{namedGroup}][-{kdf}][-{mac}]", primitive="key-agree"
            ),
            AlgorithmVariant(
                pattern="J-PAKE[-{ellipticCurve}][-{kdf}][-{mac}]", primitive="key-agree"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="LMS",
        standards=(
            ("SP800-208", "https://doi.org/10.6028/NIST.SP.800-208"),
            ("RFC8554", "https://doi.org/10.17487/RFC8554"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="LMS[_{hashAlgorithm}][_M{bytesPerNode}][_H{treeHeight}]",
                primitive="signature",
            ),
            AlgorithmVariant(
                pattern="LMOTS[_{hashfun}][_N{bytespernode}][_H{treeheight}]", primitive="signature"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="MD2",
        standards=(("RFC1319", "https://doi.org/10.17487/RFC1319"),),
        variants=(AlgorithmVariant(pattern="MD2", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="MD4",
        standards=(("RFC1320", "https://doi.org/10.17487/RFC1320"),),
        variants=(AlgorithmVariant(pattern="MD4", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="MD5",
        standards=(("RFC1321", "https://doi.org/10.17487/RFC1321"),),
        variants=(AlgorithmVariant(pattern="MD5", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="MILENAGE",
        standards=(
            (
                "3GPP TS 35.206",
                "https://www.3gpp.org/ftp/Specs/archive/35_series/35.206/35206-i00.zip",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="MILENAGE[-MAC]", primitive="mac"),
            AlgorithmVariant(pattern="MILENAGE[-KDF]", primitive="kdf"),
        ),
    ),
    AlgorithmFamilyDef(
        family="ML-DSA",
        standards=(("FIPS204", "https://doi.org/10.6028/NIST.FIPS.204"),),
        variants=(
            AlgorithmVariant(pattern="ML-DSA-(44|65|87)", primitive="signature"),
            AlgorithmVariant(
                pattern="HashML-DSA-(44|65|87)[-{hashAlgorithm}]", primitive="signature"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="ML-KEM",
        standards=(("FIPS203", "https://doi.org/10.6028/NIST.FIPS.203"),),
        variants=(AlgorithmVariant(pattern="ML-KEM-(512|768|1024)", primitive="kem"),),
    ),
    AlgorithmFamilyDef(
        family="MQV",
        standards=(("SP800-56A", "https://doi.org/10.6028/NIST.SP.800-56Ar3"),),
        variants=(
            AlgorithmVariant(pattern="FFMQV[-{namedGroup}]", primitive="key-agree"),
            AlgorithmVariant(pattern="ECMQV[-{ellipticCurve}]", primitive="key-agree"),
        ),
    ),
    AlgorithmFamilyDef(
        family="OPAQUE",
        standards=(("RFC9807", "https://doi.org/10.17487/RFC9807"),),
        variants=(
            AlgorithmVariant(
                pattern="OPAQUE-3DH[-{group}][-{hashAlgorithm}][-{ksf}][-{kdf}][-{mac}]",
                primitive="key-agree",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="PBES1",
        standards=(("RFC8018", "https://doi.org/10.17487/RFC8018"),),
        variants=(
            AlgorithmVariant(
                pattern="PBES1[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]",
                primitive="other",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="PBES2",
        standards=(("RFC8018", "https://doi.org/10.17487/RFC8018"),),
        variants=(
            AlgorithmVariant(
                pattern="PBES2[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]",
                primitive="other",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="PBKDF1",
        standards=(("RFC8018", "https://doi.org/10.17487/RFC8018"),),
        variants=(
            AlgorithmVariant(
                pattern="PBKDF1[-{hashAlgorithm}][-{iterations}][-{dkLen}]", primitive="kdf"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="PBKDF2",
        standards=(
            ("RFC8018", "https://doi.org/10.17487/RFC8018"),
            ("SP800-132", "https://doi.org/10.6028/NIST.SP.800-132"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="PBKDF2[-{hashAlgorithm}][-{iterations}][-{dkLen}]", primitive="kdf"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="PBMAC1",
        standards=(("RFC8018", "https://doi.org/10.17487/RFC8018"),),
        variants=(
            AlgorithmVariant(
                pattern="PBMAC1[-{macAlgorithm}][-{hashAlgorithm}][-{iterations}][-{dkLen}]",
                primitive="mac",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="Poly1305",
        standards=(("RFC8439", "https://doi.org/10.17487/RFC8439"),),
        variants=(AlgorithmVariant(pattern="Poly1305", primitive="mac"),),
    ),
    AlgorithmFamilyDef(
        family="RABBIT",
        standards=(
            ("RFC4503", "https://doi.org/10.17487/RFC4503"),
            ("eSTREAM", "https://www.ecrypt.eu.org/stream/"),
        ),
        variants=(AlgorithmVariant(pattern="RABBIT", primitive="stream-cipher"),),
    ),
    AlgorithmFamilyDef(
        family="RC2",
        standards=(("RFC2268", "https://doi.org/10.17487/RFC2268"),),
        variants=(
            AlgorithmVariant(pattern="RC2[-{keyLength}][-{mode}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="RC4",
        standards=(
            (
                "Applied Cryptography: Protocols, Algorithms, and Source Code in C",
                "https://dl.acm.org/doi/book/10.5555/572932",
            ),
        ),
        variants=(AlgorithmVariant(pattern="RC4[-{keyLength}]", primitive="stream-cipher"),),
    ),
    AlgorithmFamilyDef(
        family="RC5",
        standards=(("RFC2040", "https://doi.org/10.17487/RFC2040"),),
        variants=(
            AlgorithmVariant(pattern="RC5[-{keyLength}][-{mode}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="RC6",
        standards=(
            (
                "The RC6 Block Cipher",
                "https://web.archive.org/web/20181223080309/http://people.csail.mit.edu/rivest/rc6.pdf",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="RC6[-{keyLength}][-{mode}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="RIPEMD",
        standards=(("ISO10118-3", "https://www.iso.org/standard/67116.html"),),
        variants=(AlgorithmVariant(pattern="RIPEMD-(128|160|256|320)", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="RSA-X931",
        standards=(("X9.31", "https://standards.globalspec.com/std/1955293/ansi-x9-31"),),
        variants=(
            AlgorithmVariant(
                pattern="RSA-X9.31[-{hashAlgorithm}][-{keyLength}]", primitive="signature"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="RSAES-OAEP",
        standards=(("RFC8017", "https://doi.org/10.17487/RFC8017"),),
        variants=(
            AlgorithmVariant(
                pattern="RSA-OAEP[-{hashAlgorithm}][-{maskGenAlgorithm}][-{keyLength}]",
                primitive="pke",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="RSAES-PKCS1",
        standards=(("RFC8017", "https://doi.org/10.17487/RFC8017"),),
        variants=(AlgorithmVariant(pattern="RSA-PKCS1-1.5[-{keyLength}]", primitive="pke"),),
    ),
    AlgorithmFamilyDef(
        family="RSASSA-PKCS1",
        standards=(
            ("RFC8017", "https://doi.org/10.17487/RFC8017"),
            ("IEEE1363", "https://doi.org/10.1109/IEEESTD.2000.92290"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="RSA-PKCS1-1.5[-{hashAlgorithm}][-{keyLength}]", primitive="signature"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="RSASSA-PSS",
        standards=(
            ("RFC8017", "https://doi.org/10.17487/RFC8017"),
            ("IEEE1363A", "https://doi.org/10.1109/IEEESTD.2004.94612"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="RSA-PSS[-{hashAlgorithm}][-{maskGenAlgorithm}][-{saltLength}][-{keyLength}]",
                primitive="signature",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SEED",
        standards=(
            ("RFC4269", "https://doi.org/10.17487/RFC4269"),
            ("RFC5669", "https://doi.org/10.17487/RFC5669"),
        ),
        variants=(
            AlgorithmVariant(pattern="SEED-128[-{mode}][-{padding}]", primitive="block-cipher"),
            AlgorithmVariant(
                pattern="SEED-128[-{mode}][-{padding}]-HMAC[-{hashAlgorithm}][-{tagLength}]",
                primitive="ae",
            ),
            AlgorithmVariant(pattern="SEED-128-(CCM|GCM)", primitive="ae"),
        ),
    ),
    AlgorithmFamilyDef(
        family="SHA-1",
        standards=(("FIPS180-4", "https://doi.org/10.6028/NIST.FIPS.180-4"),),
        variants=(AlgorithmVariant(pattern="SHA-1", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="SHA-2",
        standards=(("FIPS180-4", "https://doi.org/10.6028/NIST.FIPS.180-4"),),
        variants=(
            AlgorithmVariant(pattern="SHA-(224|256|384|512|512/224|512/256)", primitive="hash"),
        ),
    ),
    AlgorithmFamilyDef(
        family="SHA-3",
        standards=(
            ("FIPS202", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf"),
            ("SP800-185", "https://doi.org/10.6028/NIST.SP.800-185"),
        ),
        variants=(
            AlgorithmVariant(pattern="SHA3-(224|256|384|512)", primitive="hash"),
            AlgorithmVariant(pattern="SHAKE(128|256)", primitive="xof"),
            AlgorithmVariant(pattern="cSHAKE(128|256)", primitive="xof"),
            AlgorithmVariant(pattern="KMAC(128|256)", primitive="mac"),
            AlgorithmVariant(pattern="KMACXOF(128|256)", primitive="mac"),
            AlgorithmVariant(pattern="TupleHash(128|256)", primitive="hash"),
            AlgorithmVariant(pattern="TupleHashXOF(128|256)", primitive="xof"),
            AlgorithmVariant(pattern="ParallelHash(128|256)", primitive="hash"),
            AlgorithmVariant(pattern="ParallelHashXOF(128|256)", primitive="xof"),
        ),
    ),
    AlgorithmFamilyDef(
        family="SLH-DSA",
        standards=(("FIPS205", "https://doi.org/10.6028/NIST.FIPS.205"),),
        variants=(
            AlgorithmVariant(
                pattern="SLH-DSA-(SHA2|SHAKE)-(128s|128f|192s|192f|256s|256f)",
                primitive="signature",
            ),
            AlgorithmVariant(
                pattern="HashSLH-DSA-(SHA2|SHAKE)-(128s|128f|192s|192f|256s|256f)[-{hashAlgorithm}]",
                primitive="signature",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SM2",
        standards=(("RFC8998", "https://www.rfc-editor.org/rfc/rfc8998.html"),),
        variants=(
            AlgorithmVariant(pattern="SM2[-256]", primitive="signature"),
            AlgorithmVariant(pattern="SM2-(ENC|ENCRYPTION)[-256]", primitive="pke"),
            AlgorithmVariant(
                pattern="SM2-(KEX|KEYEXCHANGE|KEY-EXCHANGE|KEYAGREE|KEY-AGREE|KEYAGREEMENT|KEY-AGREEMENT)[-256]",
                primitive="key-agree",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SM3",
        standards=(("RFC8998", "https://www.rfc-editor.org/rfc/rfc8998.html"),),
        variants=(AlgorithmVariant(pattern="SM3", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="SM4",
        standards=(("ISO/IEC18033-3:2010/Amd1:2021", "https://www.iso.org/standard/81564.html"),),
        variants=(
            AlgorithmVariant(
                pattern="SM4[-(ECB|CBC|CFB|OFB|CTR|XTS)][-{padding}][-{ivlen}]",
                primitive="block-cipher",
            ),
            AlgorithmVariant(pattern="SM4-(GCM|CCM)[-{tagLength}][-{ivLength}]", primitive="ae"),
        ),
    ),
    AlgorithmFamilyDef(
        family="SM9",
        standards=(
            (
                "GM/T0044.1-2016",
                "https://www.gmbz.org.cn/upload/2025-01-23/1737625691994053970.pdf",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="SM9-(SIG|SIGNATURE)", primitive="signature"),
            AlgorithmVariant(
                pattern="SM9-(KEX|KEYEXCHANGE|KEY-EXCHANGE|KEYAGREE|KEYAGREEMENT|KEY-AGREE|KEY-AGREEMENT)",
                primitive="key-agree",
            ),
            AlgorithmVariant(
                pattern="SM9-(KEM|KEYENCAPSULATION|KEY-ENCAPSULATION)", primitive="kem"
            ),
            AlgorithmVariant(
                pattern="SM9-(ENC|ENCRYPTION|PKE|PUBLICKEY-ENCRYPTION|PUBLIC-KEY-ENCRYPTION)",
                primitive="pke",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SNOW3G",
        standards=(
            (
                "3GPP TS 35.216",
                "https://www.3gpp.org/ftp/Specs/archive/35_series/35.216/35216-i00.zip",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="128-EEA1", primitive="stream-cipher"),
            AlgorithmVariant(pattern="128-EIA1", primitive="mac"),
        ),
    ),
    AlgorithmFamilyDef(
        family="SP800-108",
        standards=(("SP800-108", "https://doi.org/10.6028/NIST.SP.800-108r1-upd1"),),
        variants=(
            AlgorithmVariant(
                pattern="SP800_108_(CounterKDF|FeedbackKDF|DoublePipelineKDF|KMAC)[-{prfFunction}][-{dkmLength}]",
                primitive="kdf",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SP800-56C",
        standards=(("SP800-56C", "https://doi.org/10.6028/NIST.SP.800-56Cr2"),),
        variants=(
            AlgorithmVariant(
                pattern="SP800_56C_OneStep[-{auxFunction}][-{dkmLength}]", primitive="kdf"
            ),
            AlgorithmVariant(
                pattern="SP800_56C_TwoStep_(CounterKDF|FeedbackKDF|DoublePipelineKDF)[-{auxFunction}][-{dkmLength}]",
                primitive="kdf",
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SPAKE2",
        standards=(("RFC9382", "https://doi.org/10.17487/RFC9382"),),
        variants=(
            AlgorithmVariant(
                pattern="SPAKE2[-{group}][-{hashAlgorithm}][-{kdf}][-{mac}]", primitive="key-agree"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SPAKE2PLUS",
        standards=(("RFC9383", "https://doi.org/10.17487/RFC9383"),),
        variants=(
            AlgorithmVariant(
                pattern="SPAKE2+[-{group}][-{hashAlgorithm}][-{kdf}][-{mac}]", primitive="key-agree"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SRP",
        standards=(
            ("RFC2945", "https://doi.org/10.17487/RFC2945"),
            ("RFC5054", "https://doi.org/10.17487/RFC5054"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="SRP-3[-{hashAlgorithm}][-{namedGroup}]", primitive="key-agree"
            ),
            AlgorithmVariant(
                pattern="SRP-6[-{hashAlgorithm}][-{namedGroup}]", primitive="key-agree"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SSH-KDF",
        standards=(("RFC4253", "https://doi.org/10.17487/RFC4253"),),
        variants=(AlgorithmVariant(pattern="SSH-KDF[-{hashAlgorithm}]", primitive="kdf"),),
    ),
    AlgorithmFamilyDef(
        family="Salsa20",
        standards=(
            ("The Salsa20 Family of Stream Ciphers", "https://doi.org/10.1007/978-3-540-68351-3_8"),
        ),
        variants=(
            AlgorithmVariant(pattern="Salsa20", primitive="stream-cipher"),
            AlgorithmVariant(pattern="Salsa20-Poly1305", primitive="ae"),
        ),
    ),
    AlgorithmFamilyDef(
        family="Serpent",
        standards=(("AES Finalist", "https://www.cl.cam.ac.uk/~rja14/serpent.html"),),
        variants=(
            AlgorithmVariant(
                pattern="Serpent-(128|192|256)[-{mode}][-{padding}]", primitive="block-cipher"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="SipHash",
        standards=(("SipHash Spec", "https://doi.org/10.1007/978-3-642-34931-7_28"),),
        variants=(
            AlgorithmVariant(
                pattern="SipHash[-{compressionRounds}-{finalizationRounds}]", primitive="mac"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="Skipjack",
        standards=(
            ("Escrowed Encryption Standard (EES)", "https://doi.org/10.6028/NIST.FIPS.185"),
        ),
        variants=(
            AlgorithmVariant(pattern="Skipjack[-{mode}][-{padding}]", primitive="block-cipher"),
        ),
    ),
    AlgorithmFamilyDef(
        family="TLS-PRF",
        standards=(
            ("RFC2246", "https://doi.org/10.17487/RFC2246"),
            ("RFC5246", "https://doi.org/10.17487/RFC5246"),
            ("RFC7627", "https://doi.org/10.17487/RFC7627"),
            ("RFC8446", "https://doi.org/10.17487/RFC8446"),
        ),
        variants=(
            AlgorithmVariant(pattern="TLS1-PRF[-RFC7627]", primitive="kdf"),
            AlgorithmVariant(pattern="TLS12-PRF[-RFC7627][-{hashAlgorithm}]", primitive="kdf"),
            AlgorithmVariant(pattern="TLS13-PRF[-{hashAlgorithm}]", primitive="kdf"),
        ),
    ),
    AlgorithmFamilyDef(
        family="TUAK",
        standards=(
            (
                "SHA-3 based authentication algorithm (3GPP TS 35.231)",
                "https://www.3gpp.org/ftp/Specs/archive/35_series/35.231/35231-i00.zip",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="TUAK[-MAC]", primitive="mac"),
            AlgorithmVariant(pattern="TUAK[-KDF]", primitive="kdf"),
        ),
    ),
    AlgorithmFamilyDef(
        family="Twofish",
        standards=(
            ("Twofish: A 128-Bit Block Cipher", "https://www.schneier.com/academic/twofish/"),
        ),
        variants=(
            AlgorithmVariant(
                pattern="Twofish-(128|192|256)[-{mode}][-{padding}]", primitive="block-cipher"
            ),
        ),
    ),
    AlgorithmFamilyDef(
        family="UMAC",
        standards=(("RFC4418", "https://doi.org/10.17487/RFC4418"),),
        variants=(AlgorithmVariant(pattern="UMAC[-(32|64|96|128)]", primitive="mac"),),
    ),
    AlgorithmFamilyDef(
        family="Whirlpool",
        standards=(
            ("ISO10118-3", "https://www.iso.org/standard/67116.html"),
            ("NESSIE", "https://www.cosic.esat.kuleuven.be/nessie/"),
        ),
        variants=(AlgorithmVariant(pattern="Whirlpool", primitive="hash"),),
    ),
    AlgorithmFamilyDef(
        family="X3DH",
        standards=(
            ("The X3DH Key Agreement Protocol", "https://signal.org/docs/specifications/x3dh/"),
        ),
        variants=(AlgorithmVariant(pattern="X3DH[-{hashAlgorithm}]", primitive="key-agree"),),
    ),
    AlgorithmFamilyDef(
        family="XMSS",
        standards=(
            ("SP800-208", "https://doi.org/10.6028/NIST.SP.800-208"),
            ("RFC8391", "https://doi.org/10.17487/RFC8391"),
        ),
        variants=(
            AlgorithmVariant(pattern="XMSS-(SHA2|SHAKE)[_{h}][_{nbits}]", primitive="signature"),
            AlgorithmVariant(
                pattern="XMSSMT-(SHA2|SHAKE)[_{h}/{d}][_{nbits}]", primitive="signature"
            ),
            AlgorithmVariant(pattern="WOTSP-(SHA2|SHAKE)[_{nbits}]", primitive="signature"),
        ),
    ),
    AlgorithmFamilyDef(
        family="Yarrow",
        standards=(
            (
                "Yarrow - A secure pseudorandom number generator",
                "https://www.schneier.com/academic/yarrow",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="Yarrow[-{blockCipher}][-{hashAlgorithm}]", primitive="drbg"),
        ),
    ),
    AlgorithmFamilyDef(
        family="ZUC",
        standards=(
            (
                "3GPP TS 35.221",
                "https://www.3gpp.org/ftp/Specs/archive/35_series/35.221/35221-i00.zip",
            ),
        ),
        variants=(
            AlgorithmVariant(pattern="128-EEA3", primitive="stream-cipher"),
            AlgorithmVariant(pattern="128-EIA3", primitive="mac"),
        ),
    ),
    AlgorithmFamilyDef(
        family="bcrypt",
        standards=(
            (
                "A Future-Adaptable Password Scheme",
                "https://www.usenix.org/legacy/events/usenix99/provos/provos.pdf",
            ),
        ),
        variants=(AlgorithmVariant(pattern="bcrypt[-{cost}]", primitive="kdf"),),
    ),
    AlgorithmFamilyDef(
        family="scrypt",
        standards=(("RFC7914", "https://doi.org/10.17487/RFC7914"),),
        variants=(AlgorithmVariant(pattern="scrypt[-{N}][-{r}][-{p}][-{dkLen}]", primitive="kdf"),),
    ),
    AlgorithmFamilyDef(
        family="yescrypt",
        standards=(
            (
                "yescrypt - scalable KDF and password hashing scheme",
                "https://www.openwall.com/yescrypt/",
            ),
        ),
        variants=(
            AlgorithmVariant(
                pattern="[{hashAlgorithm}-]yescrypt[-{N_log2}][-{r}][-{p}][-{t}]", primitive="kdf"
            ),
        ),
    ),
)

TLS_CIPHER_SUITES: tuple[TlsCodePoint, ...] = (
    TlsCodePoint(
        value="0x00,0x00", name="TLS_NULL_WITH_NULL_NULL", recommended=False, reference="[RFC5246]"
    ),
    TlsCodePoint(
        value="0x00,0x01",
        name="TLS_RSA_WITH_NULL_MD5",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x02",
        name="TLS_RSA_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x03",
        name="TLS_RSA_EXPORT_WITH_RC4_40_MD5",
        recommended=False,
        reference="[RFC4346][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x04",
        name="TLS_RSA_WITH_RC4_128_MD5",
        recommended=False,
        reference="[RFC5246][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x05",
        name="TLS_RSA_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC5246][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x06",
        name="TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        recommended=False,
        reference="[RFC4346][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x07",
        name="TLS_RSA_WITH_IDEA_CBC_SHA",
        recommended=False,
        reference="[RFC8996][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x08",
        name="TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
        recommended=False,
        reference="[RFC4346][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x09",
        name="TLS_RSA_WITH_DES_CBC_SHA",
        recommended=False,
        reference="[RFC8996][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x0A",
        name="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x0B",
        name="TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
        recommended=False,
        reference="[RFC4346][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x0C",
        name="TLS_DH_DSS_WITH_DES_CBC_SHA",
        recommended=False,
        reference="[RFC8996][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x0D",
        name="TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x0E",
        name="TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
        recommended=False,
        reference="[RFC4346][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x0F",
        name="TLS_DH_RSA_WITH_DES_CBC_SHA",
        recommended=False,
        reference="[RFC8996][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x10",
        name="TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x11",
        name="TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
        recommended=False,
        reference="[RFC4346][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x12",
        name="TLS_DHE_DSS_WITH_DES_CBC_SHA",
        recommended=False,
        reference="[RFC8996][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x13",
        name="TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x14",
        name="TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
        recommended=False,
        reference="[RFC4346][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x15",
        name="TLS_DHE_RSA_WITH_DES_CBC_SHA",
        recommended=False,
        reference="[RFC8996][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x16",
        name="TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x17",
        name="TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
        recommended=False,
        reference="[RFC4346][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x18",
        name="TLS_DH_anon_WITH_RC4_128_MD5",
        recommended=False,
        reference="[RFC5246][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x19",
        name="TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
        recommended=False,
        reference="[RFC4346][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x1A",
        name="TLS_DH_anon_WITH_DES_CBC_SHA",
        recommended=False,
        reference="[RFC8996][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x1B",
        name="TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x1E",
        name="TLS_KRB5_WITH_DES_CBC_SHA",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x1F",
        name="TLS_KRB5_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC2712]",
    ),
    TlsCodePoint(
        value="0x00,0x20",
        name="TLS_KRB5_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC2712][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x21",
        name="TLS_KRB5_WITH_IDEA_CBC_SHA",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x22",
        name="TLS_KRB5_WITH_DES_CBC_MD5",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x23",
        name="TLS_KRB5_WITH_3DES_EDE_CBC_MD5",
        recommended=False,
        reference="[RFC2712]",
    ),
    TlsCodePoint(
        value="0x00,0x24",
        name="TLS_KRB5_WITH_RC4_128_MD5",
        recommended=False,
        reference="[RFC2712][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x25",
        name="TLS_KRB5_WITH_IDEA_CBC_MD5",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x26",
        name="TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x27",
        name="TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x28",
        name="TLS_KRB5_EXPORT_WITH_RC4_40_SHA",
        recommended=False,
        reference="[RFC2712][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x29",
        name="TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x2A",
        name="TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5",
        recommended=False,
        reference="[RFC2712][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x2B",
        name="TLS_KRB5_EXPORT_WITH_RC4_40_MD5",
        recommended=False,
        reference="[RFC2712][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x2C",
        name="TLS_PSK_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC4785][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x2D",
        name="TLS_DHE_PSK_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC4785][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x2E",
        name="TLS_RSA_PSK_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC4785][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x2F",
        name="TLS_RSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x30",
        name="TLS_DH_DSS_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x31",
        name="TLS_DH_RSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x32",
        name="TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x33",
        name="TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x34",
        name="TLS_DH_anon_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x35",
        name="TLS_RSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x36",
        name="TLS_DH_DSS_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x37",
        name="TLS_DH_RSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x38",
        name="TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x39",
        name="TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x3A",
        name="TLS_DH_anon_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x3B",
        name="TLS_RSA_WITH_NULL_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x3C",
        name="TLS_RSA_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x3D",
        name="TLS_RSA_WITH_AES_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x3E",
        name="TLS_DH_DSS_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x3F",
        name="TLS_DH_RSA_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x40",
        name="TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x41",
        name="TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x42",
        name="TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x43",
        name="TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x44",
        name="TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x45",
        name="TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x46",
        name="TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x67",
        name="TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x68",
        name="TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x69",
        name="TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x6A",
        name="TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x6B",
        name="TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x6C",
        name="TLS_DH_anon_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x6D",
        name="TLS_DH_anon_WITH_AES_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5246][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x6E",
        name="TLS_ASCONAEAD128_ASCONHASH256",
        recommended=False,
        reference="[https://doi.org/10.6028/NIST.SP.800-232]",
    ),
    TlsCodePoint(
        value="0x00,0x6F",
        name="TLS_ASCONAEAD128_SHA256",
        recommended=False,
        reference="[https://doi.org/10.6028/NIST.SP.800-232][RFC9846]",
    ),
    TlsCodePoint(
        value="0x00,0x70",
        name="TLS_AES_128_GCM_ASCONHASH256",
        recommended=False,
        reference="[https://doi.org/10.6028/NIST.SP.800-232][RFC9846]",
    ),
    TlsCodePoint(
        value="0x00,0x71",
        name="TLS_AES_128_CCM_ASCONHASH256",
        recommended=False,
        reference="[https://doi.org/10.6028/NIST.SP.800-232][RFC9846]",
    ),
    TlsCodePoint(
        value="0x00,0x84",
        name="TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x85",
        name="TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x86",
        name="TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x87",
        name="TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x88",
        name="TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x89",
        name="TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x8A",
        name="TLS_PSK_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC4279][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0x8B",
        name="TLS_PSK_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC4279]",
    ),
    TlsCodePoint(
        value="0x00,0x8C",
        name="TLS_PSK_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC4279]",
    ),
    TlsCodePoint(
        value="0x00,0x8D",
        name="TLS_PSK_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC4279]",
    ),
    TlsCodePoint(
        value="0x00,0x8E",
        name="TLS_DHE_PSK_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC4279][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x8F",
        name="TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC4279][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x90",
        name="TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC4279][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x91",
        name="TLS_DHE_PSK_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC4279][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x92",
        name="TLS_RSA_PSK_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC4279][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x93",
        name="TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC4279][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x94",
        name="TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC4279][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x95",
        name="TLS_RSA_PSK_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC4279][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x96",
        name="TLS_RSA_WITH_SEED_CBC_SHA",
        recommended=False,
        reference="[RFC4162][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x97",
        name="TLS_DH_DSS_WITH_SEED_CBC_SHA",
        recommended=False,
        reference="[RFC4162][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x98",
        name="TLS_DH_RSA_WITH_SEED_CBC_SHA",
        recommended=False,
        reference="[RFC4162][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x99",
        name="TLS_DHE_DSS_WITH_SEED_CBC_SHA",
        recommended=False,
        reference="[RFC4162][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x9A",
        name="TLS_DHE_RSA_WITH_SEED_CBC_SHA",
        recommended=False,
        reference="[RFC4162][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x9B",
        name="TLS_DH_anon_WITH_SEED_CBC_SHA",
        recommended=False,
        reference="[RFC4162][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x9C",
        name="TLS_RSA_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x9D",
        name="TLS_RSA_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x9E",
        name="TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0x9F",
        name="TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA0",
        name="TLS_DH_RSA_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA1",
        name="TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA2",
        name="TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA3",
        name="TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA4",
        name="TLS_DH_DSS_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA5",
        name="TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA6",
        name="TLS_DH_anon_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA7",
        name="TLS_DH_anon_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5288][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xA8",
        name="TLS_PSK_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5487]",
    ),
    TlsCodePoint(
        value="0x00,0xA9",
        name="TLS_PSK_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5487]",
    ),
    TlsCodePoint(
        value="0x00,0xAA",
        name="TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xAB",
        name="TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xAC",
        name="TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xAD",
        name="TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xAE",
        name="TLS_PSK_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5487]",
    ),
    TlsCodePoint(
        value="0x00,0xAF",
        name="TLS_PSK_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5487]",
    ),
    TlsCodePoint(
        value="0x00,0xB0",
        name="TLS_PSK_WITH_NULL_SHA256",
        recommended=False,
        reference="[RFC5487][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0xB1",
        name="TLS_PSK_WITH_NULL_SHA384",
        recommended=False,
        reference="[RFC5487][RFC9847]",
    ),
    TlsCodePoint(
        value="0x00,0xB2",
        name="TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xB3",
        name="TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xB4",
        name="TLS_DHE_PSK_WITH_NULL_SHA256",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xB5",
        name="TLS_DHE_PSK_WITH_NULL_SHA384",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xB6",
        name="TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xB7",
        name="TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xB8",
        name="TLS_RSA_PSK_WITH_NULL_SHA256",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xB9",
        name="TLS_RSA_PSK_WITH_NULL_SHA384",
        recommended=False,
        reference="[RFC5487][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xBA",
        name="TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xBB",
        name="TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xBC",
        name="TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xBD",
        name="TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xBE",
        name="TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xBF",
        name="TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xC0",
        name="TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xC1",
        name="TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xC2",
        name="TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xC3",
        name="TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xC4",
        name="TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xC5",
        name="TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
        recommended=False,
        reference="[RFC5932][RFC10015]",
    ),
    TlsCodePoint(
        value="0x00,0xC6", name="TLS_SM4_GCM_SM3", recommended=False, reference="[RFC8998]"
    ),
    TlsCodePoint(
        value="0x00,0xC7", name="TLS_SM4_CCM_SM3", recommended=False, reference="[RFC8998]"
    ),
    TlsCodePoint(
        value="0x00,0xFF",
        name="TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        recommended=False,
        reference="[RFC5746]",
    ),
    TlsCodePoint(
        value="0x13,0x01", name="TLS_AES_128_GCM_SHA256", recommended=True, reference="[RFC9846]"
    ),
    TlsCodePoint(
        value="0x13,0x02", name="TLS_AES_256_GCM_SHA384", recommended=True, reference="[RFC9846]"
    ),
    TlsCodePoint(
        value="0x13,0x03",
        name="TLS_CHACHA20_POLY1305_SHA256",
        recommended=True,
        reference="[RFC9846]",
    ),
    TlsCodePoint(
        value="0x13,0x04", name="TLS_AES_128_CCM_SHA256", recommended=True, reference="[RFC9846]"
    ),
    TlsCodePoint(
        value="0x13,0x05",
        name="TLS_AES_128_CCM_8_SHA256",
        recommended=False,
        reference="[RFC9846][IESG Action 2018-08-16]",
    ),
    TlsCodePoint(
        value="0x13,0x06",
        name="TLS_AEGIS_256_SHA512",
        recommended=False,
        reference="[draft-irtf-cfrg-aegis-aead-08]",
    ),
    TlsCodePoint(
        value="0x13,0x07",
        name="TLS_AEGIS_128L_SHA256",
        recommended=False,
        reference="[draft-irtf-cfrg-aegis-aead-08]",
    ),
    TlsCodePoint(
        value="0x56,0x00", name="TLS_FALLBACK_SCSV", recommended=False, reference="[RFC7507]"
    ),
    TlsCodePoint(
        value="0xC0,0x01",
        name="TLS_ECDH_ECDSA_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x02",
        name="TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC8422][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x03",
        name="TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x04",
        name="TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x05",
        name="TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x06",
        name="TLS_ECDHE_ECDSA_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC8422][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x07",
        name="TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC8422][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x08",
        name="TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC8422]",
    ),
    TlsCodePoint(
        value="0xC0,0x09",
        name="TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC8422]",
    ),
    TlsCodePoint(
        value="0xC0,0x0A",
        name="TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC8422]",
    ),
    TlsCodePoint(
        value="0xC0,0x0B",
        name="TLS_ECDH_RSA_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x0C",
        name="TLS_ECDH_RSA_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC8422][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x0D",
        name="TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x0E",
        name="TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x0F",
        name="TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x10",
        name="TLS_ECDHE_RSA_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC8422][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x11",
        name="TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC8422][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x12",
        name="TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC8422]",
    ),
    TlsCodePoint(
        value="0xC0,0x13",
        name="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC8422]",
    ),
    TlsCodePoint(
        value="0xC0,0x14",
        name="TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC8422]",
    ),
    TlsCodePoint(
        value="0xC0,0x15",
        name="TLS_ECDH_anon_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x16",
        name="TLS_ECDH_anon_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC8422][RFC6347][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x17",
        name="TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x18",
        name="TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x19",
        name="TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC8422][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x1A",
        name="TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x1B",
        name="TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x1C",
        name="TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x1D",
        name="TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x1E",
        name="TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x1F",
        name="TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x20",
        name="TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x21",
        name="TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x22",
        name="TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5054]",
    ),
    TlsCodePoint(
        value="0xC0,0x23",
        name="TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x24",
        name="TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x25",
        name="TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x26",
        name="TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x27",
        name="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x28",
        name="TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x29",
        name="TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x2A",
        name="TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x2B",
        name="TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        recommended=True,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x2C",
        name="TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        recommended=True,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x2D",
        name="TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x2E",
        name="TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x2F",
        name="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        recommended=True,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x30",
        name="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        recommended=True,
        reference="[RFC5289]",
    ),
    TlsCodePoint(
        value="0xC0,0x31",
        name="TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x32",
        name="TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC5289][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x33",
        name="TLS_ECDHE_PSK_WITH_RC4_128_SHA",
        recommended=False,
        reference="[RFC5489][RFC6347][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x34",
        name="TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
        recommended=False,
        reference="[RFC5489]",
    ),
    TlsCodePoint(
        value="0xC0,0x35",
        name="TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
        recommended=False,
        reference="[RFC5489]",
    ),
    TlsCodePoint(
        value="0xC0,0x36",
        name="TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
        recommended=False,
        reference="[RFC5489]",
    ),
    TlsCodePoint(
        value="0xC0,0x37",
        name="TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
        recommended=False,
        reference="[RFC5489]",
    ),
    TlsCodePoint(
        value="0xC0,0x38",
        name="TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
        recommended=False,
        reference="[RFC5489]",
    ),
    TlsCodePoint(
        value="0xC0,0x39",
        name="TLS_ECDHE_PSK_WITH_NULL_SHA",
        recommended=False,
        reference="[RFC5489][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x3A",
        name="TLS_ECDHE_PSK_WITH_NULL_SHA256",
        recommended=False,
        reference="[RFC5489][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x3B",
        name="TLS_ECDHE_PSK_WITH_NULL_SHA384",
        recommended=False,
        reference="[RFC5489][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0x3C",
        name="TLS_RSA_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x3D",
        name="TLS_RSA_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x3E",
        name="TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x3F",
        name="TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x40",
        name="TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x41",
        name="TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x42",
        name="TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x43",
        name="TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x44",
        name="TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x45",
        name="TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x46",
        name="TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x47",
        name="TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x48",
        name="TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x49",
        name="TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x4A",
        name="TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x4B",
        name="TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x4C",
        name="TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x4D",
        name="TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x4E",
        name="TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x4F",
        name="TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x50",
        name="TLS_RSA_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x51",
        name="TLS_RSA_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x52",
        name="TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x53",
        name="TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x54",
        name="TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x55",
        name="TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x56",
        name="TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x57",
        name="TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x58",
        name="TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x59",
        name="TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x5A",
        name="TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x5B",
        name="TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x5C",
        name="TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x5D",
        name="TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x5E",
        name="TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x5F",
        name="TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x60",
        name="TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x61",
        name="TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x62",
        name="TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x63",
        name="TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x64",
        name="TLS_PSK_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x65",
        name="TLS_PSK_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x66",
        name="TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x67",
        name="TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x68",
        name="TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x69",
        name="TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x6A",
        name="TLS_PSK_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x6B",
        name="TLS_PSK_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x6C",
        name="TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x6D",
        name="TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x6E",
        name="TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x6F",
        name="TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6209][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x70",
        name="TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x71",
        name="TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6209]",
    ),
    TlsCodePoint(
        value="0xC0,0x72",
        name="TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x73",
        name="TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x74",
        name="TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x75",
        name="TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x76",
        name="TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x77",
        name="TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x78",
        name="TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x79",
        name="TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x7A",
        name="TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x7B",
        name="TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x7C",
        name="TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x7D",
        name="TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x7E",
        name="TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x7F",
        name="TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x80",
        name="TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x81",
        name="TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x82",
        name="TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x83",
        name="TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x84",
        name="TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x85",
        name="TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x86",
        name="TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x87",
        name="TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x88",
        name="TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x89",
        name="TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x8A",
        name="TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x8B",
        name="TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x8C",
        name="TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x8D",
        name="TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x8E",
        name="TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x8F",
        name="TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x90",
        name="TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x91",
        name="TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x92",
        name="TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x93",
        name="TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x94",
        name="TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x95",
        name="TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x96",
        name="TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x97",
        name="TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x98",
        name="TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x99",
        name="TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x9A",
        name="TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x9B",
        name="TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        recommended=False,
        reference="[RFC6367]",
    ),
    TlsCodePoint(
        value="0xC0,0x9C",
        name="TLS_RSA_WITH_AES_128_CCM",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x9D",
        name="TLS_RSA_WITH_AES_256_CCM",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x9E",
        name="TLS_DHE_RSA_WITH_AES_128_CCM",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0x9F",
        name="TLS_DHE_RSA_WITH_AES_256_CCM",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xA0",
        name="TLS_RSA_WITH_AES_128_CCM_8",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xA1",
        name="TLS_RSA_WITH_AES_256_CCM_8",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xA2",
        name="TLS_DHE_RSA_WITH_AES_128_CCM_8",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xA3",
        name="TLS_DHE_RSA_WITH_AES_256_CCM_8",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xA4", name="TLS_PSK_WITH_AES_128_CCM", recommended=False, reference="[RFC6655]"
    ),
    TlsCodePoint(
        value="0xC0,0xA5", name="TLS_PSK_WITH_AES_256_CCM", recommended=False, reference="[RFC6655]"
    ),
    TlsCodePoint(
        value="0xC0,0xA6",
        name="TLS_DHE_PSK_WITH_AES_128_CCM",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xA7",
        name="TLS_DHE_PSK_WITH_AES_256_CCM",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xA8",
        name="TLS_PSK_WITH_AES_128_CCM_8",
        recommended=False,
        reference="[RFC6655]",
    ),
    TlsCodePoint(
        value="0xC0,0xA9",
        name="TLS_PSK_WITH_AES_256_CCM_8",
        recommended=False,
        reference="[RFC6655]",
    ),
    TlsCodePoint(
        value="0xC0,0xAA",
        name="TLS_PSK_DHE_WITH_AES_128_CCM_8",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xAB",
        name="TLS_PSK_DHE_WITH_AES_256_CCM_8",
        recommended=False,
        reference="[RFC6655][RFC10015]",
    ),
    TlsCodePoint(
        value="0xC0,0xAC",
        name="TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        recommended=False,
        reference="[RFC7251]",
    ),
    TlsCodePoint(
        value="0xC0,0xAD",
        name="TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        recommended=False,
        reference="[RFC7251]",
    ),
    TlsCodePoint(
        value="0xC0,0xAE",
        name="TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        recommended=False,
        reference="[RFC7251]",
    ),
    TlsCodePoint(
        value="0xC0,0xAF",
        name="TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
        recommended=False,
        reference="[RFC7251]",
    ),
    TlsCodePoint(
        value="0xC0,0xB0",
        name="TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
        recommended=False,
        reference="[RFC8492]",
    ),
    TlsCodePoint(
        value="0xC0,0xB1",
        name="TLS_ECCPWD_WITH_AES_256_GCM_SHA384",
        recommended=False,
        reference="[RFC8492]",
    ),
    TlsCodePoint(
        value="0xC0,0xB2",
        name="TLS_ECCPWD_WITH_AES_128_CCM_SHA256",
        recommended=False,
        reference="[RFC8492]",
    ),
    TlsCodePoint(
        value="0xC0,0xB3",
        name="TLS_ECCPWD_WITH_AES_256_CCM_SHA384",
        recommended=False,
        reference="[RFC8492]",
    ),
    TlsCodePoint(
        value="0xC0,0xB4",
        name="TLS_SHA256_SHA256",
        recommended=False,
        reference="[RFC9150][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC0,0xB5",
        name="TLS_SHA384_SHA384",
        recommended=False,
        reference="[RFC9150][RFC9847]",
    ),
    TlsCodePoint(
        value="0xC1,0x00",
        name="TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
        recommended=False,
        reference="[RFC9189]",
    ),
    TlsCodePoint(
        value="0xC1,0x01",
        name="TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
        recommended=False,
        reference="[RFC9189]",
    ),
    TlsCodePoint(
        value="0xC1,0x02",
        name="TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
        recommended=False,
        reference="[RFC9189]",
    ),
    TlsCodePoint(
        value="0xC1,0x03",
        name="TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
        recommended=False,
        reference="[RFC9367]",
    ),
    TlsCodePoint(
        value="0xC1,0x04",
        name="TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
        recommended=False,
        reference="[RFC9367]",
    ),
    TlsCodePoint(
        value="0xC1,0x05",
        name="TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
        recommended=False,
        reference="[RFC9367]",
    ),
    TlsCodePoint(
        value="0xC1,0x06",
        name="TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
        recommended=False,
        reference="[RFC9367]",
    ),
    TlsCodePoint(
        value="0xCC,0xA8",
        name="TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        recommended=True,
        reference="[RFC7905]",
    ),
    TlsCodePoint(
        value="0xCC,0xA9",
        name="TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        recommended=True,
        reference="[RFC7905]",
    ),
    TlsCodePoint(
        value="0xCC,0xAA",
        name="TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        recommended=False,
        reference="[RFC7905][RFC10015]",
    ),
    TlsCodePoint(
        value="0xCC,0xAB",
        name="TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
        recommended=False,
        reference="[RFC7905]",
    ),
    TlsCodePoint(
        value="0xCC,0xAC",
        name="TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        recommended=True,
        reference="[RFC7905]",
    ),
    TlsCodePoint(
        value="0xCC,0xAD",
        name="TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        recommended=False,
        reference="[RFC7905][RFC10015]",
    ),
    TlsCodePoint(
        value="0xCC,0xAE",
        name="TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
        recommended=False,
        reference="[RFC7905][RFC10015]",
    ),
    TlsCodePoint(
        value="0xD0,0x01",
        name="TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256",
        recommended=True,
        reference="[RFC8442]",
    ),
    TlsCodePoint(
        value="0xD0,0x02",
        name="TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
        recommended=True,
        reference="[RFC8442]",
    ),
    TlsCodePoint(
        value="0xD0,0x03",
        name="TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256",
        recommended=False,
        reference="[RFC8442]",
    ),
    TlsCodePoint(
        value="0xD0,0x05",
        name="TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
        recommended=True,
        reference="[RFC8442]",
    ),
)

TLS_SUPPORTED_GROUPS: tuple[TlsCodePoint, ...] = (
    TlsCodePoint(value="1", name="sect163k1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="2", name="sect163r1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="3", name="sect163r2", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="4", name="sect193r1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="5", name="sect193r2", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="6", name="sect233k1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="7", name="sect233r1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="8", name="sect239k1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="9", name="sect283k1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="10", name="sect283r1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="11", name="sect409k1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="12", name="sect409r1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="13", name="sect571k1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="14", name="sect571r1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="15", name="secp160k1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="16", name="secp160r1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="17", name="secp160r2", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="18", name="secp192k1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="19", name="secp192r1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="20", name="secp224k1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="21", name="secp224r1", recommended=False, reference="[RFC8422][RFC9847]"),
    TlsCodePoint(value="22", name="secp256k1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="23", name="secp256r1", recommended=True, reference="[RFC8422]"),
    TlsCodePoint(value="24", name="secp384r1", recommended=True, reference="[RFC8422]"),
    TlsCodePoint(value="25", name="secp521r1", recommended=False, reference="[RFC8422]"),
    TlsCodePoint(value="26", name="brainpoolP256r1", recommended=False, reference="[RFC7027]"),
    TlsCodePoint(value="27", name="brainpoolP384r1", recommended=False, reference="[RFC7027]"),
    TlsCodePoint(value="28", name="brainpoolP512r1", recommended=False, reference="[RFC7027]"),
    TlsCodePoint(value="29", name="x25519", recommended=True, reference="[RFC9846][RFC8422]"),
    TlsCodePoint(value="30", name="x448", recommended=True, reference="[RFC9846][RFC8422]"),
    TlsCodePoint(value="31", name="brainpoolP256r1tls13", recommended=False, reference="[RFC8734]"),
    TlsCodePoint(value="32", name="brainpoolP384r1tls13", recommended=False, reference="[RFC8734]"),
    TlsCodePoint(value="33", name="brainpoolP512r1tls13", recommended=False, reference="[RFC8734]"),
    TlsCodePoint(value="34", name="GC256A", recommended=False, reference="[RFC9189]"),
    TlsCodePoint(value="35", name="GC256B", recommended=False, reference="[RFC9189]"),
    TlsCodePoint(value="36", name="GC256C", recommended=False, reference="[RFC9189]"),
    TlsCodePoint(value="37", name="GC256D", recommended=False, reference="[RFC9189]"),
    TlsCodePoint(value="38", name="GC512A", recommended=False, reference="[RFC9189]"),
    TlsCodePoint(value="39", name="GC512B", recommended=False, reference="[RFC9189]"),
    TlsCodePoint(value="40", name="GC512C", recommended=False, reference="[RFC9189]"),
    TlsCodePoint(value="41", name="curveSM2", recommended=False, reference="[RFC8998]"),
    TlsCodePoint(value="256", name="ffdhe2048", recommended=False, reference="[RFC7919]"),
    TlsCodePoint(value="257", name="ffdhe3072", recommended=False, reference="[RFC7919]"),
    TlsCodePoint(value="258", name="ffdhe4096", recommended=False, reference="[RFC7919]"),
    TlsCodePoint(value="259", name="ffdhe6144", recommended=False, reference="[RFC7919]"),
    TlsCodePoint(value="260", name="ffdhe8192", recommended=False, reference="[RFC7919]"),
    TlsCodePoint(
        value="512",
        name="MLKEM512",
        recommended=False,
        reference="[draft-connolly-tls-mlkem-key-agreement-05]",
    ),
    TlsCodePoint(
        value="513",
        name="MLKEM768",
        recommended=False,
        reference="[draft-connolly-tls-mlkem-key-agreement-05]",
    ),
    TlsCodePoint(
        value="514",
        name="MLKEM1024",
        recommended=False,
        reference="[draft-connolly-tls-mlkem-key-agreement-05]",
    ),
    TlsCodePoint(
        value="4585",
        name="SecP256r1MLKEM512",
        recommended=False,
        reference="[draft-rosomakho-tls-ecdhe-mlkem512-00]",
    ),
    TlsCodePoint(
        value="4586",
        name="MLKEM512X25519",
        recommended=False,
        reference="[draft-rosomakho-tls-ecdhe-mlkem512-00]",
    ),
    TlsCodePoint(value="4587", name="SecP256r1MLKEM768", recommended=False, reference="[RFC10024]"),
    TlsCodePoint(value="4588", name="X25519MLKEM768", recommended=True, reference="[RFC10024]"),
    TlsCodePoint(
        value="4589", name="SecP384r1MLKEM1024", recommended=False, reference="[RFC10024]"
    ),
    TlsCodePoint(
        value="4590",
        name="curveSM2MLKEM768",
        recommended=False,
        reference="[draft-yang-tls-hybrid-sm2-mlkem-03]",
    ),
    TlsCodePoint(
        value="25497",
        name="X25519Kyber768Draft00 (OBSOLETE)",
        recommended=False,
        reference="[draft-tls-westerbaan-xyber768d00-02][RFC10024]",
    ),
    TlsCodePoint(
        value="25498",
        name="SecP256r1Kyber768Draft00 (OBSOLETE)",
        recommended=False,
        reference="[draft-kwiatkowski-tls-ecdhe-kyber-01][RFC10024]",
    ),
    TlsCodePoint(
        value="65281",
        name="arbitrary_explicit_prime_curves",
        recommended=False,
        reference="[RFC8422]",
    ),
    TlsCodePoint(
        value="65282",
        name="arbitrary_explicit_char2_curves",
        recommended=False,
        reference="[RFC8422]",
    ),
)


# An OID may be registered under several names; first registration wins,
# matching OpenSSL's own resolution order.
OID_BY_DOTTED: dict[str, OidEntry] = {}
for _entry in ALL_OIDS:
    OID_BY_DOTTED.setdefault(_entry.oid, _entry)

OID_BY_SHORT_NAME: dict[str, OidEntry] = {
    entry.short_name: entry for entry in ALL_OIDS if entry.short_name
}

ALGORITHM_FAMILIES_BY_NAME: dict[str, AlgorithmFamilyDef] = {
    family.family: family for family in ALGORITHM_FAMILY_DEFS
}

TLS_CIPHER_SUITES_BY_NAME: dict[str, TlsCodePoint] = {
    suite.name: suite for suite in TLS_CIPHER_SUITES
}

TLS_GROUPS_BY_NAME: dict[str, TlsCodePoint] = {group.name: group for group in TLS_SUPPORTED_GROUPS}
