"""Which JVM calls are crypto decision points a rule should read (dossier 0023).

The knowledge base marks a call a decision point when it chooses something; many of those choose
nothing the CBOM schema records -- a permission, an enum lookup, key material whose size is its
data, a TLS connection's host name. `NO_PARAMETER` names them by pattern, each with why, so the
coverage measure lists them as explained and the scan does not report them as unclassified.
"""

from __future__ import annotations

import re

from cbom_binary_scanner._internal.params.jvm_api_generated import JVM_DECISIONS

# (pattern over `owner.member`, JVM internal names) -> why the call carries no parameter.
NO_PARAMETER: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), reason)
    for pattern, reason in (
        (r"\.valueOf$", "an enum constant's lookup by name"),
        (
            r"Permission\.<init>$|/Policy\.|/Identity(Scope)?\.|/Signer\.<init>$|/CodeSigner\.",
            "security policy and identity objects, not cryptography",
        ),
        (
            r"(KeySpec|ECPoint|EdECPoint|EllipticCurve|RSAOtherPrimeInfo|DSAParameterSpec)\.<init>$",
            "key material or explicit domain values: their size is run-time data",
        ),
        (r"/Security\.|/Provider\$Service\.", "provider registration"),
        (
            r"/(KeyManagerFactory|TrustManagerFactory|SSLContext|Mac|KeyAgreement|AlgorithmParameters"
            r"|CertPathChecker|PKIXCertPathChecker|PKIXRevocationChecker|ExemptionMechanism"
            r"|TransformService|KeyPairGeneratorSpi)\.init$",
            "takes a key, key store, trust material or encoded parameters: read where made",
        ),
        (
            r"/HttpsURLConnection\.|\.setUseClientMode$|/SNIHostName\.|ProtocolSelector$"
            r"|setApplicationProtocols$|setEndpointIdentificationAlgorithm$"
            r"|setUseCipherSuitesOrder$|setAlgorithmConstraints$|setSignatureSchemes$"
            r"|/SSLParameters\.<init>$|\.getDefault$|/SSLSessionBindingEvent\.|/SSLPermission\.",
            "TLS connection setup, not a cryptographic parameter",
        ),
        (
            r"/(KeyStore\$\w+|KeyRep|PKCS12Attribute|SignedObject|EncryptedPrivateKeyInfo"
            r"|KEM\$Encapsulated|KeyPair|TrustAnchor|PKIX\w*Result|LDAPCertStoreParameters"
            r"|CertStoreSpi|KeyGeneratorSpi|CertPathTrustManagerParameters|NullCipher"
            r"|WrappedKeyEntry)\.",
            "a container of keys, certificates or results",
        ),
        (
            r"\.verify$|\.getKeySpec$|\.getMaxAllowedParameterSpec$|\.setSigProvider$"
            r"|\.setSubjectPublicKeyAlgID$|/KEM\.new(En|De)capsulator$|setMessageDigest$",
            "uses a key, a certificate or an object made elsewhere: read where it was made",
        ),
        (r"/SecureRandom\.getInstanceStrong$", "the platform's strongest RNG: no argument"),
        (r"/CertificateFactory\.getInstance$", "a certificate format (X.509), not an algorithm"),
        (r"setRandomizedEncryptionRequired$", "a key-use policy flag"),
        (r"/RC5ParameterSpec\.<init>$", "RC5's rounds and word size: no field in the schema"),
        (r"/PSource\$PSpecified\.<init>$", "the OAEP label's bytes, not a parameter choice"),
        (r"/TransformService\.getInstance$", "an XML transform (canonicalization), not crypto"),
        (
            r"^javax/xml/crypto/(dsig/XMLSignatureFactory\.(getInstance|newCanonicalizationMethod"
            r"|newManifest|newReference|newSignatureProperties|newSignatureProperty|newSignedInfo"
            r"|newTransform|newXMLObject|newXMLSignature)$|dsig/keyinfo/|dsig/dom/"
            r"|dsig/spec/(ExcC14N|XPath|XSLT|RSAPSS)|OctetStreamData|KeySelector)",
            "XML-DSig document structure: the algorithms are its SignatureMethod / DigestMethod",
        ),
    )
)


def no_parameter(name: str) -> str | None:
    """Why `owner.member` carries no parameter, or None."""
    return next((reason for pattern, reason in NO_PARAMETER if pattern.search(name)), None)


def is_jvm_crypto_api(name: str) -> bool:
    """A decision point a rule should read: one no rule reads is reported as unclassified."""
    return name in JVM_DECISIONS and no_parameter(name) is None
