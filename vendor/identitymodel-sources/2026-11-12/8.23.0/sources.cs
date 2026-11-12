==== src/Microsoft.IdentityModel.Tokens/EncryptingCredentials.cs ====
﻿// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Logging;

namespace Microsoft.IdentityModel.Tokens
{
    /// <summary>
    /// A class for properties that are used for token encryption.
    /// </summary>
    public class EncryptingCredentials
    {
        private string _alg;
        private string _enc;
        private SecurityKey _key;

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptingCredentials"/> class.
        /// </summary>
        /// <param name="certificate">The <see cref="X509Certificate2"/> used to encrypt data.</param>
        /// <param name="alg">A key wrap algorithm to use when encrypting a session key.</param>
        /// <param name="enc">The encryption algorithm to be used.</param>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="certificate"/> is null.</exception>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="alg"/> is null or empty.</exception>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="enc"/> is null or empty.</exception>
        protected EncryptingCredentials(X509Certificate2 certificate, string alg, string enc)
        {
            if (certificate == null)
                throw LogHelper.LogArgumentNullException(nameof(certificate));

            Key = new X509SecurityKey(certificate);
            Alg = alg;
            Enc = enc;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptingCredentials"/> class.
        /// </summary>
        /// <param name="key">The <see cref="SecurityKey"/> to use for encryption.</param>
        /// <param name="alg">A key wrap algorithm to use when encrypting a session key.</param>
        /// <param name="enc">The encryption algorithm to be used.</param>
        /// <exception cref="ArgumentNullException">if <paramref name="key"/> is null.</exception>
        /// <exception cref="ArgumentNullException">if <paramref name="alg"/> is null or empty.</exception>
        /// <exception cref="ArgumentNullException">if <paramref name="enc"/> is null or empty.</exception>
        public EncryptingCredentials(SecurityKey key, string alg, string enc)
        {
            Key = key;
            Alg = alg;
            Enc = enc;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptingCredentials"/> class.
        /// </summary>
        /// <remarks>
        /// Used in scenarios when a key represents a 'shared' symmetric key.
        /// For example, SAML 2.0 Assertion will be encrypted using a provided symmetric key
        /// which won't be serialized to a SAML token.
        /// </remarks>
        /// <param name="key">The <see cref="SymmetricSecurityKey"/> to use for encryption.</param>
        /// <param name="enc">The encryption algorithm to be used.</param>
        /// <exception cref="ArgumentException">Thrown if <paramref name="key"/> is not a <see cref="SymmetricSecurityKey"/>.</exception>
        /// <exception cref="ArgumentNullException">Thrown if <paramref name="enc"/> is null or empty.</exception>
        public EncryptingCredentials(SymmetricSecurityKey key, string enc)
            : this(key, SecurityAlgorithms.None, enc)
        {
        }

        /// <summary>
        /// Gets the key wrap algorithm used for session key encryption.
        /// </summary>
        public string Alg
        {
            get => _alg;
            private set => _alg = string.IsNullOrEmpty(value) ? throw LogHelper.LogArgumentNullException("alg") : value;
        }

        /// <summary>
        /// Gets the data encryption algorithm.
        /// </summary>
        public string Enc
        {
            get => _enc;
            private set => _enc = string.IsNullOrEmpty(value) ? throw LogHelper.LogArgumentNullException("enc") : value;
        }

        /// <summary>
        /// Gets or sets the public key used in Key Agreement Algorithms.
        /// </summary>
        public SecurityKey KeyExchangePublicKey { get; set; }

        /// <summary>
        /// Users can override the default <see cref="CryptoProviderFactory"/> with this property. This factory will be used for creating encryption providers.
        /// </summary>
        public CryptoProviderFactory CryptoProviderFactory { get; set; }

        /// <summary>
        /// Gets or sets a bool that controls if the encrypted token creation will set default 'cty' if not specified.
        /// </summary>
        /// <remarks>
        /// Applies to only JWT tokens.
        /// </remarks>
        public bool SetDefaultCtyClaim { get; set; } = true;

        /// <summary>
        /// Gets the <see cref="SecurityKey"/> used for encryption.
        /// </summary>
        public SecurityKey Key
        {
            get => _key;
            private set => _key = value ?? throw LogHelper.LogArgumentNullException("key");
        }
    }
}
==== src/Microsoft.IdentityModel.Tokens/SecurityAlgorithms.cs ====
// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

namespace Microsoft.IdentityModel.Tokens
{
    /// <summary>
    /// Constants for Security Algorithm.
    /// </summary>
    public static class SecurityAlgorithms
    {
#pragma warning disable 1591
        // See: https://www.w3.org/TR/xmlenc-core1/#sec-AES
        public const string Aes128Encryption = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
        public const string Aes192Encryption = "http://www.w3.org/2001/04/xmlenc#aes192-cbc";
        public const string Aes256Encryption = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
        public const string DesEncryption = "http://www.w3.org/2001/04/xmlenc#des-cbc";

        // See: https://www.w3.org/TR/xmlenc-core1/#sec-kw-aes
        public const string Aes128KeyWrap = "http://www.w3.org/2001/04/xmlenc#kw-aes128";
        public const string Aes192KeyWrap = "http://www.w3.org/2001/04/xmlenc#kw-aes192";
        public const string Aes256KeyWrap = "http://www.w3.org/2001/04/xmlenc#kw-aes256";
        public const string RsaV15KeyWrap = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
        public const string Ripemd160Digest = "http://www.w3.org/2001/04/xmlenc#ripemd160";

        // See: https://www.w3.org/TR/xmlenc-core1/#sec-RSA-OAEP
        public const string RsaOaepKeyWrap = "http://www.w3.org/2001/04/xmlenc#rsa-oaep";

        // See: https://datatracker.ietf.org/doc/html/rfc7518#section-4.1
        public const string Aes128KW = "A128KW";
        public const string Aes192KW = "A192KW";
        public const string Aes256KW = "A256KW";
        public const string RsaPKCS1 = "RSA1_5";
        public const string RsaOAEP = "RSA-OAEP";

        // See: https://www.w3.org/TR/xmlenc-core1/#sec-Exclusive-Canonicalization
        public const string ExclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
        public const string ExclusiveC14nWithComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

        // See: https://www.w3.org/TR/xmldsig-core1/#sec-EnvelopedSignature
        public const string EnvelopedSignature = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

        // See http://www.w3.org/TR/2002/REC-xmlenc-core-20021210/#sec-SHA256
        // and https://datatracker.ietf.org/doc/html/rfc6931#section-2.1.3
        public const string Sha256Digest = "http://www.w3.org/2001/04/xmlenc#sha256";
        public const string Sha384Digest = "http://www.w3.org/2001/04/xmldsig-more#sha384";
        public const string Sha512Digest = "http://www.w3.org/2001/04/xmlenc#sha512";

        // See: https://datatracker.ietf.org/doc/html/rfc7518#appendix-A
        public const string Sha256 = "SHA256";
        public const string Sha384 = "SHA384";
        public const string Sha512 = "SHA512";

        // See: https://datatracker.ietf.org/doc/html/rfc6931#section-2.3.6
        public const string EcdsaSha256Signature = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
        public const string EcdsaSha384Signature = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
        public const string EcdsaSha512Signature = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";

        // See: https://datatracker.ietf.org/doc/html/rfc6931#section-2.2.2
        public const string HmacSha256Signature = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
        public const string HmacSha384Signature = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384";
        public const string HmacSha512Signature = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512";

        // See: https://datatracker.ietf.org/doc/html/rfc6931#section-2.3.2
        public const string RsaSha256Signature = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        public const string RsaSha384Signature = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
        public const string RsaSha512Signature = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

        // See: https://datatracker.ietf.org/doc/html/rfc6931#section-2.3.10
        public const string RsaSsaPssSha256Signature = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
        public const string RsaSsaPssSha384Signature = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
        public const string RsaSsaPssSha512Signature = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1";

        // See: https://datatracker.ietf.org/doc/html/rfc7518#section-3
        public const string EcdsaSha256 = "ES256";
        public const string EcdsaSha384 = "ES384";
        public const string EcdsaSha512 = "ES512";
        public const string HmacSha256 = "HS256";
        public const string HmacSha384 = "HS384";
        public const string HmacSha512 = "HS512";
        public const string None = "none";
        public const string RsaSha256 = "RS256";
        public const string RsaSha384 = "RS384";
        public const string RsaSha512 = "RS512";
        public const string RsaSsaPssSha256 = "PS256";
        public const string RsaSsaPssSha384 = "PS384";
        public const string RsaSsaPssSha512 = "PS512";

        // See: https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/ (RFC 9964 pending)
        public const string MlDsa44 = "ML-DSA-44";
        public const string MlDsa65 = "ML-DSA-65";
        public const string MlDsa87 = "ML-DSA-87";

        // Composite ML-DSA algorithm strings (JOSE: draft-ietf-jose-pq-composite-sigs).
        // Kept internal — the spec is pre-RFC and the BCL type is [Experimental].
        // See: https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
        internal const string MlDsa44WithECDsaP256 = "ML-DSA-44-ES256";
        internal const string MlDsa65WithECDsaP256 = "ML-DSA-65-ES256";
        internal const string MlDsa87WithECDsaP384 = "ML-DSA-87-ES384";

        // See: https://datatracker.ietf.org/doc/html/rfc7518#section-5.1
        public const string Aes128CbcHmacSha256 = "A128CBC-HS256";
        public const string Aes192CbcHmacSha384 = "A192CBC-HS384";
        public const string Aes256CbcHmacSha512 = "A256CBC-HS512";
        public const string Aes128Gcm = "A128GCM";
        public const string Aes192Gcm = "A192GCM";
        public const string Aes256Gcm = "A256GCM";

        internal const string DefaultAsymmetricKeyWrapAlgorithm = RsaOaepKeyWrap;
        internal const string DefaultSymmetricEncryptionAlgorithm = Aes128CbcHmacSha256;

        // See: https://datatracker.ietf.org/doc/html/rfc7518#section-4.6
        public const string EcdhEsA128kw = "ECDH-ES+A128KW";
        public const string EcdhEsA192kw = "ECDH-ES+A192KW";
        public const string EcdhEsA256kw = "ECDH-ES+A256KW";

        // See: https://datatracker.ietf.org/doc/html/rfc7518#section-4.6
        public const string EcdhEs = "ECDH-ES";
#pragma warning restore 1591
    }
}
==== src/Microsoft.IdentityModel.Tokens/SigningCredentials.cs ====
// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Logging;

namespace Microsoft.IdentityModel.Tokens
{
    /// <summary>
    /// Defines the <see cref="SecurityKey"/>, algorithm and digest for digital signatures.
    /// </summary>
    public class SigningCredentials
    {
        private string _algorithm;
        private string _digest;
        private SecurityKey _key;

        /// <summary>
        /// Initializes a new instance of the <see cref="SigningCredentials"/> class.
        /// </summary>
        /// <param name="certificate"><see cref="X509Certificate2"/> that will be used for signing.</param>
        /// <remarks>Algorithm will be set to <see cref="SecurityAlgorithms.RsaSha256"/>.
        /// the 'digest method' if needed may be implied from the algorithm. For example <see cref="SecurityAlgorithms.RsaSha256"/> implies Sha256.</remarks>
        /// <exception cref="ArgumentNullException">if 'key' is null.</exception>
        /// <exception cref="ArgumentNullException">if 'algorithm' is null or empty.</exception>
        protected SigningCredentials(X509Certificate2 certificate)
        {
            if (certificate == null)
                throw LogHelper.LogArgumentNullException(nameof(certificate));

            Key = new X509SecurityKey(certificate);
            Algorithm = SecurityAlgorithms.RsaSha256;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SigningCredentials"/> class.
        /// </summary>
        /// <param name="certificate"><see cref="X509Certificate2"/> that will be used for signing.</param>
        /// <param name="algorithm">The signature algorithm to be used.</param>
        /// <remarks>the 'digest method' if needed may be implied from the algorithm. For example <see cref="SecurityAlgorithms.RsaSha256"/> implies Sha256.</remarks>
        /// <exception cref="ArgumentNullException">if 'certificate' is null.</exception>
        /// <exception cref="ArgumentNullException">if 'algorithm' is null or empty.</exception>
        protected SigningCredentials(X509Certificate2 certificate, string algorithm)
        {
            if (certificate == null)
                throw LogHelper.LogArgumentNullException(nameof(certificate));

            Key = new X509SecurityKey(certificate);
            Algorithm = algorithm;
        }


        /// <summary>
        /// Initializes a new instance of the <see cref="SigningCredentials"/> class.
        /// </summary>
        /// <param name="key"><see cref="SecurityKey"/>.</param>
        /// <param name="algorithm">The signature algorithm to be used.</param>
        /// <remarks>the 'digest method' if needed may be implied from the algorithm. For example <see cref="SecurityAlgorithms.HmacSha256Signature"/> implies Sha256.</remarks>
        /// <exception cref="ArgumentNullException">if 'key' is null.</exception>
        /// <exception cref="ArgumentNullException">if 'algorithm' is null or empty.</exception>
        public SigningCredentials(SecurityKey key, string algorithm)
        {
            Key = key;
            Algorithm = algorithm;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SigningCredentials"/> class.
        /// </summary>
        /// <param name="key"><see cref="SecurityKey"/>.</param>
        /// <param name="algorithm">The signature algorithm to be used.</param>
        /// <param name="digest">The digest algorithm to be used.</param>
        /// <exception cref="ArgumentNullException">if 'key' is null.</exception>
        /// <exception cref="ArgumentNullException">if 'algorithm' is null or empty.</exception>
        /// <exception cref="ArgumentNullException">if 'digest' is null or empty.</exception>
        public SigningCredentials(SecurityKey key, string algorithm, string digest)
        {
            Key = key;
            Algorithm = algorithm;
            Digest = digest;
        }

        /// <summary>
        /// Gets the signature algorithm.
        /// </summary>
        /// <exception cref="ArgumentNullException">if 'value' is null or empty.</exception>
        public string Algorithm
        {
            get => _algorithm;
            private set => _algorithm = string.IsNullOrEmpty(value) ? throw LogHelper.LogArgumentNullException("algorithm") : value;
        }

        /// <summary>
        /// Gets the digest algorithm.
        /// </summary>
        public string Digest
        {
            get => _digest;
            private set => _digest = string.IsNullOrEmpty(value) ? throw LogHelper.LogArgumentNullException("digest") : value;
        }

        /// <summary>
        /// Users can override the default <see cref="CryptoProviderFactory"/> with this property. This factory will be used for creating signature providers.
        /// </summary>
        /// <remarks>This will have precedence over <see cref="SecurityKey.CryptoProviderFactory"/></remarks>
        public CryptoProviderFactory CryptoProviderFactory { get; set; }

        /// <summary>
        /// Gets the <see cref="SecurityKey"/> used for signature creation or validation.
        /// </summary>
        public SecurityKey Key
        {
            get => _key;
            private set => _key = value ?? throw LogHelper.LogArgumentNullException("key");
        }

        /// <summary>
        /// Gets the key id associated with <see cref="SecurityKey"/>.
        /// </summary>
        public string Kid
        {
            get => Key.KeyId;
        }
    }
}
