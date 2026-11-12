==== src/Sodium.Core/CryptoHash.cs ====
using System.Text;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Provides hashing via selected primitive.</summary>
    public static class CryptoHash
    {
        private const int SHA512_BYTES = crypto_hash_sha512_BYTES;
        private const int SHA256_BYTES = crypto_hash_sha256_BYTES;

        /// <summary>Hashes a string using the default algorithm (This is what you want to use)</summary>
        /// <param name="message">The message.</param>
        /// <returns>Hex-encoded hash.</returns>
        public static byte[] Hash(string message)
        {
            return Hash(Encoding.UTF8.GetBytes(message));
        }

        /// <summary>Hashes a byte array using the default algorithm (This is what you want to use)</summary>
        /// <param name="message">The message.</param>
        /// <returns></returns>
        public static byte[] Hash(byte[] message)
        {
            var buffer = new byte[SHA512_BYTES];

            SodiumCore.Initialize();
            crypto_hash_sha512(buffer, message, (ulong)message.Length);

            return buffer;
        }

        /// <summary>Hashes a string using the SHA512 algorithm</summary>
        /// <param name="message">The message.</param>
        /// <returns>Hex-encoded hash.</returns>
        public static byte[] Sha512(string message)
        {
            return Sha512(Encoding.UTF8.GetBytes(message));
        }

        /// <summary>Hashes a byte array using the SHA512 algorithm</summary>
        /// <param name="message">The message.</param>
        /// <returns></returns>
        public static byte[] Sha512(byte[] message)
        {
            var buffer = new byte[SHA512_BYTES];

            SodiumCore.Initialize();
            crypto_hash_sha512(buffer, message, (ulong)message.Length);

            return buffer;
        }

        /// <summary>Hashes a string using the SHA256 algorithm</summary>
        /// <param name="message">The message.</param>
        /// <returns>Hex-encoded hash.</returns>
        public static byte[] Sha256(string message)
        {
            return Sha256(Encoding.UTF8.GetBytes(message));
        }

        /// <summary>Hashes a byte array using the SHA256 algorithm</summary>
        /// <param name="message">The message.</param>
        /// <returns></returns>
        public static byte[] Sha256(byte[] message)
        {
            var buffer = new byte[SHA256_BYTES];

            SodiumCore.Initialize();
            crypto_hash_sha256(buffer, message, (ulong)message.Length);

            return buffer;
        }
    }
}
==== src/Sodium.Core/DetachedBox.cs ====
using System;

namespace Sodium
{
    /// <summary>A ciphertext / mac pair.</summary>
    public class DetachedBox
    {
        private readonly byte[] _cipherText;
        private readonly byte[] _mac;

        /// <summary>Initializes a new instance of the <see cref="DetachedBox"/> class.</summary>
        [Obsolete("Use DetachedBox(byte[], byte[]) instead", error: true)]
        public DetachedBox()
        {
            throw new NotSupportedException();
        }

        /// <summary>Initializes a new instance of the <see cref="DetachedBox"/> class.</summary>
        /// <param name="cipherText">The cipher.</param>
        /// <param name="mac">The 16 byte mac.</param>
        public DetachedBox(byte[] cipherText, byte[] mac)
        {
            _cipherText = cipherText ?? throw new ArgumentNullException(nameof(cipherText));
            _mac = mac ?? throw new ArgumentNullException(nameof(mac));
        }

        /// <summary>Gets or sets the Cipher.</summary>
        public byte[] CipherText
        {
            get => (byte[])_cipherText.Clone();

            [Obsolete("Create a new instance of DetachedBox instead", error: true)]
            set => throw new NotSupportedException();
        }

        /// <summary>Gets or sets the MAC.</summary>
        public byte[] Mac
        {
            get => (byte[])_mac.Clone();

            [Obsolete("Create a new instance of DetachedBox instead", error: true)]
            set => throw new NotSupportedException();
        }
    }
}
==== src/Sodium.Core/Exceptions/AdditionalDataOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class AdditionalDataOutOfRangeException : ArgumentOutOfRangeException
    {
        public AdditionalDataOutOfRangeException()
        {
        }

        public AdditionalDataOutOfRangeException(string message)
          : base(message)
        {
        }

        public AdditionalDataOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public AdditionalDataOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/BytesOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class BytesOutOfRangeException : ArgumentOutOfRangeException
    {
        public BytesOutOfRangeException()
        {
        }

        public BytesOutOfRangeException(string message)
          : base(message)
        {
        }

        public BytesOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public BytesOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/InvalidPasswordStringException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class InvalidPasswordStringException : Exception
    {
        public InvalidPasswordStringException()
        {
        }

        public InvalidPasswordStringException(string message)
          : base(message)
        {
        }

        public InvalidPasswordStringException(string message, Exception inner)
          : base(message, inner)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/KeyOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class KeyOutOfRangeException : ArgumentOutOfRangeException
    {
        public KeyOutOfRangeException()
        {
        }

        public KeyOutOfRangeException(string message)
          : base(message)
        {
        }

        public KeyOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public KeyOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/MacOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class MacOutOfRangeException : ArgumentOutOfRangeException
    {
        public MacOutOfRangeException()
        {
        }

        public MacOutOfRangeException(string message)
          : base(message)
        {
        }

        public MacOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public MacOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/NonceOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class NonceOutOfRangeException : ArgumentOutOfRangeException
    {
        public NonceOutOfRangeException()
        {
        }

        public NonceOutOfRangeException(string message)
          : base(message)
        {
        }

        public NonceOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public NonceOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/PersonalOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class PersonalOutOfRangeException : ArgumentOutOfRangeException
    {
        public PersonalOutOfRangeException()
        {
        }

        public PersonalOutOfRangeException(string message)
          : base(message)
        {
        }

        public PersonalOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public PersonalOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/SaltOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class SaltOutOfRangeException : ArgumentOutOfRangeException
    {
        public SaltOutOfRangeException()
        {
        }

        public SaltOutOfRangeException(string message)
          : base(message)
        {
        }

        public SaltOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public SaltOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/SeedOutOfRangeException.cs ====
using System;

namespace Sodium.Exceptions
{
    public class SeedOutOfRangeException : ArgumentOutOfRangeException
    {
        public SeedOutOfRangeException()
        {
        }

        public SeedOutOfRangeException(string message)
          : base(message)
        {
        }

        public SeedOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public SeedOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/Exceptions/SignatureOutOfRangeException .cs ====
using System;

namespace Sodium.Exceptions
{
    public class SignatureOutOfRangeException : ArgumentOutOfRangeException
    {
        public SignatureOutOfRangeException()
        {
        }

        public SignatureOutOfRangeException(string message)
          : base(message)
        {
        }

        public SignatureOutOfRangeException(string message, Exception inner)
          : base(message, inner)
        {
        }

        public SignatureOutOfRangeException(string paramName, object actualValue, string message)
          : base(paramName, actualValue, message)
        {
        }
    }
}
==== src/Sodium.Core/GenericHash.cs ====
using System;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>
    /// Multipurpose hash function.
    /// </summary>
    public static partial class GenericHash
    {
        private const int BYTES_MIN = crypto_generichash_blake2b_BYTES_MIN;
        private const int BYTES_MAX = crypto_generichash_blake2b_BYTES_MAX;
        private const int KEY_BYTES_MIN = crypto_generichash_blake2b_KEYBYTES_MIN;
        private const int KEY_BYTES_MAX = crypto_generichash_blake2b_KEYBYTES_MAX;
        private const int SALT_BYTES = crypto_generichash_blake2b_SALTBYTES;
        private const int PERSONAL_BYTES = crypto_generichash_blake2b_PERSONALBYTES;

        /// <summary>Generates a random 64 byte key.</summary>
        /// <returns>Returns a byte array with 64 random bytes</returns>
        public static byte[] GenerateKey()
        {
            return SodiumCore.GetRandomBytes(KEY_BYTES_MAX);
        }

        /// <summary>Hashes a message, with an optional key, using the BLAKE2b primitive.</summary>
        /// <param name="message">The message to be hashed.</param>
        /// <param name="key">The key; may be null, otherwise between 16 and 64 bytes.</param>
        /// <param name="bytes">The size (in bytes) of the desired result.</param>
        /// <returns>Returns a byte array.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="BytesOutOfRangeException"></exception>
        public static byte[] Hash(string message, string? key, int bytes)
        {
            return Hash(message, key != null ? Encoding.UTF8.GetBytes(key) : null, bytes);
        }

        /// <summary>Hashes a message, with an optional key, using the BLAKE2b primitive.</summary>
        /// <param name="message">The message to be hashed.</param>
        /// <param name="key">The key; may be null, otherwise between 16 and 64 bytes.</param>
        /// <param name="bytes">The size (in bytes) of the desired result.</param>
        /// <returns>Returns a byte array.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="BytesOutOfRangeException"></exception>
        public static byte[] Hash(string message, byte[]? key, int bytes)
        {
            return Hash(Encoding.UTF8.GetBytes(message), key, bytes);
        }

        /// <summary>Hashes a message, with an optional key, using the BLAKE2b primitive.</summary>
        /// <param name="message">The message to be hashed.</param>
        /// <param name="key">The key; may be null, otherwise between 16 and 64 bytes.</param>
        /// <param name="bytes">The size (in bytes) of the desired result.</param>
        /// <returns>Returns a byte array.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="BytesOutOfRangeException"></exception>
        public static byte[] Hash(byte[] message, byte[]? key, int bytes)
        {
            if (key == null)
                key = Array.Empty<byte>();
            else if (key.Length > KEY_BYTES_MAX || key.Length < KEY_BYTES_MIN)
                throw new KeyOutOfRangeException(nameof(key), key.Length, $"key must be between {KEY_BYTES_MIN} and {KEY_BYTES_MAX} bytes in length.");
            if (bytes > BYTES_MAX || bytes < BYTES_MIN)
                throw new BytesOutOfRangeException(nameof(bytes), bytes, $"bytes must be between {BYTES_MIN} and {BYTES_MAX} bytes in length.");

            var buffer = new byte[bytes];

            SodiumCore.Initialize();
            crypto_generichash_blake2b(buffer, (nuint)buffer.Length, message, (nuint)message.Length, key, (nuint)key.Length);

            return buffer;
        }

        /// <summary>Generates a hash based on a key, salt and personal strings</summary>
        /// <returns><c>byte</c> hashed message</returns>
        /// <param name="message">Message.</param>
        /// <param name="key">Key.</param>
        /// <param name="salt">Salt.</param>
        /// <param name="personal">Personal.</param>
        /// <param name="bytes">The size (in bytes) of the desired result.</param>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="PersonalOutOfRangeException"></exception>
        public static byte[] HashSaltPersonal(string message, string? key, string salt, string personal, int bytes = 64)
        {
            return HashSaltPersonal(Encoding.UTF8.GetBytes(message), key != null ? Encoding.UTF8.GetBytes(key) : null, Encoding.UTF8.GetBytes(salt), Encoding.UTF8.GetBytes(personal), bytes);
        }

        /// <summary>Generates a hash based on a key, salt and personal bytes</summary>
        /// <returns><c>byte</c> hashed message</returns>
        /// <param name="message">Message.</param>
        /// <param name="key">Key.</param>
        /// <param name="salt">Salt.</param>
        /// <param name="personal">Personal string.</param>
        /// <param name="bytes">The size (in bytes) of the desired result.</param>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="PersonalOutOfRangeException"></exception>
        public static byte[] HashSaltPersonal(byte[] message, byte[]? key, byte[] salt, byte[] personal, int bytes = 64)
        {
            if (message == null)
                throw new ArgumentNullException(nameof(message), "Message cannot be null");
            if (salt == null)
                throw new ArgumentNullException(nameof(salt), "Salt cannot be null");
            if (personal == null)
                throw new ArgumentNullException(nameof(personal), "Personal string cannot be null");
            if (key == null)
                key = Array.Empty<byte>();
            else if (key.Length > KEY_BYTES_MAX || key.Length < KEY_BYTES_MIN)
                throw new KeyOutOfRangeException(nameof(key), key.Length, $"key must be between {KEY_BYTES_MIN} and {KEY_BYTES_MAX} bytes in length.");
            if (salt.Length != SALT_BYTES)
                throw new SaltOutOfRangeException(nameof(salt), salt.Length, $"Salt must be {SALT_BYTES} bytes in length.");
            if (personal.Length != PERSONAL_BYTES)
                throw new PersonalOutOfRangeException(nameof(personal), personal.Length, $"Personal bytes must be {PERSONAL_BYTES} bytes in length.");
            if (bytes > BYTES_MAX || bytes < BYTES_MIN)
                throw new BytesOutOfRangeException(nameof(bytes), bytes, $"bytes must be between {BYTES_MIN} and {BYTES_MAX} bytes in length.");

            var buffer = new byte[bytes];

            SodiumCore.Initialize();
            crypto_generichash_blake2b_salt_personal(buffer, (nuint)buffer.Length, message, (nuint)message.Length, key, (nuint)key.Length, salt, personal);

            return buffer;
        }
    }
}
==== src/Sodium.Core/GenericHashAlgorithm.cs ====
using System;
using System.Security.Cryptography;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    public static partial class GenericHash
    {
        /// <summary>
        /// Blake2b implementation of HashAlgorithm suitable for hashing streams.
        /// </summary>
        public class GenericHashAlgorithm : HashAlgorithm
        {
            private crypto_generichash_blake2b_state hashState;
            private readonly byte[] key;
            private readonly int bytes;

            /// <summary>
            /// Initializes the hashing algorithm.
            /// </summary>
            /// <param name="key">The key; may be null, otherwise between 16 and 64 bytes.</param>
            /// <param name="bytes">The size (in bytes) of the desired result.</param>
            /// <exception cref="KeyOutOfRangeException"></exception>
            /// <exception cref="BytesOutOfRangeException"></exception>
            public GenericHashAlgorithm(string? key, int bytes) : this(key != null ? Encoding.UTF8.GetBytes(key) : null, bytes) { }

            /// <summary>
            /// Initializes the hashing algorithm.
            /// </summary>
            /// <param name="key">The key; may be null, otherwise between 16 and 64 bytes.</param>
            /// <param name="bytes">The size (in bytes) of the desired result.</param>
            /// <exception cref="KeyOutOfRangeException"></exception>
            /// <exception cref="BytesOutOfRangeException"></exception>
            public GenericHashAlgorithm(byte[]? key, int bytes)
            {
                if (key == null)
                    key = Array.Empty<byte>();
                else if (key.Length > KEY_BYTES_MAX || key.Length < KEY_BYTES_MIN)
                    throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be between {KEY_BYTES_MIN} and {KEY_BYTES_MAX} bytes in length.");
                if (bytes > BYTES_MAX || bytes < BYTES_MIN)
                    throw new BytesOutOfRangeException(nameof(bytes), bytes, $"bytes must be between {BYTES_MIN} and {BYTES_MAX} bytes in length.");

                this.key = key;
                this.bytes = bytes;

                Initialize();
            }

            override public void Initialize()
            {
                crypto_generichash_blake2b_init(ref hashState, key, (nuint)key.Length, (nuint)bytes);
            }

            override protected void HashCore(byte[] array, int ibStart, int cbSize)
            {
                byte[] subArray = new byte[cbSize];
                Array.Copy(array, ibStart, subArray, 0, cbSize);
                crypto_generichash_blake2b_update(ref hashState, subArray, (ulong)cbSize);
            }

            override protected byte[] HashFinal()
            {
                byte[] buffer = new byte[bytes];
                crypto_generichash_blake2b_final(ref hashState, buffer, (nuint)bytes);
                return buffer;
            }
        }
    }
}
==== src/Sodium.Core/KeyPair.cs ====
using System;
using Sodium.Exceptions;

namespace Sodium
{
    /// <summary>A public / private key pair.</summary>
    public class KeyPair : IDisposable
    {
        private readonly byte[] _publicKey;
        private readonly byte[] _privateKey;

        /// <summary>Initializes a new instance of the <see cref="KeyPair"/> class.</summary>
        /// <param name="publicKey">The public key.</param>
        /// <param name="privateKey">The private key.</param>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public KeyPair(byte[] publicKey, byte[] privateKey)
        {
            _publicKey = publicKey ?? throw new ArgumentNullException(nameof(publicKey));
            _privateKey = privateKey ?? throw new ArgumentNullException(nameof(privateKey));
        }

        /// <summary>Gets the Public Key.</summary>
        public byte[] PublicKey => (byte[])_publicKey.Clone();

        /// <summary>Gets the Private Key.</summary>
        public byte[] PrivateKey => (byte[])_privateKey.Clone();

        /// <summary>Dispose of private key in memory.</summary>
        public void Dispose()
        {
            // clearing managed byte arrays has no practical result, so this method is now a no-op
        }
    }
}
==== src/Sodium.Core/OneTimeAuth.cs ====
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>One Time Message Authentication</summary>
    public static class OneTimeAuth
    {
        private const int KEY_BYTES = crypto_onetimeauth_poly1305_KEYBYTES;
        private const int BYTES = crypto_onetimeauth_poly1305_BYTES;

        /// <summary>Generates a random 32 byte key.</summary>
        /// <returns>Returns a byte array with 32 random bytes</returns>
        public static byte[] GenerateKey()
        {
            return SodiumCore.GetRandomBytes(KEY_BYTES);
        }

        /// <summary>Signs a message using Poly1305</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>16 byte authentication code.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Sign(string message, byte[] key)
        {
            return Sign(Encoding.UTF8.GetBytes(message), key);
        }

        /// <summary>Signs a message using Poly1305</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>16 byte authentication code.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Sign(byte[] message, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");

            var buffer = new byte[BYTES];

            SodiumCore.Initialize();
            crypto_onetimeauth_poly1305(buffer, message, (ulong)message.Length, key);

            return buffer;
        }

        /// <summary>Verifies a message signed with the Sign method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 16 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool Verify(string message, byte[] signature, byte[] key)
        {
            return Verify(Encoding.UTF8.GetBytes(message), signature, key);
        }

        /// <summary>Verifies a message signed with the Sign method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 16 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool Verify(byte[] message, byte[] signature, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");
            if (signature == null || signature.Length != BYTES)
                throw new SignatureOutOfRangeException(nameof(signature), signature?.Length ?? 0, $"signature must be {BYTES} bytes in length.");

            SodiumCore.Initialize();
            var ret = crypto_onetimeauth_poly1305_verify(signature, message, (ulong)message.Length, key);

            return ret == 0;
        }
    }
}
==== src/Sodium.Core/PasswordHash.Argon.cs ====
using System;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    public static partial class PasswordHash
    {
        private const int ARGON_STRBYTES = crypto_pwhash_argon2id_STRBYTES;
        private const int ARGON_SALTBYTES = crypto_pwhash_argon2id_SALTBYTES;

        private const long ARGON_OPSLIMIT_INTERACTIVE = 4;
        private const long ARGON_OPSLIMIT_MEDIUM = 4;
        private const long ARGON_OPSLIMIT_MODERATE = 6;
        private const long ARGON_OPSLIMIT_SENSITIVE = 8;

        private const int ARGON_MEMLIMIT_INTERACTIVE = 33554432;
        private const int ARGON_MEMLIMIT_MEDIUM = 67108864;
        private const int ARGON_MEMLIMIT_MODERATE = 134217728;
        private const int ARGON_MEMLIMIT_SENSITIVE = 536870912;

        /// <summary>Represents available Argon algorithms</summary>
        public enum ArgonAlgorithm
        {
            /// <summary>2I13, default Argon algorithm</summary>
            Argon_2I13 = crypto_pwhash_argon2i_ALG_ARGON2I13,
            /// <summary>2ID13 Argon algorithm</summary>
            Argon_2ID13 = crypto_pwhash_argon2id_ALG_ARGON2ID13,
        }

        /// <summary>Represents predefined and useful limits for ArgonHashBinary() and ArgonHashString().</summary>
        public enum StrengthArgon
        {
            /// <summary>For interactive sessions (fast: uses 32MB of RAM).</summary>
            Interactive,
            /// <summary>For medium use (medium: uses 64MB of RAM)</summary>
            Medium,
            /// <summary>For normal use (moderate: uses 128MB of RAM).</summary>
            Moderate,
            /// <summary>For highly sensitive data (slow: uses 512MB of RAM).</summary>
            Sensitive
        }

        /// <summary>Generates a random 16 byte salt for the Argon2i algorithm.</summary>
        /// <returns>Returns a byte array with 16 random bytes</returns>
        public static byte[] ArgonGenerateSalt()
        {
            return SodiumCore.GetRandomBytes(ARGON_SALTBYTES);
        }

        /// <summary>Derives a secret key of any size from a password and a salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="limit">The limit for computation.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <param name="alg">Argon Algorithm</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ArgonHashBinary(string password, string salt, StrengthArgon limit = StrengthArgon.Interactive, long outputLength = ARGON_SALTBYTES,
          ArgonAlgorithm alg = ArgonAlgorithm.Argon_2I13)
        {
            return ArgonHashBinary(Encoding.UTF8.GetBytes(password), Encoding.UTF8.GetBytes(salt), limit, outputLength, alg);
        }

        /// <summary>
        /// Derives a secret key of any size from a password and a salt.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="opsLimit">Represents a maximum amount of computations to perform.</param>
        /// <param name="memLimit">Is the maximum amount of RAM that the function will use, in bytes.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <param name="alg">Argon Algorithm</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ArgonHashBinary(string password, string salt, long opsLimit, int memLimit, long outputLength = ARGON_SALTBYTES,
          ArgonAlgorithm alg = ArgonAlgorithm.Argon_2I13)
        {
            return ArgonHashBinary(Encoding.UTF8.GetBytes(password), Encoding.UTF8.GetBytes(salt), opsLimit, memLimit, outputLength, alg);
        }

        /// <summary>Derives a secret key of any size from a password and a salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="limit">The limit for computation.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <param name="alg">Argon Algorithm</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ArgonHashBinary(byte[] password, byte[] salt, StrengthArgon limit = StrengthArgon.Interactive, long outputLength = ARGON_SALTBYTES,
          ArgonAlgorithm alg = ArgonAlgorithm.Argon_2I13)
        {
            var (opsLimit, memLimit) = GetArgonOpsAndMemoryLimit(limit);

            return ArgonHashBinary(password, salt, opsLimit, memLimit, outputLength, alg);
        }

        /// <summary>
        /// Derives a secret key of any size from a password and a salt.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="opsLimit">Represents a maximum amount of computations to perform.</param>
        /// <param name="memLimit">Is the maximum amount of RAM that the function will use, in bytes.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <param name="alg">Argon Algorithm</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ArgonHashBinary(byte[] password, byte[] salt, long opsLimit, int memLimit, long outputLength = ARGON_SALTBYTES,
          ArgonAlgorithm alg = ArgonAlgorithm.Argon_2I13)
        {
            if (password == null)
                throw new ArgumentNullException(nameof(password), "Password cannot be null");
            if (salt == null)
                throw new ArgumentNullException(nameof(salt), "Salt cannot be null");
            if (salt.Length != ARGON_SALTBYTES)
                throw new SaltOutOfRangeException(nameof(salt), salt?.Length ?? 0, $"Salt must be {ARGON_SALTBYTES} bytes in length.");
            if (opsLimit < 3)
                throw new ArgumentOutOfRangeException(nameof(opsLimit), "opsLimit the number of passes, has to be at least 3");
            if (memLimit <= 0)
                throw new ArgumentOutOfRangeException(nameof(memLimit), "memLimit cannot be zero or negative");
            if (outputLength <= 0)
                throw new ArgumentOutOfRangeException(nameof(outputLength), "OutputLength cannot be zero or negative");

            var buffer = new byte[outputLength];

            SodiumCore.Initialize();
            var ret = crypto_pwhash(buffer, (ulong)buffer.Length, password, (ulong)password.Length, salt, (ulong)opsLimit, (nuint)memLimit, (int)alg);

            if (ret != 0)
                throw new OutOfMemoryException("Internal error, hash failed (usually because the operating system refused to allocate the amount of requested memory).");

            return buffer;
        }

        /// <summary>Returns the hash in a string format, which includes the generated salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="limit">The limit for computation.</param>
        /// <returns>Returns an zero-terminated ASCII encoded string of the computed password and hash.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static string ArgonHashString(string password, StrengthArgon limit = StrengthArgon.Interactive)
        {
            var (opsLimit, memLimit) = GetArgonOpsAndMemoryLimit(limit);

            return ArgonHashString(password, opsLimit, memLimit);
        }

        /// <summary>Returns the hash in a string format, which includes the generated salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="opsLimit">Represents a maximum amount of computations to perform.</param>
        /// <param name="memLimit">Is the maximum amount of RAM that the function will use, in bytes.</param>
        /// <returns>Returns an zero-terminated ASCII encoded string of the computed password and hash.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static string ArgonHashString(string password, long opsLimit, int memLimit)
        {
            if (password == null)
                throw new ArgumentNullException(nameof(password), "Password cannot be null");
            if (opsLimit < 3)
                throw new ArgumentOutOfRangeException(nameof(opsLimit), "opsLimit the number of passes, has to be at least 3");
            if (memLimit <= 0)
                throw new ArgumentOutOfRangeException(nameof(memLimit), "memLimit cannot be zero or negative");

            var buffer = new byte[ARGON_STRBYTES];
            var pass = Encoding.UTF8.GetBytes(password);

            SodiumCore.Initialize();
            var ret = crypto_pwhash_str(buffer, pass, (ulong)pass.Length, (ulong)opsLimit, (nuint)memLimit);

            if (ret != 0)
            {
                throw new OutOfMemoryException("Internal error, hash failed (usually because the operating system refused to allocate the amount of requested memory).");
            }

            return Encoding.UTF8.GetString(buffer, 0, Array.IndexOf<byte>(buffer, 0));
        }

        /// <summary>Verifies that a hash generated with ArgonHashString matches the supplied password.</summary>
        /// <param name="hash">The hash.</param>
        /// <param name="password">The password.</param>
        /// <returns><c>true</c> on success; otherwise, <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        public static bool ArgonHashStringVerify(string hash, string password)
        {
            return ArgonHashStringVerify(Encoding.UTF8.GetBytes(hash), Encoding.UTF8.GetBytes(password));
        }

        /// <summary>Verifies that a hash generated with ArgonHashString matches the supplied password.</summary>
        /// <param name="hash">The hash.</param>
        /// <param name="password">The password.</param>
        /// <returns><c>true</c> on success; otherwise, <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        public static bool ArgonHashStringVerify(byte[] hash, byte[] password)
        {
            if (password == null)
                throw new ArgumentNullException(nameof(password), "Password cannot be null");
            if (hash == null)
                throw new ArgumentNullException(nameof(hash), "Hash cannot be null");

            var length = Array.IndexOf<byte>(hash, 0);
            if (length < 0)
                length = hash.Length;
            if (length >= ARGON_STRBYTES)
                throw new ArgumentOutOfRangeException(nameof(hash), "Hash is invalid");

            var buffer = new byte[ARGON_STRBYTES];
            Array.Copy(hash, buffer, length);

            SodiumCore.Initialize();
            var ret = crypto_pwhash_str_verify(buffer, password, (ulong)password.Length);

            return ret == 0;
        }

        public static bool ArgonPasswordNeedsRehash(string hash, StrengthArgon limit = StrengthArgon.Interactive)
        {
            return ArgonPasswordNeedsRehash(Encoding.UTF8.GetBytes(hash), limit);
        }

        public static bool ArgonPasswordNeedsRehash(string hash, long opsLimit, int memLimit)
        {
            return ArgonPasswordNeedsRehash(Encoding.UTF8.GetBytes(hash), opsLimit, memLimit);
        }

        public static bool ArgonPasswordNeedsRehash(byte[] hash, StrengthArgon limit = StrengthArgon.Interactive)
        {
            var (opsLimit, memLimit) = GetArgonOpsAndMemoryLimit(limit);

            return ArgonPasswordNeedsRehash(hash, opsLimit, memLimit);
        }

        /// <summary>
        /// Checks if the current password hash needs rehashing
        /// </summary>
        /// <param name="hash">Password that needs rehashing</param>
        /// <param name="opsLimit"></param>
        /// <param name="memLimit"></param>
        /// <returns></returns>
        public static bool ArgonPasswordNeedsRehash(byte[] hash, long opsLimit, int memLimit)
        {
            if (hash == null)
                throw new ArgumentNullException(nameof(hash), "Hash cannot be null");

            var length = Array.IndexOf<byte>(hash, 0);
            if (length < 0)
                length = hash.Length;
            if (length >= ARGON_STRBYTES)
                throw new ArgumentOutOfRangeException(nameof(hash), "Hash is invalid");

            var buffer = new byte[ARGON_STRBYTES];
            Array.Copy(hash, buffer, length);

            SodiumCore.Initialize();
            int status = crypto_pwhash_str_needs_rehash(buffer, (ulong)opsLimit, (nuint)memLimit);

            if (status == -1)
            {
                throw new InvalidPasswordStringException("Invalid Password string for Argon 2");
            }

            return status == 1;
        }

        private static (long opsLimit, int memLimit) GetArgonOpsAndMemoryLimit(StrengthArgon limit = StrengthArgon.Interactive)
        {
            int memLimit;
            long opsLimit;

            switch (limit)
            {
                case StrengthArgon.Interactive:
                    opsLimit = ARGON_OPSLIMIT_INTERACTIVE;
                    memLimit = ARGON_MEMLIMIT_INTERACTIVE;
                    break;
                case StrengthArgon.Medium:
                    opsLimit = ARGON_OPSLIMIT_MEDIUM;
                    memLimit = ARGON_MEMLIMIT_MEDIUM;
                    break;
                case StrengthArgon.Moderate:
                    opsLimit = ARGON_OPSLIMIT_MODERATE;
                    memLimit = ARGON_MEMLIMIT_MODERATE;
                    break;
                case StrengthArgon.Sensitive:
                    opsLimit = ARGON_OPSLIMIT_SENSITIVE;
                    memLimit = ARGON_MEMLIMIT_SENSITIVE;
                    break;
                default:
                    opsLimit = ARGON_OPSLIMIT_INTERACTIVE;
                    memLimit = ARGON_MEMLIMIT_INTERACTIVE;
                    break;
            }

            return (opsLimit, memLimit);
        }
    }
}
==== src/Sodium.Core/PasswordHash.Scrypt.cs ====
using System;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    public static partial class PasswordHash
    {
        private const int SCRYPT_SALSA208_SHA256_STRBYTES = crypto_pwhash_scryptsalsa208sha256_STRBYTES;
        private const int SCRYPT_SALSA208_SHA256_SALTBYTES = crypto_pwhash_scryptsalsa208sha256_SALTBYTES;

        private const long SCRYPT_OPSLIMIT_INTERACTIVE = 524288;
        private const long SCRYPT_OPSLIMIT_MODERATE = 8388608;
        private const long SCRYPT_OPSLIMIT_MEDIUM = 8388608;
        private const long SCRYPT_OPSLIMIT_SENSITIVE = 33554432;

        private const int SCRYPT_MEMLIMIT_INTERACTIVE = 16777216;
        private const int SCRYPT_MEMLIMIT_MODERATE = 100000000;
        private const int SCRYPT_MEMLIMIT_MEDIUM = 134217728;
        private const int SCRYPT_MEMLIMIT_SENSITIVE = 1073741824;

        /// <summary>Represents predefined and useful limits for ScryptHashBinary() and ScryptHashString().</summary>
        public enum Strength
        {
            /// <summary>For interactive sessions (fast: uses 16MB of RAM).</summary>
            Interactive,
            /// <summary>For normal use (moderate: uses 100MB of RAM).</summary>
            [Obsolete("Use Strength.Medium instead.")]
            Moderate,
            /// <summary>For normal use (moderate: uses 128MB of RAM).</summary>
            Medium,
            /// <summary>For more sensitive use (moderate: uses 128MB of RAM).</summary>
            MediumSlow,
            /// <summary>For highly sensitive data (slow: uses more than 1GB of RAM).</summary>
            Sensitive
        }

        /// <summary>Generates a random 32 byte salt for the Scrypt algorithm.</summary>
        /// <returns>Returns a byte array with 32 random bytes</returns>
        public static byte[] ScryptGenerateSalt()
        {
            return SodiumCore.GetRandomBytes(SCRYPT_SALSA208_SHA256_SALTBYTES);
        }

        /// <summary>Derives a secret key of any size from a password and a salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="limit">The limit for computation.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ScryptHashBinary(string password, string salt, Strength limit = Strength.Interactive, long outputLength = SCRYPT_SALSA208_SHA256_SALTBYTES)
        {
            return ScryptHashBinary(Encoding.UTF8.GetBytes(password), Encoding.UTF8.GetBytes(salt), limit, outputLength);
        }

        /// <summary>
        /// Derives a secret key of any size from a password and a salt.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="opsLimit">Represents a maximum amount of computations to perform.</param>
        /// <param name="memLimit">Is the maximum amount of RAM that the function will use, in bytes.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ScryptHashBinary(string password, string salt, long opsLimit, int memLimit, long outputLength = SCRYPT_SALSA208_SHA256_SALTBYTES)
        {
            return ScryptHashBinary(Encoding.UTF8.GetBytes(password), Encoding.UTF8.GetBytes(salt), opsLimit, memLimit, outputLength);
        }

        /// <summary>Derives a secret key of any size from a password and a salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="limit">The limit for computation.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ScryptHashBinary(byte[] password, byte[] salt, Strength limit = Strength.Interactive, long outputLength = SCRYPT_SALSA208_SHA256_SALTBYTES)
        {
            var (opsLimit, memLimit) = GetScryptOpsAndMemoryLimit(limit);

            return ScryptHashBinary(password, salt, opsLimit, memLimit, outputLength);
        }

        /// <summary>
        /// Derives a secret key of any size from a password and a salt.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="opsLimit">Represents a maximum amount of computations to perform.</param>
        /// <param name="memLimit">Is the maximum amount of RAM that the function will use, in bytes.</param>
        /// <param name="outputLength">The length of the computed output array.</param>
        /// <returns>Returns a byte array of the given size.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="SaltOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static byte[] ScryptHashBinary(byte[] password, byte[] salt, long opsLimit, int memLimit, long outputLength = SCRYPT_SALSA208_SHA256_SALTBYTES)
        {
            if (password == null)
                throw new ArgumentNullException(nameof(password), "Password cannot be null");
            if (salt == null)
                throw new ArgumentNullException(nameof(salt), "Salt cannot be null");
            if (salt.Length != SCRYPT_SALSA208_SHA256_SALTBYTES)
                throw new SaltOutOfRangeException(nameof(salt), salt?.Length ?? 0, $"Salt must be {SCRYPT_SALSA208_SHA256_SALTBYTES} bytes in length.");
            if (opsLimit <= 0)
                throw new ArgumentOutOfRangeException(nameof(opsLimit), "opsLimit cannot be zero or negative");
            if (memLimit <= 0)
                throw new ArgumentOutOfRangeException(nameof(memLimit), "memLimit cannot be zero or negative");
            if (outputLength < 16)
                throw new ArgumentOutOfRangeException(nameof(outputLength), "OutputLength cannot be less than 16 bytes");

            var buffer = new byte[outputLength];

            SodiumCore.Initialize();
            var ret = crypto_pwhash_scryptsalsa208sha256(buffer, (ulong)buffer.Length, password, (ulong)password.Length, salt, (ulong)opsLimit, (nuint)memLimit);

            if (ret != 0)
                throw new OutOfMemoryException("Internal error, hash failed (usually because the operating system refused to allocate the amount of requested memory).");

            return buffer;
        }

        /// <summary>Returns the hash in a string format, which includes the generated salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="limit">The limit for computation.</param>
        /// <returns>Returns an zero-terminated ASCII encoded string of the computed password and hash.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static string ScryptHashString(string password, Strength limit = Strength.Interactive)
        {
            var (opsLimit, memLimit) = GetScryptOpsAndMemoryLimit(limit);

            return ScryptHashString(password, opsLimit, memLimit);
        }

        /// <summary>Returns the hash in a string format, which includes the generated salt.</summary>
        /// <param name="password">The password.</param>
        /// <param name="opsLimit">Represents a maximum amount of computations to perform.</param>
        /// <param name="memLimit">Is the maximum amount of RAM that the function will use, in bytes.</param>
        /// <returns>Returns an zero-terminated ASCII encoded string of the computed password and hash.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentOutOfRangeException"></exception>
        /// <exception cref="OutOfMemoryException"></exception>
        public static string ScryptHashString(string password, long opsLimit, int memLimit)
        {
            if (password == null)
                throw new ArgumentNullException(nameof(password), "Password cannot be null");
            if (opsLimit <= 0)
                throw new ArgumentOutOfRangeException(nameof(opsLimit), "opsLimit cannot be zero or negative");
            if (memLimit <= 0)
                throw new ArgumentOutOfRangeException(nameof(memLimit), "memLimit cannot be zero or negative");

            var buffer = new byte[SCRYPT_SALSA208_SHA256_STRBYTES];
            var pass = Encoding.UTF8.GetBytes(password);

            SodiumCore.Initialize();
            var ret = crypto_pwhash_scryptsalsa208sha256_str(buffer, pass, (ulong)pass.Length, (ulong)opsLimit, (nuint)memLimit);

            if (ret != 0)
            {
                throw new OutOfMemoryException("Internal error, hash failed (usually because the operating system refused to allocate the amount of requested memory).");
            }

            return Encoding.UTF8.GetString(buffer, 0, Array.IndexOf<byte>(buffer, 0));
        }

        /// <summary>Verifies that a hash generated with ScryptHashString matches the supplied password.</summary>
        /// <param name="hash">The hash.</param>
        /// <param name="password">The password.</param>
        /// <returns><c>true</c> on success; otherwise, <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        public static bool ScryptHashStringVerify(string hash, string password)
        {
            return ScryptHashStringVerify(Encoding.UTF8.GetBytes(hash), Encoding.UTF8.GetBytes(password));
        }

        /// <summary>Verifies that a hash generated with ScryptHashString matches the supplied password.</summary>
        /// <param name="hash">The hash.</param>
        /// <param name="password">The password.</param>
        /// <returns><c>true</c> on success; otherwise, <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException"></exception>
        public static bool ScryptHashStringVerify(byte[] hash, byte[] password)
        {
            if (password == null)
                throw new ArgumentNullException(nameof(password), "Password cannot be null");
            if (hash == null)
                throw new ArgumentNullException(nameof(hash), "Hash cannot be null");

            var length = Array.IndexOf<byte>(hash, 0);
            if (length < 0)
                length = hash.Length;
            if (length >= SCRYPT_SALSA208_SHA256_STRBYTES)
                throw new ArgumentOutOfRangeException(nameof(hash), "Hash is invalid");

            var buffer = new byte[SCRYPT_SALSA208_SHA256_STRBYTES];
            Array.Copy(hash, buffer, length);

            SodiumCore.Initialize();
            var ret = crypto_pwhash_scryptsalsa208sha256_str_verify(buffer, password, (ulong)password.Length);

            return ret == 0;
        }

        public static bool ScryptPasswordNeedsRehash(string hash, Strength limit = Strength.Interactive)
        {
            return ScryptPasswordNeedsRehash(Encoding.UTF8.GetBytes(hash), limit);
        }

        public static bool ScryptPasswordNeedsRehash(string hash, long opsLimit, int memLimit)
        {
            return ScryptPasswordNeedsRehash(Encoding.UTF8.GetBytes(hash), opsLimit, memLimit);
        }

        public static bool ScryptPasswordNeedsRehash(byte[] hash, Strength limit = Strength.Interactive)
        {
            var (opsLimit, memLimit) = GetScryptOpsAndMemoryLimit(limit);

            return ScryptPasswordNeedsRehash(hash, opsLimit, memLimit);
        }

        /// <summary>
        /// Checks if the current SCrypt password hash needs rehashing.  Will return false
        /// if the hash values don't match what is expected.
        /// </summary>
        /// <param name="hash">Password that needs rehashing</param>
        /// <param name="opsLimit">Expected opsLimit</param>
        /// <param name="memLimit">Expected memLimit</param>
        /// <returns>True if the hash has the expected ops and mem limits, false otherwise.</returns>
        public static bool ScryptPasswordNeedsRehash(byte[] hash, long opsLimit, int memLimit)
        {
            if (hash == null)
                throw new ArgumentNullException(nameof(hash), "Hash cannot be null");

            var length = Array.IndexOf<byte>(hash, 0);
            if (length < 0)
                length = hash.Length;
            if (length >= SCRYPT_SALSA208_SHA256_STRBYTES)
                throw new ArgumentOutOfRangeException(nameof(hash), "Hash is invalid");

            var buffer = new byte[crypto_pwhash_scryptsalsa208sha256_STRBYTES];
            Array.Copy(hash, buffer, length);

            SodiumCore.Initialize();
            int status = crypto_pwhash_scryptsalsa208sha256_str_needs_rehash(buffer, (ulong)opsLimit, (nuint)memLimit);

            if (status == -1)
            {
                throw new InvalidPasswordStringException("Invalid Password string for Scrypt");
            }

            return status == 1;
        }

        private static (long opsLimit, int memLimit) GetScryptOpsAndMemoryLimit(Strength limit = Strength.Interactive)
        {
            int memLimit;
            long opsLimit;

            switch (limit)
            {
                case Strength.Interactive:
                    opsLimit = SCRYPT_OPSLIMIT_INTERACTIVE;
                    memLimit = SCRYPT_MEMLIMIT_INTERACTIVE;
                    break;
#pragma warning disable CS0618
                case Strength.Moderate:
#pragma warning restore CS0618
                    opsLimit = SCRYPT_OPSLIMIT_MODERATE;
                    memLimit = SCRYPT_MEMLIMIT_MODERATE;
                    break;
                case Strength.Medium:
                    opsLimit = SCRYPT_OPSLIMIT_MEDIUM;
                    memLimit = SCRYPT_MEMLIMIT_MEDIUM;
                    break;
                case Strength.MediumSlow:
                    //to slow the process down, use the sensitive ops limit
                    opsLimit = SCRYPT_OPSLIMIT_SENSITIVE;
                    memLimit = SCRYPT_MEMLIMIT_MEDIUM;
                    break;
                case Strength.Sensitive:
                    opsLimit = SCRYPT_OPSLIMIT_SENSITIVE;
                    memLimit = SCRYPT_MEMLIMIT_SENSITIVE;
                    break;
                default:
                    opsLimit = SCRYPT_OPSLIMIT_INTERACTIVE;
                    memLimit = SCRYPT_MEMLIMIT_INTERACTIVE;
                    break;
            }

            return (opsLimit, memLimit);
        }
    }
}
==== src/Sodium.Core/PasswordHash.cs ====
using System;

namespace Sodium
{
    /// <summary>Hashes passwords using the argon2i and scrypt algorithm</summary>
    public static partial class PasswordHash
    {
        public enum HashType
        {
            /// <summary></summary>
            Argon,
            /// <summary></summary>
            Scrypt
        }

        /// <summary>Generates a random byte salt.</summary>
        /// <param name="hashType"></param>
        /// <returns>Returns a byte array with 16 or 32 random bytes</returns>
        [Obsolete("Use ScryptGenerateSalt() or ArgonGenerateSalt() instead.")]
        public static byte[] GenerateSalt(HashType hashType = HashType.Scrypt)
        {
            //Note: the default hash type is Scrypt for now: to keep backward compatibility
            return hashType == HashType.Argon ? ArgonGenerateSalt() : ScryptGenerateSalt();
        }
    }
}
==== src/Sodium.Core/PublicKeyAuth.cs ====
using System;
using System.Security.Cryptography;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Public-key signatures</summary>
    public static class PublicKeyAuth
    {
        private const int SECRET_KEY_BYTES = crypto_sign_ed25519_SECRETKEYBYTES;
        private const int PUBLIC_KEY_BYTES = crypto_sign_ed25519_PUBLICKEYBYTES;
        private const int BYTES = crypto_sign_ed25519_BYTES;
        private const int SEED_BYTES = crypto_sign_ed25519_SEEDBYTES;

        public static int SecretKeyBytes { get; } = SECRET_KEY_BYTES;
        public static int PublicKeyBytes { get; } = PUBLIC_KEY_BYTES;
        public static int SignatureBytes { get; } = BYTES;
        public static int SeedBytes { get; } = SEED_BYTES;

        /// <summary>Creates a new key pair based on a random seed.</summary>
        /// <returns>A KeyPair.</returns>
        public static KeyPair GenerateKeyPair()
        {
            var publicKey = new byte[PUBLIC_KEY_BYTES];
            var privateKey = new byte[SECRET_KEY_BYTES];

            SodiumCore.Initialize();
            crypto_sign_ed25519_keypair(publicKey, privateKey);

            return new KeyPair(publicKey, privateKey);
        }

        /// <summary>Creates a new key pair based on the provided seed.</summary>
        /// <param name="seed">The seed.</param>
        /// <returns>A KeyPair.</returns>
        /// <exception cref="SeedOutOfRangeException"></exception>
        public static KeyPair GenerateKeyPair(byte[] seed)
        {
            if (seed == null || seed.Length != SEED_BYTES)
                throw new SeedOutOfRangeException(nameof(seed), seed?.Length ?? 0, $"seed must be {SEED_BYTES} bytes in length.");

            var publicKey = new byte[PUBLIC_KEY_BYTES];
            var privateKey = new byte[SECRET_KEY_BYTES];

            SodiumCore.Initialize();
            crypto_sign_ed25519_seed_keypair(publicKey, privateKey, seed);

            return new KeyPair(publicKey, privateKey);
        }

        /// <summary>Signs a message with Ed25519.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 64 byte private key.</param>
        /// <returns>Signed message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Sign(string message, byte[] key)
        {
            return Sign(Encoding.UTF8.GetBytes(message), key);
        }

        /// <summary>Signs a message with Ed25519.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 64 byte private key.</param>
        /// <returns>Signed message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Sign(byte[] message, byte[] key)
        {
            if (key == null || key.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {SECRET_KEY_BYTES} bytes in length.");

            var buffer = new byte[message.Length + BYTES];
            ulong bufferLength = 0;

            SodiumCore.Initialize();
            crypto_sign_ed25519(buffer, ref bufferLength, message, (ulong)message.Length, key);

            Array.Resize(ref buffer, (int)bufferLength);
            return buffer;
        }

        /// <summary>Verifies a message signed with the Sign method.</summary>
        /// <param name="signedMessage">The signed message.</param>
        /// <param name="key">The 32 byte public key.</param>
        /// <returns>Message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Verify(byte[] signedMessage, byte[] key)
        {
            if (key == null || key.Length != PUBLIC_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {PUBLIC_KEY_BYTES} bytes in length.");

            if (signedMessage.Length < BYTES)
                throw new CryptographicException("Failed to verify signature.");

            var buffer = new byte[signedMessage.Length - BYTES];
            ulong bufferLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_sign_ed25519_open(buffer, ref bufferLength, signedMessage, (ulong)signedMessage.Length, key);

            if (ret != 0)
                throw new CryptographicException("Failed to verify signature.");

            Array.Resize(ref buffer, (int)bufferLength);
            return buffer;
        }

        /// <summary>Signs a message with Ed25519.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 64 byte private key.</param>
        /// <returns>The signature.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] SignDetached(string message, byte[] key)
        {
            return SignDetached(Encoding.UTF8.GetBytes(message), key);
        }

        /// <summary>Signs a message with Ed25519.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 64 byte private key.</param>
        /// <returns>The signature.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] SignDetached(byte[] message, byte[] key)
        {
            if (key == null || key.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {SECRET_KEY_BYTES} bytes in length.");

            var signature = new byte[BYTES];
            ulong signatureLength = 0;

            SodiumCore.Initialize();
            crypto_sign_ed25519_detached(signature, ref signatureLength, message, (ulong)message.Length, key);

            return signature;
        }

        /// <summary>Verifies a message signed with the SignDetached method.</summary>
        /// <param name="signature">The signature.</param>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte public key.</param>
        /// <returns><c>true</c> on success; otherwise, <c>false</c>.</returns>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static bool VerifyDetached(byte[] signature, byte[] message, byte[] key)
        {
            if (signature == null || signature.Length != BYTES)
                throw new SignatureOutOfRangeException(nameof(signature), signature?.Length ?? 0, $"signature must be {BYTES} bytes in length.");
            if (key == null || key.Length != PUBLIC_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {PUBLIC_KEY_BYTES} bytes in length.");

            SodiumCore.Initialize();
            var ret = crypto_sign_ed25519_verify_detached(signature, message, (ulong)message.Length, key);

            return ret == 0;
        }

        /// <summary>Converts the ed25519 public key to curve25519 public key.</summary>
        /// <param name="ed25519PublicKey">Ed25519 public key.</param>
        /// <returns>The curve25519 public key.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] ConvertEd25519PublicKeyToCurve25519PublicKey(byte[] ed25519PublicKey)
        {
            if (ed25519PublicKey == null || ed25519PublicKey.Length != PUBLIC_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(ed25519PublicKey), ed25519PublicKey?.Length ?? 0, $"ed25519PublicKey must be {PUBLIC_KEY_BYTES} bytes in length.");

            var buffer = new byte[crypto_scalarmult_curve25519_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_sign_ed25519_pk_to_curve25519(buffer, ed25519PublicKey);

            if (ret != 0)
                throw new CryptographicException("Failed to convert public key.");

            return buffer;
        }

        /// <summary>Converts the ed25519 secret key to curve25519 secret key.</summary>
        /// <param name="ed25519SecretKey">Ed25519 secret key.</param>
        /// <returns>The curve25519 secret key.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] ConvertEd25519SecretKeyToCurve25519SecretKey(byte[] ed25519SecretKey)
        {
            // key can be appended with the public key or not (both are allowed)
            if (ed25519SecretKey == null || (ed25519SecretKey.Length != PUBLIC_KEY_BYTES && ed25519SecretKey.Length != SECRET_KEY_BYTES))
                throw new KeyOutOfRangeException(nameof(ed25519SecretKey), ed25519SecretKey?.Length ?? 0, $"ed25519SecretKey must be either {PUBLIC_KEY_BYTES} or {SECRET_KEY_BYTES} bytes in length.");

            var buffer = new byte[crypto_scalarmult_curve25519_SCALARBYTES];

            SodiumCore.Initialize();
            var ret = crypto_sign_ed25519_sk_to_curve25519(buffer, ed25519SecretKey);

            if (ret != 0)
                throw new CryptographicException("Failed to convert secret key.");

            return buffer;
        }

        /// <summary>
        /// Extracts the seed from the Ed25519 secret key.
        /// </summary>
        /// <param name="ed25519SecretKey">The 64 byte Ed25519 secret key.</param>
        /// <returns>The associated seed.</returns>
        public static byte[] ExtractEd25519SeedFromEd25519SecretKey(byte[] ed25519SecretKey)
        {
            if (ed25519SecretKey == null || ed25519SecretKey.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(ed25519SecretKey), ed25519SecretKey?.Length ?? 0, $"ed25519SecretKey must be {SECRET_KEY_BYTES} bytes in length.");

            var buffer = new byte[SEED_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_sign_ed25519_sk_to_seed(buffer, ed25519SecretKey);

            if (ret != 0)
                throw new CryptographicException("Failed to extract seed from secret key.");

            return buffer;
        }

        /// <summary>
        /// Extracts the Ed25519 public key from the Ed25519 secret key.
        /// </summary>
        /// <param name="ed25519SecretKey">The 64 byte Ed25519 secret key.</param>
        /// <returns>The associated ed25519PublicKey.</returns>
        public static byte[] ExtractEd25519PublicKeyFromEd25519SecretKey(byte[] ed25519SecretKey)
        {
            if (ed25519SecretKey == null || ed25519SecretKey.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(ed25519SecretKey), ed25519SecretKey?.Length ?? 0, $"ed25519SecretKey must be {SECRET_KEY_BYTES} bytes in length.");

            var buffer = new byte[PUBLIC_KEY_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_sign_ed25519_sk_to_pk(buffer, ed25519SecretKey);

            if (ret != 0)
                throw new CryptographicException("Failed to extract public key from secret key.");

            return buffer;
        }
    }
}
==== src/Sodium.Core/PublicKeyBox.cs ====
using System;
using System.Security.Cryptography;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Create and Open Boxes.</summary>
    public static class PublicKeyBox
    {
        private const int PUBLIC_KEY_BYTES = crypto_box_curve25519xsalsa20poly1305_PUBLICKEYBYTES;
        private const int SECRET_KEY_BYTES = crypto_box_curve25519xsalsa20poly1305_SECRETKEYBYTES;

        private const int NONCE_BYTES = crypto_box_curve25519xsalsa20poly1305_NONCEBYTES;
        private const int MAC_BYTES = crypto_box_curve25519xsalsa20poly1305_MACBYTES;
        private const int SEED_BYTES = crypto_box_curve25519xsalsa20poly1305_SEEDBYTES;

        public static int PublicKeyBytes { get; } = PUBLIC_KEY_BYTES;
        public static int SecretKeyBytes { get; } = SECRET_KEY_BYTES;

        /// <summary>Creates a new key pair based on a random seed.</summary>
        /// <returns>A KeyPair.</returns>
        public static KeyPair GenerateKeyPair()
        {
            var publicKey = new byte[PUBLIC_KEY_BYTES];
            var privateKey = new byte[SECRET_KEY_BYTES];

            SodiumCore.Initialize();
            crypto_box_curve25519xsalsa20poly1305_keypair(publicKey, privateKey);

            return new KeyPair(publicKey, privateKey);
        }

        /// <summary>Creates a new key pair based on the provided private key.</summary>
        /// <param name="privateKey">The private key.</param>
        /// <returns>A KeyPair.</returns>
        /// <exception cref="SeedOutOfRangeException"></exception>
        public static KeyPair GenerateKeyPair(byte[] privateKey)
        {
            if (privateKey == null || privateKey.Length != SECRET_KEY_BYTES)
                throw new SeedOutOfRangeException(nameof(privateKey), privateKey?.Length ?? 0, $"privateKey must be {SECRET_KEY_BYTES} bytes in length.");

            var publicKey = ScalarMult.Base(privateKey);

            return new KeyPair(publicKey, privateKey);
        }

        /// <summary>Creates a new key pair based on the provided seed.</summary>
        /// <param name="seed">Seed data.</param>
        /// <returns>A KeyPair.</returns>
        /// <exception cref="SeedOutOfRangeException"></exception>
        public static KeyPair GenerateSeededKeyPair(byte[] seed)
        {
            if (seed == null || (nuint)seed.Length != SEED_BYTES)
                throw new SeedOutOfRangeException(nameof(seed), seed?.Length ?? 0, $"Key seed must be {SECRET_KEY_BYTES} bytes in length.");

            var publicKey = new byte[PUBLIC_KEY_BYTES];
            var privateKey = new byte[SECRET_KEY_BYTES];

            SodiumCore.Initialize();
            crypto_box_curve25519xsalsa20poly1305_seed_keypair(publicKey, privateKey, seed);

            return new KeyPair(publicKey, privateKey);
        }

        /// <summary>Generates a random 24 byte nonce.</summary>
        /// <returns>Returns a byte array with 24 random bytes</returns>
        public static byte[] GenerateNonce()
        {
            return SodiumCore.GetRandomBytes(NONCE_BYTES);
        }

        /// <summary>Creates a Box</summary>
        /// <param name="message">The message.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The secret key to sign message with.</param>
        /// <param name="publicKey">The recipient's public key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(string message, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            return Create(Encoding.UTF8.GetBytes(message), nonce, secretKey, publicKey);
        }

        /// <summary>Creates a Box</summary>
        /// <param name="message">The message.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The secret key to sign message with.</param>
        /// <param name="publicKey">The recipient's public key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(byte[] message, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            if (secretKey == null || secretKey.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(secretKey), secretKey?.Length ?? 0, $"key must be {SECRET_KEY_BYTES} bytes in length.");
            if (publicKey == null || publicKey.Length != PUBLIC_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(publicKey), publicKey?.Length ?? 0, $"key must be {PUBLIC_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");

            var buffer = new byte[message.Length + MAC_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_box_easy(buffer, message, (ulong)message.Length, nonce, publicKey, secretKey);

            if (ret != 0)
                throw new CryptographicException("Failed to create PublicKeyBox");

            return buffer;
        }

        /// <summary>Creates detached a Box</summary>
        /// <param name="message">The message.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The secret key to sign message with.</param>
        /// <param name="publicKey">The recipient's public key.</param>
        /// <returns>A detached object with a cipher and a mac.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static DetachedBox CreateDetached(string message, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            return CreateDetached(Encoding.UTF8.GetBytes(message), nonce, secretKey, publicKey);
        }

        /// <summary>Creates a detached Box</summary>
        /// <param name="message">The message.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The secret key to sign message with.</param>
        /// <param name="publicKey">The recipient's public key.</param>
        /// <returns>A detached object with a cipher and a mac.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static DetachedBox CreateDetached(byte[] message, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            if (secretKey == null || secretKey.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(secretKey), secretKey?.Length ?? 0, $"key must be {SECRET_KEY_BYTES} bytes in length.");
            if (publicKey == null || publicKey.Length != PUBLIC_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(publicKey), publicKey?.Length ?? 0, $"key must be {PUBLIC_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");

            var cipher = new byte[message.Length];
            var mac = new byte[MAC_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_box_detached(cipher, mac, message, (ulong)message.Length, nonce, secretKey, publicKey);

            if (ret != 0)
                throw new CryptographicException("Failed to create public detached Box");

            return new DetachedBox(cipher, mac);
        }

        /// <summary>Opens a Box</summary>
        /// <param name="cipherText"></param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The recipient's secret key.</param>
        /// <param name="publicKey">The sender's public key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Open(byte[] cipherText, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            if (secretKey == null || secretKey.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(secretKey), secretKey?.Length ?? 0, $"key must be {SECRET_KEY_BYTES} bytes in length.");
            if (publicKey == null || publicKey.Length != PUBLIC_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(publicKey), publicKey?.Length ?? 0, $"key must be {PUBLIC_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");

            if (cipherText.Length < MAC_BYTES)
                throw new CryptographicException("Failed to open PublicKeyBox");

            //check to see if there are MAC_BYTES of leading nulls, if so, trim.
            //this is required due to an error in older versions.
            if (cipherText[0] == 0)
            {
                //check to see if trim is needed
                var trim = true;
                for (var i = 0; i < MAC_BYTES - 1; i++)
                {
                    if (cipherText[i] != 0)
                    {
                        trim = false;
                        break;
                    }
                }

                //if the leading MAC_BYTES are null, trim it off before going on.
                if (trim)
                {
                    var temp = new byte[cipherText.Length - MAC_BYTES];
                    Array.Copy(cipherText, MAC_BYTES, temp, 0, cipherText.Length - MAC_BYTES);

                    cipherText = temp;
                }
            }

            var buffer = new byte[cipherText.Length - MAC_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_box_open_easy(buffer, cipherText, (ulong)cipherText.Length, nonce, publicKey, secretKey);

            if (ret != 0)
                throw new CryptographicException("Failed to open PublicKeyBox");

            return buffer;
        }

        /// <summary>Opens a detached Box</summary>
        /// <param name="cipherText">Hex-encoded string to be opened.</param>
        /// <param name="mac">The 16 byte mac.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The recipient's secret key.</param>
        /// <param name="publicKey">The sender's public key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="MacOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] OpenDetached(string cipherText, byte[] mac, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            return OpenDetached(Utilities.HexToBinary(cipherText), mac, nonce, secretKey, publicKey);
        }

        /// <summary>Opens a detached Box</summary>
        /// <param name="detached">A detached object.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The recipient's secret key.</param>
        /// <param name="publicKey">The sender's public key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="MacOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] OpenDetached(DetachedBox detached, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            return OpenDetached(detached.CipherText, detached.Mac, nonce, secretKey, publicKey);
        }

        /// <summary>Opens a detached Box</summary>
        /// <param name="cipherText">The cipherText.</param>
        /// <param name="mac">The 16 byte mac.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="secretKey">The recipient's secret key.</param>
        /// <param name="publicKey">The sender's public key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="MacOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] OpenDetached(byte[] cipherText, byte[] mac, byte[] nonce, byte[] secretKey, byte[] publicKey)
        {
            if (secretKey == null || secretKey.Length != SECRET_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(secretKey), secretKey?.Length ?? 0, $"key must be {SECRET_KEY_BYTES} bytes in length.");
            if (publicKey == null || publicKey.Length != PUBLIC_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(publicKey), publicKey?.Length ?? 0, $"key must be {PUBLIC_KEY_BYTES} bytes in length.");
            if (mac == null || mac.Length != MAC_BYTES)
                throw new MacOutOfRangeException(nameof(mac), mac?.Length ?? 0, $"mac must be {MAC_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");

            var buffer = new byte[cipherText.Length];

            SodiumCore.Initialize();
            var ret = crypto_box_open_detached(buffer, cipherText, mac, (ulong)cipherText.Length, nonce, secretKey, publicKey);

            if (ret != 0)
                throw new CryptographicException("Failed to open public detached Box");

            return buffer;
        }
    }
}
==== src/Sodium.Core/ScalarMult.cs ====
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Scalar Multiplication</summary>
    public static class ScalarMult
    {
        private const int BYTES = crypto_scalarmult_curve25519_BYTES;
        private const int SCALAR_BYTES = crypto_scalarmult_curve25519_SCALARBYTES;

        public static int Bytes { get; } = crypto_scalarmult_curve25519_BYTES;
        public static int ScalarBytes { get; } = crypto_scalarmult_curve25519_SCALARBYTES;

        /// <summary>
        /// Diffie-Hellman (function computes the public key)
        /// </summary>
        /// <param name="secretKey">A secret key.</param>
        /// <returns>A computed public key.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Base(byte[] secretKey)
        {
            if (secretKey == null || secretKey.Length != SCALAR_BYTES)
                throw new KeyOutOfRangeException(nameof(secretKey), secretKey?.Length ?? 0, $"secretKey must be {SCALAR_BYTES} bytes in length.");

            var publicKey = new byte[BYTES];

            SodiumCore.Initialize();
            crypto_scalarmult_curve25519_base(publicKey, secretKey);

            return publicKey;
        }

        /// <summary>
        /// Diffie-Hellman (function computes a secret shared by the two keys) 
        /// </summary>
        /// <param name="secretKey">A secret key.</param>
        /// <param name="publicKey">A public key.</param>
        /// <returns>A computed secret shared.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Mult(byte[] secretKey, byte[] publicKey)
        {
            if (secretKey == null || secretKey.Length != SCALAR_BYTES)
                throw new KeyOutOfRangeException(nameof(secretKey), secretKey?.Length ?? 0, $"secretKey must be {SCALAR_BYTES} bytes in length.");
            if (publicKey == null || publicKey.Length != BYTES)
                throw new KeyOutOfRangeException(nameof(publicKey), publicKey?.Length ?? 0, $"publicKey must be {BYTES} bytes in length.");

            var secretShared = new byte[BYTES];

            SodiumCore.Initialize();
            crypto_scalarmult_curve25519(secretShared, secretKey, publicKey);

            return secretShared;
        }
    }
}
==== src/Sodium.Core/SealedPublicKeyBox.cs ====
using System.Security.Cryptography;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary> Create and Open SealedPublicKeyBoxes. </summary>
    public static class SealedPublicKeyBox
    {
        public const int RecipientPublicKeyBytes = crypto_box_curve25519xsalsa20poly1305_PUBLICKEYBYTES;
        public const int RecipientSecretKeyBytes = crypto_box_curve25519xsalsa20poly1305_SECRETKEYBYTES;
        private const int CryptoBoxSealbytes = crypto_box_curve25519xsalsa20poly1305_PUBLICKEYBYTES + crypto_box_curve25519xsalsa20poly1305_MACBYTES;

        /// <summary> Creates a SealedPublicKeyBox</summary>
        /// <param name="message">The message.</param>
        /// <param name="recipientKeyPair">The recipientKeyPair key pair (uses only the public key).</param>
        /// <returns>The anonymously encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(string message, KeyPair recipientKeyPair)
        {
            return Create(Encoding.UTF8.GetBytes(message), recipientKeyPair.PublicKey);
        }

        /// <summary> Creates a SealedPublicKeyBox</summary>
        /// <param name="message">The message.</param>
        /// <param name="recipientKeyPair">The recipientKeyPair key pair (uses only the public key).</param>
        /// <returns>The anonymously encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(byte[] message, KeyPair recipientKeyPair)
        {
            return Create(message, recipientKeyPair.PublicKey);
        }

        /// <summary> Creates a SealedPublicKeyBox</summary>
        /// <param name="message">The message.</param>
        /// <param name="recipientPublicKey">The 32 byte recipient's public key.</param>
        /// <returns>The anonymously encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(string message, byte[] recipientPublicKey)
        {
            return Create(Encoding.UTF8.GetBytes(message), recipientPublicKey);
        }

        /// <summary> Creates a SealedPublicKeyBox</summary>
        /// <param name="message">The message.</param>
        /// <param name="recipientPublicKey">The 32 byte recipient's public key.</param>
        /// <returns>The anonymously encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(byte[] message, byte[] recipientPublicKey)
        {
            if (recipientPublicKey == null || recipientPublicKey.Length != RecipientPublicKeyBytes)
                throw new KeyOutOfRangeException(nameof(recipientPublicKey), recipientPublicKey?.Length ?? 0, $"recipientPublicKey must be {RecipientPublicKeyBytes} bytes in length.");

            var buffer = new byte[message.Length + CryptoBoxSealbytes];

            SodiumCore.Initialize();
            var ret = crypto_box_seal(buffer, message, (ulong)message.Length, recipientPublicKey);

            if (ret != 0)
                throw new CryptographicException("Failed to create SealedBox");

            return buffer;
        }

        /// <summary>Opens a SealedPublicKeyBox</summary>
        /// <param name="cipherText">Hex-encoded cipherText to be opened.</param>
        /// <param name="recipientKeyPair">The recipient's key pair.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Open(string cipherText, KeyPair recipientKeyPair)
        {
            return Open(Utilities.HexToBinary(cipherText), recipientKeyPair.PrivateKey, recipientKeyPair.PublicKey);
        }

        /// <summary>Opens a SealedPublicKeyBox</summary>
        /// <param name="cipherText">The cipherText to be opened.</param>
        /// <param name="recipientKeyPair">The recipient's key pair.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Open(byte[] cipherText, KeyPair recipientKeyPair)
        {
            return Open(cipherText, recipientKeyPair.PrivateKey, recipientKeyPair.PublicKey);
        }

        /// <summary>Opens a SealedPublicKeyBox</summary>
        /// <param name="cipherText">Hex-encoded cipherText to be opened.</param>
        /// <param name="recipientSecretKey">The recipient's secret key.</param>
        /// <param name="recipientPublicKey">The recipient's public key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Open(string cipherText, byte[] recipientSecretKey, byte[] recipientPublicKey)
        {
            return Open(Utilities.HexToBinary(cipherText), recipientSecretKey, recipientPublicKey);
        }

        /// <summary>Opens a SealedPublicKeyBox</summary>
        /// <param name="cipherText">The cipherText to be opened.</param>
        /// <param name="recipientSecretKey">The recipient's secret key.</param>
        /// <param name="recipientPublicKey">The recipient's public key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Open(byte[] cipherText, byte[] recipientSecretKey, byte[] recipientPublicKey)
        {
            if (recipientSecretKey == null || recipientSecretKey.Length != RecipientSecretKeyBytes)
                throw new KeyOutOfRangeException(nameof(recipientPublicKey), recipientSecretKey?.Length ?? 0, $"recipientSecretKey must be {RecipientSecretKeyBytes} bytes in length.");
            if (recipientPublicKey == null || recipientPublicKey.Length != RecipientPublicKeyBytes)
                throw new KeyOutOfRangeException(nameof(recipientPublicKey), recipientPublicKey?.Length ?? 0, $"recipientPublicKey must be {RecipientPublicKeyBytes} bytes in length.");

            if (cipherText.Length < CryptoBoxSealbytes)
                throw new CryptographicException("Failed to open SealedBox");

            var buffer = new byte[cipherText.Length - CryptoBoxSealbytes];

            SodiumCore.Initialize();
            var ret = crypto_box_seal_open(buffer, cipherText, (ulong)cipherText.Length, recipientPublicKey,
                recipientSecretKey);

            if (ret != 0)
                throw new CryptographicException("Failed to open SealedBox");

            return buffer;
        }
    }
}
==== src/Sodium.Core/SecretAead.cs ====
using System;

namespace Sodium
{
    [Obsolete("Use SecretAeadChaCha20Poly1305 instead")]
    public static class SecretAead
    {
        [Obsolete("Use SecretAeadChaCha20Poly1305.GenerateNonce instead")]
        public static byte[] GenerateNonce() => SecretAeadChaCha20Poly1305.GenerateNonce();

        [Obsolete("Use SecretAeadChaCha20Poly1305.Encrypt instead")]
        public static byte[] Encrypt(byte[] message, byte[] nonce, byte[] key, byte[]? additionalData = null) => SecretAeadChaCha20Poly1305.Encrypt(message, nonce, key, additionalData);

        [Obsolete("Use SecretAeadChaCha20Poly1305.Decrypt instead")]
        public static byte[] Decrypt(byte[] cipher, byte[] nonce, byte[] key, byte[]? additionalData = null) => SecretAeadChaCha20Poly1305.Decrypt(cipher, nonce, key, additionalData);
    }
}
==== src/Sodium.Core/SecretAeadAes.cs ====
using System;
using System.Security.Cryptography;
using System.Threading;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Authenticated Encryption with Additional Data using AES-GCM.</summary>
    /// <remarks>Only supported on modern x86/x64 processors.</remarks>
    public static class SecretAeadAes
    {
        private const int KEYBYTES = crypto_aead_aes256gcm_KEYBYTES;
        private const int NPUBBYTES = crypto_aead_aes256gcm_NPUBBYTES;
        private const int ABYTES = crypto_aead_aes256gcm_ABYTES;

        private static int s_isAvailable;

        /// <summary>Detect if the current CPU supports the required instructions (SSSE3, aesni, pcmul).</summary>
        /// <returns><c>true</c> if the CPU supports the necessary instructions, otherwise <c>false</c></returns>
        /// <remarks>Use <see cref="SecretAeadChaCha20Poly1305"/> if portability is required.</remarks>
        public static bool IsAvailable
        {
            get
            {
                if (s_isAvailable == 0)
                {
                    SodiumCore.Initialize();
                    Interlocked.Exchange(ref s_isAvailable, crypto_aead_aes256gcm_is_available() != 0 ? 1 : -1);
                }
                return s_isAvailable > 0;
            }
        }

        /// <summary>Generates a random 12 byte nonce.</summary>
        /// <returns>Returns a byte array with 12 random bytes.</returns>
        public static byte[] GenerateNonce()
        {
            return SodiumCore.GetRandomBytes(NPUBBYTES);
        }

        /// <summary>
        /// Encrypts a message with an authentication tag and additional data using AES-GCM.
        /// </summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The encrypted message with additional data.</returns>
        /// <remarks>The nonce should never ever be reused with the same key.</remarks>
        /// <remarks>The recommended way to generate it is to use GenerateNonce() for the first message, and increment it for each subsequent message using the same key.</remarks>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Encrypt(byte[] message, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");
            if (!IsAvailable)
                throw new PlatformNotSupportedException("AES-GCM is not supported on this platform. See https://github.com/ektrah/libsodium-core/blob/master/INSTALL.md for more information.");

            var cipher = new byte[message.Length + ABYTES];
            ulong cipherLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_aes256gcm_encrypt(cipher, ref cipherLength, message, (ulong)message.Length,
              additionalData, (ulong)additionalData.Length, IntPtr.Zero,
              nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return cipher;
        }

        /// <summary>
        /// Decrypts a cipher with an authentication tag and additional data using AES-GCM.
        /// </summary>
        /// <param name="cipher">The cipher to be decrypted.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The decrypted cipher.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Decrypt(byte[] cipher, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");
            if (!IsAvailable)
                throw new PlatformNotSupportedException("AES-GCM is not supported on this platform. See https://github.com/ektrah/libsodium-core/blob/master/INSTALL.md for more information.");

            if (cipher.Length < ABYTES)
                throw new CryptographicException("Error decrypting message.");

            var message = new byte[cipher.Length - ABYTES];
            ulong messageLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_aes256gcm_decrypt(message, ref messageLength, IntPtr.Zero, cipher, (ulong)cipher.Length,
              additionalData, (ulong)additionalData.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return message;
        }
    }
}
==== src/Sodium.Core/SecretAeadChaCha20Poly1305.cs ====
using System;
using System.Security.Cryptography;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Authenticated Encryption with Additional Data.</summary>
    public static class SecretAeadChaCha20Poly1305
    {
        private const int KEYBYTES = crypto_aead_chacha20poly1305_KEYBYTES;
        private const int NPUBBYTES = crypto_aead_chacha20poly1305_NPUBBYTES;
        private const int ABYTES = crypto_aead_chacha20poly1305_ABYTES;

        /// <summary>Generates a random 8 byte nonce.</summary>
        /// <returns>Returns a byte array with 8 random bytes.</returns>
        public static byte[] GenerateNonce()
        {
            return SodiumCore.GetRandomBytes(NPUBBYTES);
        }

        /// <summary>
        /// Encrypts a message with an authentication tag and additional data.
        /// </summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 8 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The encrypted message with additional data.</returns>
        /// <remarks>The nonce should never ever be reused with the same key.</remarks>
        /// <remarks>The recommended way to generate it is to use GenerateNonce() for the first message, and increment it for each subsequent message using the same key.</remarks>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Encrypt(byte[] message, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");

            var cipher = new byte[message.Length + ABYTES];
            ulong cipherLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_chacha20poly1305_encrypt(cipher, ref cipherLength, message, (ulong)message.Length, additionalData, (ulong)additionalData.Length, IntPtr.Zero,
              nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return cipher;
        }

        /// <summary>
        /// Decrypts a cipher with an authentication tag and additional data.
        /// </summary>
        /// <param name="cipher">The cipher to be decrypted.</param>
        /// <param name="nonce">The 8 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The decrypted cipher.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Decrypt(byte[] cipher, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");

            if (cipher.Length < ABYTES)
                throw new CryptographicException("Error decrypting message.");

            var message = new byte[cipher.Length - ABYTES];
            ulong messageLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_chacha20poly1305_decrypt(message, ref messageLength, IntPtr.Zero, cipher, (ulong)cipher.Length,
              additionalData, (ulong)additionalData.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return message;
        }
    }
}
==== src/Sodium.Core/SecretAeadChaCha20Poly1305IETF.cs ====
using System;
using System.Security.Cryptography;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Authenticated Encryption with Additional Data using ChaCha20-Poly1305.</summary>
    public static class SecretAeadChaCha20Poly1305IETF
    {
        private const int KEYBYTES = crypto_aead_chacha20poly1305_ietf_KEYBYTES;
        private const int NPUBBYTES = crypto_aead_chacha20poly1305_ietf_NPUBBYTES;
        private const int ABYTES = crypto_aead_chacha20poly1305_ietf_ABYTES;

        /// <summary>Generates a random 12 byte nonce.</summary>
        /// <returns>Returns a byte array with 12 random bytes.</returns>
        public static byte[] GenerateNonce()
        {
            return SodiumCore.GetRandomBytes(NPUBBYTES);
        }

        /// <summary>
        /// Encrypts a message with an authentication tag and additional data using ChaCha20-Poly1305.
        /// </summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The encrypted message with additional data.</returns>
        /// <remarks>The nonce should never ever be reused with the same key.</remarks>
        /// <remarks>The recommended way to generate it is to use GenerateNonce() for the first message, and increment it for each subsequent message using the same key.</remarks>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Encrypt(byte[] message, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");

            var cipher = new byte[message.Length + ABYTES];
            ulong cipherLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_chacha20poly1305_ietf_encrypt(cipher, ref cipherLength, message, (ulong)message.Length,
                additionalData, (ulong)additionalData.Length, IntPtr.Zero,
              nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return cipher;
        }

        /// <summary>
        /// Decrypts a cipher with an authentication tag and additional data using ChaCha20-Poly1305.
        /// </summary>
        /// <param name="cipher">The cipher to be decrypted.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The decrypted cipher.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Decrypt(byte[] cipher, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");

            if (cipher.Length < ABYTES)
                throw new CryptographicException("Error decrypting message.");

            var message = new byte[cipher.Length - ABYTES];
            ulong messageLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_chacha20poly1305_ietf_decrypt(message, ref messageLength, IntPtr.Zero, cipher, (ulong)cipher.Length,
              additionalData, (ulong)additionalData.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return message;
        }
    }
}
==== src/Sodium.Core/SecretAeadXChaCha20Poly1305.cs ====
using System;
using System.Security.Cryptography;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Authenticated Encryption with Additional Data using XChaCha20-Poly1305.</summary>
    public static class SecretAeadXChaCha20Poly1305
    {
        private const int KEYBYTES = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
        private const int NPUBBYTES = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
        private const int ABYTES = crypto_aead_xchacha20poly1305_ietf_ABYTES;

        /// <summary>Generates a random 24 byte nonce.</summary>
        /// <returns>Returns a byte array with 24 random bytes.</returns>
        public static byte[] GenerateNonce()
        {
            return SodiumCore.GetRandomBytes(NPUBBYTES);
        }

        /// <summary>
        /// Encrypts a message with an authentication tag and additional data using XChaCha20-Poly1305.
        /// </summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The encrypted message with additional data.</returns>
        /// <remarks>The nonce should never ever be reused with the same key.</remarks>
        /// <remarks>The recommended way to generate it is to use GenerateNonce() for the first message, and increment it for each subsequent message using the same key.</remarks>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Encrypt(byte[] message, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");

            var cipher = new byte[message.Length + ABYTES];
            ulong cipherLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_xchacha20poly1305_ietf_encrypt(cipher, ref cipherLength, message, (ulong)message.Length,
              additionalData, (ulong)additionalData.Length, IntPtr.Zero,
              nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return cipher;
        }

        /// <summary>
        /// Decrypts a cipher with an authentication tag and additional data using XChaCha20-Poly1305.
        /// </summary>
        /// <param name="cipher">The cipher to be decrypted.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <param name="additionalData">The additional data; may be null.</param>
        /// <returns>The decrypted cipher.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="AdditionalDataOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Decrypt(byte[] cipher, byte[] nonce, byte[] key, byte[]? additionalData = null)
        {
            if (additionalData == null)
                additionalData = Array.Empty<byte>();
            if (key == null || key.Length != KEYBYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEYBYTES} bytes in length.");
            if (nonce == null || nonce.Length != NPUBBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NPUBBYTES} bytes in length.");

            if (cipher.Length < ABYTES)
                throw new CryptographicException("Error decrypting message.");

            var message = new byte[cipher.Length - ABYTES];
            ulong messageLength = 0;

            SodiumCore.Initialize();
            var ret = crypto_aead_xchacha20poly1305_ietf_decrypt(message, ref messageLength, IntPtr.Zero, cipher, (ulong)cipher.Length,
              additionalData, (ulong)additionalData.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return message;
        }
    }
}
==== src/Sodium.Core/SecretBox.cs ====
using System;
using System.Security.Cryptography;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Create and Open Secret Boxes.</summary>
    public static class SecretBox
    {
        private const int KEY_BYTES = crypto_secretbox_xsalsa20poly1305_KEYBYTES;
        private const int NONCE_BYTES = crypto_secretbox_xsalsa20poly1305_NONCEBYTES;
        private const int MAC_BYTES = crypto_secretbox_xsalsa20poly1305_MACBYTES;

        /// <summary>Generates a random 32 byte key.</summary>
        /// <returns>Returns a byte array with 32 random bytes</returns>
        public static byte[] GenerateKey()
        {
            return SodiumCore.GetRandomBytes(KEY_BYTES);
        }

        /// <summary>Generates a random 24 byte nonce.</summary>
        /// <returns>Returns a byte array with 24 random bytes</returns>
        public static byte[] GenerateNonce()
        {
            return SodiumCore.GetRandomBytes(NONCE_BYTES);
        }

        /// <summary>Creates a Secret Box</summary>
        /// <param name="message">Hex-encoded string to be encrypted.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(string message, byte[] nonce, byte[] key)
        {
            return Create(Encoding.UTF8.GetBytes(message), nonce, key);
        }

        /// <summary>Creates a Secret Box</summary>
        /// <param name="message">The message.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Create(byte[] message, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");

            var buffer = new byte[message.Length + MAC_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_secretbox_easy(buffer, message, (ulong)message.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Failed to create SecretBox");

            return buffer;
        }

        /// <summary>Creates detached a Secret Box</summary>
        /// <param name="message">Hex-encoded string to be encrypted.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>A detached object with a cipher and a mac.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static DetachedBox CreateDetached(string message, byte[] nonce, byte[] key)
        {
            return CreateDetached(Encoding.UTF8.GetBytes(message), nonce, key);
        }

        /// <summary>Creates detached a Secret Box</summary>
        /// <param name="message">The message.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>A detached object with a cipher and a mac.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static DetachedBox CreateDetached(byte[] message, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");

            var cipher = new byte[message.Length];
            var mac = new byte[MAC_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_secretbox_detached(cipher, mac, message, (ulong)message.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Failed to create detached SecretBox");

            return new DetachedBox(cipher, mac);
        }

        /// <summary>Opens a Secret Box</summary>
        /// <param name="cipherText">Hex-encoded string to be opened.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte nonce.</param>
        /// <returns>The decrypted text.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Open(string cipherText, byte[] nonce, byte[] key)
        {
            return Open(Utilities.HexToBinary(cipherText), nonce, key);
        }

        /// <summary>Opens a Secret Box</summary>
        /// <param name="cipherText">The cipherText.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte nonce.</param>
        /// <returns>The decrypted text.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Open(byte[] cipherText, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");

            if (cipherText.Length < MAC_BYTES)
                throw new CryptographicException("Failed to open SecretBox");

            //check to see if there are MAC_BYTES of leading nulls, if so, trim.
            //this is required due to an error in older versions.
            if (cipherText[0] == 0)
            {
                //check to see if trim is needed
                var trim = true;
                for (var i = 0; i < MAC_BYTES - 1; i++)
                {
                    if (cipherText[i] != 0)
                    {
                        trim = false;
                        break;
                    }
                }

                //if the leading MAC_BYTES are null, trim it off before going on.
                if (trim)
                {
                    var temp = new byte[cipherText.Length - MAC_BYTES];
                    Array.Copy(cipherText, MAC_BYTES, temp, 0, cipherText.Length - MAC_BYTES);

                    cipherText = temp;
                }
            }

            var buffer = new byte[cipherText.Length - MAC_BYTES];

            SodiumCore.Initialize();
            var ret = crypto_secretbox_open_easy(buffer, cipherText, (ulong)cipherText.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Failed to open SecretBox");

            return buffer;
        }

        /// <summary>Opens a detached Secret Box</summary>
        /// <param name="cipherText">Hex-encoded string to be opened</param>
        /// <param name="mac">The 16 byte mac.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte nonce.</param>
        /// <returns>The decrypted text.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="MacOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] OpenDetached(string cipherText, byte[] mac, byte[] nonce, byte[] key)
        {
            return OpenDetached(Utilities.HexToBinary(cipherText), mac, nonce, key);
        }

        /// <summary>Opens a detached Secret Box</summary>
        /// <param name="detached">A detached object.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte nonce.</param>
        /// <returns>The decrypted text.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="MacOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] OpenDetached(DetachedBox detached, byte[] nonce, byte[] key)
        {
            return OpenDetached(detached.CipherText, detached.Mac, nonce, key);
        }

        /// <summary>Opens a detached Secret Box</summary>
        /// <param name="cipherText">The cipherText.</param>
        /// <param name="mac">The 16 byte mac.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte nonce.</param>
        /// <returns>The decrypted text.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="MacOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] OpenDetached(byte[] cipherText, byte[] mac, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {NONCE_BYTES} bytes in length.");
            if (mac == null || mac.Length != MAC_BYTES)
                throw new MacOutOfRangeException(nameof(mac), mac?.Length ?? 0, $"mac must be {MAC_BYTES} bytes in length.");

            var buffer = new byte[cipherText.Length];

            SodiumCore.Initialize();
            var ret = crypto_secretbox_open_detached(buffer, cipherText, mac, (ulong)cipherText.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Failed to open detached SecretBox");

            return buffer;
        }
    }
}
==== src/Sodium.Core/SecretKeyAuth.cs ====
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>One Time Message Authentication</summary>
    public static class SecretKeyAuth
    {
        private const int KEY_BYTES = crypto_auth_hmacsha512256_KEYBYTES;
        private const int BYTES = crypto_auth_hmacsha512256_BYTES;

        private const int CRYPTO_AUTH_HMACSHA256_KEY_BYTES = crypto_auth_hmacsha256_KEYBYTES;
        private const int CRYPTO_AUTH_HMACSHA256_BYTES = crypto_auth_hmacsha256_BYTES;

        private const int CRYPTO_AUTH_HMACSHA512_KEY_BYTES = crypto_auth_hmacsha512_KEYBYTES;
        private const int CRYPTO_AUTH_HMACSHA512_BYTES = crypto_auth_hmacsha512_BYTES;

        /// <summary>Generates a random 32 byte key.</summary>
        /// <returns>Returns a byte array with 32 random bytes</returns>
        public static byte[] GenerateKey()
        {
            return SodiumCore.GetRandomBytes(KEY_BYTES);
        }

        /// <summary>Signs a message with HMAC-SHA512-256.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>32 byte authentication code.</returns>
        public static byte[] Sign(string message, byte[] key)
        {
            return Sign(Encoding.UTF8.GetBytes(message), key);
        }

        /// <summary>Signs a message with HMAC-SHA512-256.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>32 byte authentication code.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Sign(byte[] message, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");

            var buffer = new byte[BYTES];

            SodiumCore.Initialize();
            crypto_auth_hmacsha512256(buffer, message, (ulong)message.Length, key);

            return buffer;
        }

        /// <summary>Verifies a message signed with the Sign method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 32 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool Verify(string message, byte[] signature, byte[] key)
        {
            return Verify(Encoding.UTF8.GetBytes(message), signature, key);
        }

        /// <summary>Verifies a message signed with the Sign method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 32 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool Verify(byte[] message, byte[] signature, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");
            if (signature == null || signature.Length != BYTES)
                throw new SignatureOutOfRangeException(nameof(signature), signature?.Length ?? 0, $"signature must be {BYTES} bytes in length.");

            SodiumCore.Initialize();
            var ret = crypto_auth_hmacsha512256_verify(signature, message, (ulong)message.Length, key);

            return ret == 0;
        }

        /// <summary>Signs a message with HMAC-SHA-256.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>32 byte authentication code.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] SignHmacSha256(byte[] message, byte[] key)
        {
            if (key == null || key.Length != CRYPTO_AUTH_HMACSHA256_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CRYPTO_AUTH_HMACSHA256_KEY_BYTES} bytes in length.");

            var buffer = new byte[CRYPTO_AUTH_HMACSHA256_BYTES];

            SodiumCore.Initialize();
            crypto_auth_hmacsha256(buffer, message, (ulong)message.Length, key);

            return buffer;
        }

        /// <summary>Signs a message with HMAC-SHA-256.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>32 byte authentication code.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] SignHmacSha256(string message, byte[] key)
        {
            return SignHmacSha256(Encoding.UTF8.GetBytes(message), key);
        }

        /// <summary>Signs a message with HMAC-SHA-512.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>64 byte authentication code.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] SignHmacSha512(byte[] message, byte[] key)
        {
            if (key == null || key.Length != CRYPTO_AUTH_HMACSHA512_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CRYPTO_AUTH_HMACSHA512_KEY_BYTES} bytes in length.");

            var buffer = new byte[CRYPTO_AUTH_HMACSHA512_BYTES];

            SodiumCore.Initialize();
            crypto_auth_hmacsha512(buffer, message, (ulong)message.Length, key);

            return buffer;
        }

        /// <summary>Signs a message with HMAC-SHA-512.</summary>
        /// <param name="message">The message.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>64 byte authentication code.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] SignHmacSha512(string message, byte[] key)
        {
            return SignHmacSha512(Encoding.UTF8.GetBytes(message), key);
        }

        /// <summary>Verifies a message signed with the SignHmacSha256 method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 32 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool VerifyHmacSha256(string message, byte[] signature, byte[] key)
        {
            return VerifyHmacSha256(Encoding.UTF8.GetBytes(message), signature, key);
        }

        /// <summary>Verifies a message signed with the SignHmacSha256 method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 32 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool VerifyHmacSha256(byte[] message, byte[] signature, byte[] key)
        {
            if (key == null || key.Length != CRYPTO_AUTH_HMACSHA256_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CRYPTO_AUTH_HMACSHA256_KEY_BYTES} bytes in length.");
            if (signature == null || signature.Length != CRYPTO_AUTH_HMACSHA256_BYTES)
                throw new SignatureOutOfRangeException(nameof(signature), signature?.Length ?? 0, $"signature must be {CRYPTO_AUTH_HMACSHA256_BYTES} bytes in length.");

            SodiumCore.Initialize();
            var ret = crypto_auth_hmacsha256_verify(signature, message, (ulong)message.Length, key);

            return ret == 0;
        }

        /// <summary>Verifies a message signed with the SignHmacSha512 method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 64 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool VerifyHmacSha512(string message, byte[] signature, byte[] key)
        {
            return VerifyHmacSha512(Encoding.UTF8.GetBytes(message), signature, key);
        }

        /// <summary>Verifies a message signed with the SignHmacSha512 method.</summary>
        /// <param name="message">The message.</param>
        /// <param name="signature">The 64 byte signature.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>True if verified.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="SignatureOutOfRangeException"></exception>
        public static bool VerifyHmacSha512(byte[] message, byte[] signature, byte[] key)
        {
            if (key == null || key.Length != CRYPTO_AUTH_HMACSHA512_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CRYPTO_AUTH_HMACSHA512_KEY_BYTES} bytes in length.");
            if (signature == null || signature.Length != CRYPTO_AUTH_HMACSHA512_BYTES)
                throw new SignatureOutOfRangeException(nameof(signature), signature?.Length ?? 0, $"signature must be {CRYPTO_AUTH_HMACSHA512_BYTES} bytes in length.");

            SodiumCore.Initialize();
            var ret = crypto_auth_hmacsha512_verify(signature, message, (ulong)message.Length, key);

            return ret == 0;
        }
    }
}
==== src/Sodium.Core/ShortHash.cs ====
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Short hash function.</summary>
    public static class ShortHash
    {
        //this was pulled from the headers; should be more dynamic
        private const int BYTES = crypto_shorthash_siphash24_BYTES;
        private const int KEY_BYTES = crypto_shorthash_siphash24_KEYBYTES;

        /// <summary>Generates a random 16 byte key.</summary>
        /// <returns>Returns a byte array with 16 random bytes</returns>
        public static byte[] GenerateKey()
        {
            return SodiumCore.GetRandomBytes(KEY_BYTES);
        }

        /// <summary>Hashes a message, with a key, using the SipHash-2-4 primitive.</summary>
        /// <param name="message">The message to be hashed.</param>
        /// <param name="key">The key; must be 16 bytes.</param>
        /// <returns>Returns 8 byte array.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Hash(string message, string key)
        {
            return Hash(message, Encoding.UTF8.GetBytes(key));
        }

        /// <summary>Hashes a message, with a key, using the SipHash-2-4 primitive.</summary>
        /// <param name="message">The message to be hashed.</param>
        /// <param name="key">The key; must be 16 bytes.</param>
        /// <returns>Returns 8 byte array.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Hash(string message, byte[] key)
        {
            return Hash(Encoding.UTF8.GetBytes(message), key);
        }

        /// <summary>Hashes a message, with a key, using the SipHash-2-4 primitive.</summary>
        /// <param name="message">The message to be hashed.</param>
        /// <param name="key">The key; must be 16 bytes.</param>
        /// <returns>Returns 8 byte array.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        public static byte[] Hash(byte[] message, byte[] key)
        {
            if (key == null || key.Length != KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {KEY_BYTES} bytes in length.");

            var buffer = new byte[BYTES];

            SodiumCore.Initialize();
            crypto_shorthash_siphash24(buffer, message, (ulong)message.Length, key);

            return buffer;
        }
    }
}
==== src/Sodium.Core/SodiumCore.Initialization.cs ====
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using static Interop.Libsodium;

namespace Sodium
{
    public static partial class SodiumCore
    {
        private static readonly Action s_misuseHandler = new(InternalError);

        private static int s_initialized;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void Initialize()
        {
            if (s_initialized == 0)
            {
                InitializeCore();
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void InitializeCore()
        {
            try
            {
                if (sodium_library_version_major() != SODIUM_LIBRARY_VERSION_MAJOR ||
                    sodium_library_version_minor() != SODIUM_LIBRARY_VERSION_MINOR)
                {
                    string? version = Marshal.PtrToStringAnsi(sodium_version_string());
                    throw (version != null && version != SODIUM_VERSION_STRING)
                        ? new NotSupportedException($"An error occurred while initializing cryptographic primitives. (Expected libsodium {SODIUM_VERSION_STRING} but found {version}.)")
                        : new NotSupportedException("An error occurred while initializing cryptographic primitives.");
                }

                if (sodium_set_misuse_handler(s_misuseHandler) != 0)
                {
                    throw new NotSupportedException("An error occurred while initializing cryptographic primitives.");
                }

                // sodium_init() returns 0 on success, -1 on failure, and 1 if the library had already been initialized.
                if (sodium_init() < 0)
                {
                    throw new NotSupportedException("An error occurred while initializing cryptographic primitives.");
                }
            }
            catch (DllNotFoundException e)
            {
                throw new PlatformNotSupportedException("Could not initialize platform-specific components. libsodium-core may not be supported on this platform. See https://github.com/ektrah/libsodium-core/blob/master/INSTALL.md for more information.", e);
            }
            catch (BadImageFormatException e)
            {
                throw new PlatformNotSupportedException("Could not initialize platform-specific components. libsodium-core may not be supported on this platform. See https://github.com/ektrah/libsodium-core/blob/master/INSTALL.md for more information.", e);
            }

            Interlocked.Exchange(ref s_initialized, 1);
        }

        private static void InternalError()
        {
            throw new NotSupportedException("An internal error occurred.");
        }
    }
}
==== src/Sodium.Core/SodiumCore.cs ====
using System;
using System.Runtime.InteropServices;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>
    /// libsodium core information.
    /// </summary>
    public static partial class SodiumCore
    {
        /// <summary>Gets random bytes</summary>
        /// <param name="count">The count of bytes to return.</param>
        /// <returns>An array of random bytes.</returns>
        public static byte[] GetRandomBytes(int count)
        {
            var buffer = new byte[count];

            SodiumCore.Initialize();
            randombytes_buf(buffer, (nuint)buffer.Length);

            return buffer;
        }

        /// <summary>
        /// Gets a random number.
        /// </summary>
        /// <param name="upperBound">Integer between 0 and 2147483647.</param>
        /// <returns>An unpredictable value between 0 and upperBound (excluded).</returns>
        public static int GetRandomNumber(int upperBound)
        {
            if (upperBound < 0)
                throw new ArgumentOutOfRangeException(nameof(upperBound), "upperBound cannot be negative");

            SodiumCore.Initialize();
            var randomNumber = randombytes_uniform((uint)upperBound);

            return (int)randomNumber;
        }

        /// <summary>
        /// Returns the version of libsodium in use.
        /// </summary>
        /// <returns>
        /// The sodium version string.
        /// </returns>
        public static string? SodiumVersionString()
        {
            return Marshal.PtrToStringAnsi(sodium_version_string());
        }

        /// <summary>Initialize libsodium.</summary>
        /// <remarks>This only needs to be done once, so this prevents repeated calls.</remarks>
        public static void Init()
        {
            SodiumCore.Initialize();
        }
    }
}
==== src/Sodium.Core/StreamEncryption.cs ====
using System.Security.Cryptography;
using System.Text;
using Sodium.Exceptions;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Encrypt and decrypt messages via XSalsa20 or ChaCha20</summary>
    public static class StreamEncryption
    {
        private const int XSALSA20_KEY_BYTES = crypto_stream_xsalsa20_KEYBYTES;
        private const int XSALSA20_NONCE_BYTES = crypto_stream_xsalsa20_NONCEBYTES;
        private const int CHACHA20_KEY_BYTES = crypto_stream_chacha20_KEYBYTES;
        private const int CHACHA20_NONCEBYTES = crypto_stream_chacha20_NONCEBYTES;
        private const int CHACHA20_IETF_KEY_BYTES = crypto_stream_chacha20_ietf_KEYBYTES;
        private const int CHACHA20_IETF_NONCEBYTES = crypto_stream_chacha20_ietf_NONCEBYTES;
        private const int XCHACHA20_KEY_BYTES = crypto_stream_xchacha20_KEYBYTES;
        private const int XCHACHA20_NONCEBYTES = crypto_stream_xchacha20_NONCEBYTES;

        /// <summary>Generates a random 32 byte key.</summary>
        /// <returns>Returns a byte array with 32 random bytes</returns>
        public static byte[] GenerateKey()
        {
            return SodiumCore.GetRandomBytes(XSALSA20_KEY_BYTES);
        }

        /// <summary>Generates a random 24 byte nonce.</summary>
        /// <returns>Returns a byte array with 24 random bytes</returns>
        public static byte[] GenerateNonce()
        {
            return SodiumCore.GetRandomBytes(XSALSA20_NONCE_BYTES);
        }

        /// <summary>Generates a random 8 byte nonce.</summary>
        /// <returns>Returns a byte array with 8 random bytes</returns>
        public static byte[] GenerateNonceChaCha20()
        {
            return SodiumCore.GetRandomBytes(CHACHA20_NONCEBYTES);
        }

        /// <summary>Generates a random 12 byte nonce.</summary>
        /// <returns>Returns a byte array with 12 random bytes</returns>
        public static byte[] GenerateNonceChaCha20Ietf()
        {
            return SodiumCore.GetRandomBytes(CHACHA20_IETF_NONCEBYTES);
        }

        /// <summary>Generates a random 24 byte nonce.</summary>
        /// <returns>Returns a byte array with 24 random bytes</returns>
        public static byte[] GenerateNonceXChaCha20()
        {
            return SodiumCore.GetRandomBytes(XCHACHA20_NONCEBYTES);
        }

        /// <summary>Encrypts messages via XSalsa20</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The nonce.</param>
        /// <param name="key">The key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Encrypt(string message, byte[] nonce, byte[] key)
        {
            return Encrypt(Encoding.UTF8.GetBytes(message), nonce, key);
        }

        /// <summary>Encrypts messages via XSalsa20</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The nonce.</param>
        /// <param name="key">The key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Encrypt(byte[] message, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != XSALSA20_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {XSALSA20_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != XSALSA20_NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {XSALSA20_NONCE_BYTES} bytes in length.");

            var buffer = new byte[message.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_xsalsa20_xor(buffer, message, (ulong)message.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return buffer;
        }

        /// <summary>Encrypts messages via ChaCha20</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 8 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] EncryptChaCha20(string message, byte[] nonce, byte[] key)
        {
            return EncryptChaCha20(Encoding.UTF8.GetBytes(message), nonce, key);
        }

        /// <summary>Encrypts messages via ChaCha20</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 8 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] EncryptChaCha20(byte[] message, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != CHACHA20_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CHACHA20_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != CHACHA20_NONCEBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {CHACHA20_NONCEBYTES} bytes in length.");

            var buffer = new byte[message.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_chacha20_xor(buffer, message, (ulong)message.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return buffer;
        }

        /// <summary>Encrypts messages via ChaCha20 IETF</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] EncryptChaCha20Ietf(string message, byte[] nonce, byte[] key)
        {
            return EncryptChaCha20Ietf(Encoding.UTF8.GetBytes(message), nonce, key);
        }

        /// <summary>Encrypts messages via ChaCha20 IETF</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] EncryptChaCha20Ietf(byte[] message, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != CHACHA20_IETF_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CHACHA20_IETF_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != CHACHA20_IETF_NONCEBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {CHACHA20_IETF_NONCEBYTES} bytes in length.");

            var buffer = new byte[message.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_chacha20_ietf_xor(buffer, message, (ulong)message.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return buffer;
        }

        /// <summary>Encrypts messages via XChaCha20</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] EncryptXChaCha20(string message, byte[] nonce, byte[] key)
        {
            return EncryptXChaCha20(Encoding.UTF8.GetBytes(message), nonce, key);
        }

        /// <summary>Encrypts messages via XChaCha20</summary>
        /// <param name="message">The message to be encrypted.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The encrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] EncryptXChaCha20(byte[] message, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != XCHACHA20_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {XCHACHA20_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != XCHACHA20_NONCEBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {XCHACHA20_NONCEBYTES} bytes in length.");

            var buffer = new byte[message.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_xchacha20_xor(buffer, message, (ulong)message.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error encrypting message.");

            return buffer;
        }

        /// <summary>Decrypts messages via XSalsa20</summary>
        /// <param name="cipherText">The ciphertext as hex-encoded string.</param>
        /// <param name="nonce">The nonce.</param>
        /// <param name="key">The key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Decrypt(string cipherText, byte[] nonce, byte[] key)
        {
            return Decrypt(Utilities.HexToBinary(cipherText), nonce, key);
        }

        /// <summary>Decrypts messages via XSalsa20</summary>
        /// <param name="cipherText">The ciphertext to be opened.</param>
        /// <param name="nonce">The nonce.</param>
        /// <param name="key">The key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] Decrypt(byte[] cipherText, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != XSALSA20_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {XSALSA20_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != XSALSA20_NONCE_BYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {XSALSA20_NONCE_BYTES} bytes in length.");

            var buffer = new byte[cipherText.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_xsalsa20_xor(buffer, cipherText, (ulong)cipherText.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return buffer;
        }

        /// <summary>Decrypts messages via ChaCha20</summary>
        /// <param name="cipherText">The ciphertext as hex-encoded string.</param>
        /// <param name="nonce">The 8 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] DecryptChaCha20(string cipherText, byte[] nonce, byte[] key)
        {
            return DecryptChaCha20(Utilities.HexToBinary(cipherText), nonce, key);
        }

        /// <summary>Decrypts messages via ChaCha20</summary>
        /// <param name="cipherText">The ciphertext to be opened.</param>
        /// <param name="nonce">The 8 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] DecryptChaCha20(byte[] cipherText, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != CHACHA20_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CHACHA20_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != CHACHA20_NONCEBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {CHACHA20_NONCEBYTES} bytes in length.");

            var buffer = new byte[cipherText.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_chacha20_xor(buffer, cipherText, (ulong)cipherText.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return buffer;
        }

        /// <summary>Decrypts messages via ChaCha20 IETF</summary>
        /// <param name="cipherText">The ciphertext as hex-encoded string.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] DecryptChaCha20Ietf(string cipherText, byte[] nonce, byte[] key)
        {
            return DecryptChaCha20Ietf(Utilities.HexToBinary(cipherText), nonce, key);
        }

        /// <summary>Decrypts messages via ChaCha20</summary>
        /// <param name="cipherText">The ciphertext to be opened.</param>
        /// <param name="nonce">The 12 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] DecryptChaCha20Ietf(byte[] cipherText, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != CHACHA20_IETF_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {CHACHA20_IETF_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != CHACHA20_IETF_NONCEBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {CHACHA20_IETF_NONCEBYTES} bytes in length.");

            var buffer = new byte[cipherText.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_chacha20_ietf_xor(buffer, cipherText, (ulong)cipherText.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return buffer;
        }

        /// <summary>Decrypts messages via XChaCha20</summary>
        /// <param name="cipherText">The ciphertext as hex-encoded string.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] DecryptXChaCha20(string cipherText, byte[] nonce, byte[] key)
        {
            return DecryptXChaCha20(Utilities.HexToBinary(cipherText), nonce, key);
        }

        /// <summary>Decrypts messages via XChaCha20</summary>
        /// <param name="cipherText">The ciphertext to be opened.</param>
        /// <param name="nonce">The 24 byte nonce.</param>
        /// <param name="key">The 32 byte key.</param>
        /// <returns>The decrypted message.</returns>
        /// <exception cref="KeyOutOfRangeException"></exception>
        /// <exception cref="NonceOutOfRangeException"></exception>
        /// <exception cref="CryptographicException"></exception>
        public static byte[] DecryptXChaCha20(byte[] cipherText, byte[] nonce, byte[] key)
        {
            if (key == null || key.Length != XCHACHA20_KEY_BYTES)
                throw new KeyOutOfRangeException(nameof(key), key?.Length ?? 0, $"key must be {XCHACHA20_KEY_BYTES} bytes in length.");
            if (nonce == null || nonce.Length != XCHACHA20_NONCEBYTES)
                throw new NonceOutOfRangeException(nameof(nonce), nonce?.Length ?? 0, $"nonce must be {XCHACHA20_NONCEBYTES} bytes in length.");

            var buffer = new byte[cipherText.Length];

            SodiumCore.Initialize();
            var ret = crypto_stream_xchacha20_xor(buffer, cipherText, (ulong)cipherText.Length, nonce, key);

            if (ret != 0)
                throw new CryptographicException("Error decrypting message.");

            return buffer;
        }
    }
}
==== src/Sodium.Core/Utilities.Base64.cs ====
using System;
using System.Runtime.InteropServices;
using System.Text;
using static Interop.Libsodium;

namespace Sodium
{
    public static partial class Utilities
    {
        /// <summary>Represents Base64 encoding variants.</summary>
        public enum Base64Variant
        {
            /// <summary>Original Base64 encoding variant.</summary>
            Original = sodium_base64_VARIANT_ORIGINAL,
            /// <summary>Original Base64 encoding variant with no padding.</summary>
            OriginalNoPadding = sodium_base64_VARIANT_ORIGINAL_NO_PADDING,
            /// <summary>Urlsafe Base64 encoding variant.</summary>
            UrlSafe = sodium_base64_VARIANT_URLSAFE,
            /// <summary>Urlsafe Base64 encoding variant with no padding.</summary>
            UrlSafeNoPadding = sodium_base64_VARIANT_URLSAFE_NO_PADDING,
        }

        /// <summary>Takes byte array and converts it to Base64 encoded string.</summary>
        /// <param name="data">Data to be encoded.</param>
        /// <param name="variant">Base64 encoding variant.</param>
        /// <exception cref="OverflowException"></exception>
        /// <returns>Base64 encoded string.</returns>
        public static string BinaryToBase64(byte[] data, Base64Variant variant = Base64Variant.Original)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data), "Data is null, encoding failed");
            if (data.Length == 0)
                return string.Empty;

            var base64MaxLen = sodium_base64_encoded_len((nuint)data.Length, (int)variant);
            var b64 = Marshal.AllocHGlobal((int)base64MaxLen);
            try
            {
                var base64 = sodium_bin2base64(b64, base64MaxLen, data, (nuint)data.Length, (int)variant);
                if (base64 == IntPtr.Zero)
                {
                    throw new OverflowException("Internal error, encoding failed");
                }

                return Marshal.PtrToStringAnsi(base64)!;
            }
            finally
            {
                Marshal.FreeHGlobal(b64);
            }
        }

        /// <summary>Converts Base64 encoded string to byte array.</summary>
        /// <param name="base64">Base64 encoded string.</param>
        /// <param name="ignoredChars">Characters which will be ignored in decoding.</param>
        /// <param name="variant">Base64 encoding variant</param>
        /// <exception cref="Exception"></exception>
        /// <returns>A byte array of decoded Base64 string</returns>
        public static byte[] Base64ToBinary(string base64, string? ignoredChars, Base64Variant variant = Base64Variant.Original)
        {
            if (base64 == null)
                throw new ArgumentNullException(nameof(base64), "Data is null, encoding failed");
            if (base64.Length == 0)
                return Array.Empty<byte>();

            var b64 = Encoding.UTF8.GetBytes(base64);
            var ignore = Encoding.UTF8.GetBytes(ignoredChars ?? string.Empty);

            var bin = new byte[base64.Length];
            var binLength = (nuint)0;
            var ret = sodium_base642bin(bin, (nuint)bin.Length, b64, (nuint)b64.Length, ignore, ref binLength, IntPtr.Zero, (int)variant);

            if (ret != 0)
            {
                throw new Exception("Internal error, decoding failed.");
            }

            Array.Resize(ref bin, (int)binLength);
            return bin;
        }
    }
}
==== src/Sodium.Core/Utilities.Hex.cs ====
using System;

namespace Sodium
{
    public static partial class Utilities
    {
        /// <summary>Represents HEX formats.</summary>
        public enum HexFormat
        {
            /// <summary>a hex string without seperators.</summary>
            None,
            /// <summary>a hex string with colons (dd:33:dd).</summary>
            Colon,
            /// <summary>a hex string with hyphens (dd-33-dd).</summary>
            Hyphen,
            /// <summary>a hex string with spaces (dd 33 dd).</summary>
            Space
        }

        /// <summary>Represents HEX cases.</summary>
        public enum HexCase
        {
            /// <summary>lower-case hex-encoded.</summary>
            Lower,
            /// <summary>upper-case hex-encoded</summary>
            Upper
        }

        /// <summary>Takes a byte array and returns a hex-encoded string.</summary>
        /// <param name="data">Data to be encoded.</param>
        /// <returns>Hex-encoded string, lodercase.</returns>
        /// <exception cref="OverflowException"></exception>
        public static string BinaryToHex(byte[] data)
        {
            return BinaryToHex(data, HexFormat.None, HexCase.Lower);
        }

        /// <summary>Takes a byte array and returns a hex-encoded string.</summary>
        /// <param name="data">Data to be encoded.</param>
        /// <param name="format">Output format.</param>
        /// <param name="hcase">Lowercase or uppercase.</param>
        /// <returns>Hex-encoded string.</returns>
        /// <remarks>Bit fiddling by CodeInChaos.</remarks>
        /// <remarks>This method don`t use libsodium, but it can be useful for generating human readable fingerprints.</remarks>
        public static string BinaryToHex(byte[] data, HexFormat format, HexCase hcase = HexCase.Lower)
        {
            if (data.Length == 0)
                return string.Empty;

            var hex = new char[data.Length * 3];
            var pos = 0;

            for (var i = 0; i < data.Length; i++)
            {
                var b = data[i] >> 4;
                var c = data[i] & 0xF;

                switch (hcase)
                {
                    case HexCase.Lower:
                        hex[pos++] = unchecked((char)(87 + b + (((b - 10) >> 31) & -39)));
                        hex[pos++] = unchecked((char)(87 + c + (((c - 10) >> 31) & -39)));
                        break;
                    default:
                        hex[pos++] = unchecked((char)(55 + b + (((b - 10) >> 31) & -7)));
                        hex[pos++] = unchecked((char)(55 + c + (((c - 10) >> 31) & -7)));
                        break;
                }

                switch (format)
                {
                    case HexFormat.Colon:
                        hex[pos++] = ':';
                        break;
                    case HexFormat.Hyphen:
                        hex[pos++] = '-';
                        break;
                    case HexFormat.Space:
                        hex[pos++] = ' ';
                        break;
                    default:
                        //no formatting
                        break;
                }
            }

            switch (format)
            {
                case HexFormat.Colon:
                case HexFormat.Hyphen:
                case HexFormat.Space:
                    pos--;
                    break;
            }

            return new string(hex, 0, pos);
        }

        /// <summary>Converts a hex-encoded string to a byte array.</summary>
        /// <param name="hex">Hex-encoded data.</param>
        /// <returns>A byte array of the decoded string.</returns>
        /// <exception cref="Exception"></exception>
        public static byte[] HexToBinary(string hex)
        {
            var bin = new byte[hex.Length >> 1];
            int bin_pos = 0;
            uint c_acc = 0;
            int state = 0;

            for (var hex_pos = 0; hex_pos < hex.Length; hex_pos++)
            {
                var c = hex[hex_pos];
                var c_num = unchecked(c ^ 48U);
                var c_num0 = unchecked((c_num - 10U) >> 8);
                var c_alpha = unchecked((c & ~32U) - 55U);
                var c_alpha0 = unchecked(((c_alpha - 10U) ^ (c_alpha - 16U)) >> 8);

                if ((c_num0 | c_alpha0) == 0U)
                {
                    if (state == 0 && (c == ':' || c == '-' || c == ' '))
                    {
                        continue;
                    }
                    throw new Exception("Decoding failed");
                }

                var c_val = (c_num0 & c_num) | (c_alpha0 & c_alpha);

                if (state == 0)
                {
                    c_acc = c_val << 4;
                }
                else
                {
                    bin[bin_pos++] = (byte)(c_acc | c_val);
                }

                state = ~state;
            }

            if (state != 0)
            {
                throw new Exception("Decoding failed");
            }

            Array.Resize(ref bin, bin_pos);
            return bin;
        }
    }
}
==== src/Sodium.Core/Utilities.cs ====
using System;
using static Interop.Libsodium;

namespace Sodium
{
    /// <summary>Various utility methods.</summary>
    public static partial class Utilities
    {
        /// <summary>
        /// Takes a unsigned number, and increments it.
        /// </summary>
        /// <param name="value">The value to increment.</param>
        /// <returns>The incremented value.</returns>
        public static byte[] Increment(byte[] value)
        {
            sodium_increment(value, (nuint)value.Length);
            return value;
        }

        /// <summary>
        /// Compares two values in constant time.
        /// </summary>
        /// <param name="a">The first value.</param>
        /// <param name="b">The second value.</param>
        /// <returns><c>true</c> if the values are equal, otherwise <c>false</c></returns>
        public static bool Compare(byte[] a, byte[] b)
        {
            return (a.Length == b.Length) && sodium_compare(a, b, (nuint)a.Length) == 0;
        }
    }
}
