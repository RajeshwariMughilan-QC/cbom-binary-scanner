==== src/Cryptography/AeadAlgorithm.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  An authenticated encryption with associated data (AEAD) algorithm
    //
    //  Candidates
    //
    //      | Algorithm          | Reference | Key Size | Nonce Size | Tag Size | Max. Plaintext Size |
    //      | ------------------ | --------- | -------- | ---------- | -------- | ------------------- |
    //      | ChaCha20-Poly1305  | RFC 8439  | 32       | 12         | 16       | 2^38-64             |
    //      | AES-128-CCM        | RFC 5116  | 16       | 12         | 16       | 2^24-1              |
    //      | AES-256-CCM        | RFC 5116  | 32       | 12         | 16       | 2^24-1              |
    //      | AES-128-GCM        | RFC 5116  | 16       | 12         | 16       | 2^36-31             |
    //      | AES-256-GCM        | RFC 5116  | 32       | 12         | 16       | 2^36-31             |
    //      | AES-128-OCB        | RFC 7253  | 16       | 1..15      | 8,12,16  | unbounded           |
    //      | AES-192-OCB        | RFC 7253  | 24       | 1..15      | 8,12,16  | unbounded           |
    //      | AES-256-OCB        | RFC 7253  | 32       | 1..15      | 8,12,16  | unbounded           |
    //
    public abstract class AeadAlgorithm : Algorithm
    {
        private static Aegis128L? s_Aegis128L;
        private static Aegis256? s_Aegis256;
        private static Aes256Gcm? s_Aes256Gcm;
        private static ChaCha20Poly1305? s_ChaCha20Poly1305;
        private static XChaCha20Poly1305? s_XChaCha20Poly1305;

        private readonly int _keySize;
        private readonly int _nonceSize;
        private readonly int _tagSize;

        private protected AeadAlgorithm(
            int keySize,
            int nonceSize,
            int tagSize)
        {
            Debug.Assert(keySize > 0);
            Debug.Assert(nonceSize >= 0 && nonceSize <= 32);
            Debug.Assert(tagSize >= 0 && tagSize <= 255);

            _keySize = keySize;
            _nonceSize = nonceSize;
            _tagSize = tagSize;
        }

        public static Aegis128L Aegis128L
        {
            get
            {
                Aegis128L? instance = s_Aegis128L;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Aegis128L, new Aegis128L(), null);
                    instance = s_Aegis128L;
                }
                return instance;
            }
        }

        public static Aegis256 Aegis256
        {
            get
            {
                Aegis256? instance = s_Aegis256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Aegis256, new Aegis256(), null);
                    instance = s_Aegis256;
                }
                return instance;
            }
        }

        public static Aes256Gcm Aes256Gcm
        {
            get
            {
                Aes256Gcm? instance = s_Aes256Gcm;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Aes256Gcm, new Aes256Gcm(), null);
                    instance = s_Aes256Gcm;
                }
                return instance;
            }
        }

        public static ChaCha20Poly1305 ChaCha20Poly1305
        {
            get
            {
                ChaCha20Poly1305? instance = s_ChaCha20Poly1305;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_ChaCha20Poly1305, new ChaCha20Poly1305(), null);
                    instance = s_ChaCha20Poly1305;
                }
                return instance;
            }
        }

        public static XChaCha20Poly1305 XChaCha20Poly1305
        {
            get
            {
                XChaCha20Poly1305? instance = s_XChaCha20Poly1305;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_XChaCha20Poly1305, new XChaCha20Poly1305(), null);
                    instance = s_XChaCha20Poly1305;
                }
                return instance;
            }
        }

        public int KeySize => _keySize;

        public int NonceSize => _nonceSize;

        public int TagSize => _tagSize;

        public byte[] Encrypt(
            Key key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }
            if (nonce.Length != _nonceSize)
            {
                throw Error.Argument_NonceLength(nameof(nonce), _nonceSize);
            }
            if (plaintext.Length > int.MaxValue - _tagSize)
            {
                throw Error.Argument_PlaintextTooLong(nameof(plaintext), int.MaxValue - _tagSize);
            }

            byte[] ciphertext = new byte[plaintext.Length + _tagSize];
            EncryptCore(key.Handle, nonce, associatedData, plaintext, ciphertext);
            return ciphertext;
        }

        public void Encrypt(
            Key key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }
            if (nonce.Length != _nonceSize)
            {
                throw Error.Argument_NonceLength(nameof(nonce), _nonceSize);
            }
            if (ciphertext.Length - _tagSize != plaintext.Length)
            {
                throw Error.Argument_CiphertextLength(nameof(ciphertext));
            }
            if (ciphertext.Overlaps(plaintext, out int offset) && offset != 0)
            {
                throw Error.Argument_OverlapCiphertext(nameof(ciphertext));
            }

            EncryptCore(key.Handle, nonce, associatedData, plaintext, ciphertext);
        }

        public byte[]? Decrypt(
            Key key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }
            if (nonce.Length != _nonceSize || ciphertext.Length < _tagSize)
            {
                return null;
            }

            byte[] result = new byte[ciphertext.Length - _tagSize];
            bool success = DecryptCore(key.Handle, nonce, associatedData, ciphertext, result);
            return success ? result : null;
        }

        public bool Decrypt(
            Key key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext,
            Span<byte> plaintext)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }
            if (nonce.Length != _nonceSize || ciphertext.Length < _tagSize)
            {
                return false;
            }
            if (plaintext.Length != ciphertext.Length - _tagSize)
            {
                throw Error.Argument_PlaintextLength(nameof(plaintext));
            }
            if (plaintext.Overlaps(ciphertext, out int offset) && offset != 0)
            {
                throw Error.Argument_OverlapPlaintext(nameof(plaintext));
            }

            return DecryptCore(key.Handle, nonce, associatedData, ciphertext, plaintext);
        }

        internal sealed override int GetKeySize()
        {
            return _keySize;
        }

        internal sealed override int GetPublicKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal abstract override int GetSeedSize();

        private protected abstract void EncryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext);

        private protected abstract bool DecryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext,
            Span<byte> plaintext);
    }
}
==== src/Cryptography/Aegis128L.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  AEGIS-128L
    //
    //      The AEGIS-128L authenticated encryption with associated data (AEAD)
    //      algorithm
    //
    //  References:
    //
    //      draft-irtf-cfrg-aegis-aead-04 - The AEGIS Family of Authenticated
    //          Encryption Algorithms
    //
    //      RFC 5116 - An Interface and Algorithms for Authenticated Encryption
    //
    //  Parameters:
    //
    //      Key Size - 16 bytes.
    //
    //      Nonce Size - 16 bytes.
    //
    //      Tag Size - 32 bytes.
    //
    //      Plaintext Size - Between 0 and 2^61-1 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Associated Data Size - Between 0 and 2^64-1 bytes.
    //
    //      Ciphertext Size - The ciphertext always has the size of the
    //          plaintext plus the tag size.
    //
    public sealed class Aegis128L : AeadAlgorithm
    {
        private const uint NSecBlobHeader = 0xDE614ADE;

        private static int s_selfTest;

        public Aegis128L() : base(
            keySize: crypto_aead_aegis128l_KEYBYTES,
            nonceSize: crypto_aead_aegis128l_NPUBBYTES,
            tagSize: crypto_aead_aegis128l_ABYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            Debug.Assert(seed.Length == crypto_aead_aegis128l_KEYBYTES);

            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        private protected unsafe override void EncryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_aegis128l_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_aegis128l_NPUBBYTES);
            Debug.Assert(ciphertext.Length == plaintext.Length + crypto_aead_aegis128l_ABYTES);

            fixed (byte* c = ciphertext)
            fixed (byte* m = plaintext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_aegis128l_encrypt(
                    c,
                    out ulong clen_p,
                    m,
                    (ulong)plaintext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    null,
                    n,
                    keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)ciphertext.Length == clen_p);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_aead_aegis128l_KEYBYTES;
        }

        private protected unsafe override bool DecryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext,
            Span<byte> plaintext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_aegis128l_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_aegis128l_NPUBBYTES);
            Debug.Assert(plaintext.Length == ciphertext.Length - crypto_aead_aegis128l_ABYTES);

            fixed (byte* m = plaintext)
            fixed (byte* c = ciphertext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_aegis128l_decrypt(
                    m,
                    out ulong mlen_p,
                    null,
                    c,
                    (ulong)ciphertext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    n,
                    keyHandle);

                // libsodium clears plaintext if decryption fails

                Debug.Assert(error != 0 || (ulong)plaintext.Length == mlen_p);
                return error == 0;
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, crypto_aead_aegis128l_KEYBYTES, crypto_aead_aegis128l_ABYTES, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(crypto_aead_aegis128l_KEYBYTES, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, crypto_aead_aegis128l_KEYBYTES, crypto_aead_aegis128l_ABYTES, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static void SelfTest()
        {
            if ((crypto_aead_aegis128l_abytes() != crypto_aead_aegis128l_ABYTES) ||
                (crypto_aead_aegis128l_keybytes() != crypto_aead_aegis128l_KEYBYTES) ||
                (crypto_aead_aegis128l_npubbytes() != crypto_aead_aegis128l_NPUBBYTES) ||
                (crypto_aead_aegis128l_nsecbytes() != crypto_aead_aegis128l_NSECBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Aegis256.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  AEGIS-256
    //
    //      The AEGIS-256 authenticated encryption with associated data (AEAD)
    //      algorithm
    //
    //  References:
    //
    //      draft-irtf-cfrg-aegis-aead-04 - The AEGIS Family of Authenticated
    //          Encryption Algorithms
    //
    //      RFC 5116 - An Interface and Algorithms for Authenticated Encryption
    //
    //  Parameters:
    //
    //      Key Size - 32 bytes.
    //
    //      Nonce Size - 32 bytes.
    //
    //      Tag Size - 32 bytes.
    //
    //      Plaintext Size - Between 0 and 2^61-1 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Associated Data Size - Between 0 and 2^64-1 bytes.
    //
    //      Ciphertext Size - The ciphertext always has the size of the
    //          plaintext plus the tag size.
    //
    public sealed class Aegis256 : AeadAlgorithm
    {
        private const uint NSecBlobHeader = 0xDE614BDE;

        private static int s_selfTest;

        public Aegis256() : base(
            keySize: crypto_aead_aegis256_KEYBYTES,
            nonceSize: crypto_aead_aegis256_NPUBBYTES,
            tagSize: crypto_aead_aegis256_ABYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            Debug.Assert(seed.Length == crypto_aead_aegis256_KEYBYTES);

            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        private protected unsafe override void EncryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_aegis256_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_aegis256_NPUBBYTES);
            Debug.Assert(ciphertext.Length == plaintext.Length + crypto_aead_aegis256_ABYTES);

            fixed (byte* c = ciphertext)
            fixed (byte* m = plaintext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_aegis256_encrypt(
                    c,
                    out ulong clen_p,
                    m,
                    (ulong)plaintext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    null,
                    n,
                    keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)ciphertext.Length == clen_p);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_aead_aegis256_KEYBYTES;
        }

        private protected unsafe override bool DecryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext,
            Span<byte> plaintext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_aegis256_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_aegis256_NPUBBYTES);
            Debug.Assert(plaintext.Length == ciphertext.Length - crypto_aead_aegis256_ABYTES);

            fixed (byte* m = plaintext)
            fixed (byte* c = ciphertext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_aegis256_decrypt(
                    m,
                    out ulong mlen_p,
                    null,
                    c,
                    (ulong)ciphertext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    n,
                    keyHandle);

                // libsodium clears plaintext if decryption fails

                Debug.Assert(error != 0 || (ulong)plaintext.Length == mlen_p);
                return error == 0;
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, crypto_aead_aegis256_KEYBYTES, crypto_aead_aegis256_ABYTES, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(crypto_aead_aegis256_KEYBYTES, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, crypto_aead_aegis256_KEYBYTES, crypto_aead_aegis256_ABYTES, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static void SelfTest()
        {
            if ((crypto_aead_aegis256_abytes() != crypto_aead_aegis256_ABYTES) ||
                (crypto_aead_aegis256_keybytes() != crypto_aead_aegis256_KEYBYTES) ||
                (crypto_aead_aegis256_npubbytes() != crypto_aead_aegis256_NPUBBYTES) ||
                (crypto_aead_aegis256_nsecbytes() != crypto_aead_aegis256_NSECBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Aes256Gcm.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  AES256-GCM
    //
    //      Authenticated Encryption with Associated Data (AEAD) algorithm
    //      based on the Advanced Encryption Standard (AES) in Galois/Counter
    //      Mode (GCM) with 256-bit keys
    //
    //  References:
    //
    //      FIPS 197 - Advanced Encryption Standard (AES)
    //
    //      NIST SP 800-38D - Recommendation for Block Cipher Modes of
    //          Operation: Galois/Counter Mode (GCM) and GMAC
    //
    //      RFC 5116 - An Interface and Algorithms for Authenticated Encryption
    //
    //  Parameters:
    //
    //      Key Size - 32 bytes.
    //
    //      Nonce Size - 12 bytes.
    //
    //      Tag Size - 16 bytes.
    //
    //      Plaintext Size - Between 0 and 2^36-31 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Associated Data Size - Between 0 and 2^61-1 bytes.
    //
    //      Ciphertext Size - The ciphertext always has the size of the
    //          plaintext plus the tag size.
    //
    public sealed class Aes256Gcm : AeadAlgorithm
    {
        private const uint NSecBlobHeader = 0xDE6144DE;

        private static int s_isSupported;
        private static int s_selfTest;

        public Aes256Gcm() : base(
            keySize: crypto_aead_aes256gcm_KEYBYTES,
            nonceSize: crypto_aead_aes256gcm_NPUBBYTES,
            tagSize: crypto_aead_aes256gcm_ABYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
            if (s_isSupported == 0)
            {
                Interlocked.Exchange(ref s_isSupported, crypto_aead_aes256gcm_is_available() != 0 ? 1 : -1);
            }
            if (s_isSupported < 0)
            {
                throw Error.PlatformNotSupported_Aes256Gcm();
            }
        }

        public static bool IsSupported
        {
            get
            {
                if (s_isSupported == 0)
                {
                    Sodium.Initialize();
                    Interlocked.Exchange(ref s_isSupported, crypto_aead_aes256gcm_is_available() != 0 ? 1 : -1);
                }
                return s_isSupported > 0;
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            Debug.Assert(seed.Length == crypto_aead_aes256gcm_KEYBYTES);

            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        private protected unsafe override void EncryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_aes256gcm_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_aes256gcm_NPUBBYTES);
            Debug.Assert(ciphertext.Length == plaintext.Length + crypto_aead_aes256gcm_ABYTES);

            fixed (byte* c = ciphertext)
            fixed (byte* m = plaintext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_aes256gcm_encrypt(
                    c,
                    out ulong clen_p,
                    m,
                    (ulong)plaintext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    null,
                    n,
                    keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)ciphertext.Length == clen_p);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_aead_aes256gcm_KEYBYTES;
        }

        private protected unsafe override bool DecryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext,
            Span<byte> plaintext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_aes256gcm_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_aes256gcm_NPUBBYTES);
            Debug.Assert(plaintext.Length == ciphertext.Length - crypto_aead_aes256gcm_ABYTES);

            fixed (byte* m = plaintext)
            fixed (byte* c = ciphertext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_aes256gcm_decrypt(
                    m,
                    out ulong mlen_p,
                    null,
                    c,
                    (ulong)ciphertext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    n,
                    keyHandle);

                // libsodium clears plaintext if decryption fails

                Debug.Assert(error != 0 || (ulong)plaintext.Length == mlen_p);
                return error == 0;
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, crypto_aead_aes256gcm_KEYBYTES, crypto_aead_aes256gcm_ABYTES, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(crypto_aead_aes256gcm_KEYBYTES, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, crypto_aead_aes256gcm_KEYBYTES, crypto_aead_aes256gcm_ABYTES, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static void SelfTest()
        {
            if ((crypto_aead_aes256gcm_abytes() != crypto_aead_aes256gcm_ABYTES) ||
                (crypto_aead_aes256gcm_keybytes() != crypto_aead_aes256gcm_KEYBYTES) ||
                (crypto_aead_aes256gcm_npubbytes() != crypto_aead_aes256gcm_NPUBBYTES) ||
                (crypto_aead_aes256gcm_nsecbytes() != crypto_aead_aes256gcm_NSECBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Algorithm.cs ====
using System;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    public abstract class Algorithm
    {
        private protected Algorithm()
        {
            Sodium.Initialize();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool Equals(
            object? objA,
            object? objB)
        {
            return object.Equals(objA, objB);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool ReferenceEquals(
            object? objA,
            object? objB)
        {
            return object.ReferenceEquals(objA, objB);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public sealed override bool Equals(
            object? obj)
        {
            return this == obj;
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public sealed override int GetHashCode()
        {
            return RuntimeHelpers.GetHashCode(this);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public sealed override string? ToString()
        {
            return GetType().ToString();
        }

        // Creates a new libsodium secret key from a seed.
        internal virtual void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            throw Error.NotSupported_CreateKey();
        }

        // Gets the secret key size.
        internal virtual int GetKeySize()
        {
            throw Error.NotSupported_CreateKey();
        }

        // Gets the public key size.
        internal virtual int GetPublicKeySize()
        {
            throw Error.NotSupported_CreateKey();
        }

        // Gets the seed size for creating a libsodium key.
        internal virtual int GetSeedSize()
        {
            throw Error.NotSupported_CreateKey();
        }

        // Converts a libsodium secret key into a key blob.
        internal virtual bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            throw Error.NotSupported_ExportKey();
        }

        // Converts a libsodium public key into a key blob.
        internal virtual bool TryExportPublicKey(
            PublicKey publicKey,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            throw Error.NotSupported_ExportKey();
        }

        // Converts a key blob into a libsodium secret key.
        internal virtual bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            throw Error.NotSupported_ImportKey();
        }

        // Converts a key blob into a libsodium public key.
        internal virtual bool TryImportPublicKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out PublicKey publicKey)
        {
            throw Error.NotSupported_ImportKey();
        }
    }
}
==== src/Cryptography/Argon2Parameters.cs ====
using System.Runtime.InteropServices;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Auto)]
    public struct Argon2Parameters
    {
        public int DegreeOfParallelism;
        public long MemorySize;
        public long NumberOfPasses;
    }
}
==== src/Cryptography/Argon2id.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  Argon2id
    //
    //  References
    //
    //      Argon2: the memory-hard function for password hashing and other
    //          applications
    //
    //      RFC 9106 - Argon2 Memory-Hard Function for Password Hashing and
    //          Proof-of-Work Applications
    //
    //  Parameters
    //
    //      Password Size - Any length from 0 to 2^32-1 bytes. (A Span<byte> can
    //          hold only up to 2^31-1 bytes.)
    //
    //      Nonce Length - Any length from 8 to 2^32-1 bytes. A length of
    //          16 bytes is recommended for password hashing and the only value
    //          accepted by libsodium.
    //
    //      Degree of Parallelism (p) - Any integer value from 1 to 2**24-1.
    //          libsodium does not accept this parameter and always uses a
    //          default value of 1.
    //
    //      Memory Size (m) - Any integer number of kibibytes from 8*p to
    //          2^32-1. libsodium accepts this parameter as the 'memlimit'
    //          argument (in bytes rather than kibibytes).
    //
    //      Number of Passes (t) - Any integer number from 1 to 2^32-1.
    //          libsodium accepts this parameter as the 'opslimit' argument.
    //
    //      Tag Length (T) - Any integer number of bytes from 4 to 2^32-1.
    //          libsodium requires this parameter to be at least 16 bytes.
    //
    //  Recommended Parameters
    //
    //      RFC 9106, Section 4, suggests the following settings:
    //
    //      | Scenario                                 | Lanes | RAM   |
    //      | ---------------------------------------- | ----- | ------|
    //      | Backend server authentication            |     8 | 4 GiB |
    //      | Key derivation for hard-drive encryption |     4 | 6 GiB |
    //      | Frontend server authentication           |     4 | 1 GiB |
    //
    //      Additionally, RFC 9106, Section 4, recommends the following general
    //      parameter sets for practical use. Note, however, that libsodium does
    //      not support the recommended p=4 lanes.
    //
    //      | Recommendation | p | m             | t |
    //      | -------------- | - | ------------- | - |
    //      | First Option   | 4 | 2^21  (2 GiB) | 1 |
    //      | Second Option  | 4 | 2^16 (64 MiB) | 3 |
    //
    //      libsodium includes the following three parameter sets:
    //
    //      | Strength      | opslimit | memlimit              | p | m    | t |
    //      | ------------- | -------- | --------------------- | - | ---- | - |
    //      | "Interactive" | 2        | 2^26 bytes   (64 MiB) | 1 | 2^16 | 2 |
    //      | "Moderate"    | 3        | 2^28 bytes  (256 MiB) | 1 | 2^18 | 3 |
    //      | "Sensitive"   | 4        | 2^30 bytes (1024 MiB) | 1 | 2^20 | 4 |
    //
    public sealed class Argon2id : PasswordBasedKeyDerivationAlgorithm
    {
        private static int s_selfTest;

        private readonly nuint _memLimit;
        private readonly ulong _opsLimit;

        public Argon2id(
            in Argon2Parameters parameters) : base(
            saltSize: crypto_pwhash_argon2id_SALTBYTES,
            maxCount: int.MaxValue)
        {
            int p = parameters.DegreeOfParallelism;
            long m = parameters.MemorySize;
            long t = parameters.NumberOfPasses;

            // checks from libsodium/crypto_pwhash/argon2/pwhash_argon2id.c
            if (p != 1)
            {
                throw Error.Argument_InvalidArgon2Parameters(nameof(parameters));
            }
            if (m < crypto_pwhash_argon2id_MEMLIMIT_MIN / 1024 ||
                m > (IntPtr.Size == sizeof(long) ? 4398046510080 / 1024 : 2147483648 / 1024))
            {
                throw Error.Argument_InvalidArgon2Parameters(nameof(parameters));
            }
            if (t < crypto_pwhash_argon2id_OPSLIMIT_MIN ||
                t > crypto_pwhash_argon2id_OPSLIMIT_MAX)
            {
                throw Error.Argument_InvalidArgon2Parameters(nameof(parameters));
            }

            _memLimit = (nuint)(m * 1024);
            _opsLimit = (ulong)t;

            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal void GetParameters(
            out Argon2Parameters parameters)
        {
            parameters.DegreeOfParallelism = 1;
            parameters.MemorySize = (long)_memLimit / 1024;
            parameters.NumberOfPasses = (long)_opsLimit;
        }

        internal override unsafe bool TryDeriveBytesCore(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            Span<byte> bytes)
        {
            Debug.Assert(salt.Length == crypto_pwhash_argon2id_SALTBYTES);

            const int MinCount = crypto_pwhash_argon2id_BYTES_MIN;
            bool min = bytes.Length < MinCount;
            byte* temp = stackalloc byte[MinCount];

            try
            {
                fixed (byte* @in = password)
                fixed (byte* salt_ = salt)
                fixed (byte* @out = bytes)
                {
                    int error = crypto_pwhash_argon2id(
                        min ? temp : @out,
                        (ulong)(min ? MinCount : bytes.Length),
                        (sbyte*)@in,
                        (ulong)password.Length,
                        salt_,
                        _opsLimit,
                        _memLimit,
                        crypto_pwhash_argon2id_ALG_ARGON2ID13);

                    if (min)
                    {
                        Unsafe.CopyBlockUnaligned(@out, temp, (uint)bytes.Length);
                    }

                    return error == 0;
                }
            }
            finally
            {
                Unsafe.InitBlockUnaligned(temp, 0, MinCount);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_pwhash_argon2id_alg_argon2id13() != crypto_pwhash_argon2id_ALG_ARGON2ID13) ||
                (crypto_pwhash_argon2id_bytes_max() != uint.MaxValue) ||
                (crypto_pwhash_argon2id_bytes_min() != crypto_pwhash_argon2id_BYTES_MIN) ||
                (crypto_pwhash_argon2id_memlimit_max() != (nuint)(IntPtr.Size == sizeof(long) ? 4398046510080 : 2147483648)) ||
                (crypto_pwhash_argon2id_memlimit_min() != crypto_pwhash_argon2id_MEMLIMIT_MIN) ||
                (crypto_pwhash_argon2id_opslimit_max() != crypto_pwhash_argon2id_OPSLIMIT_MAX) ||
                (crypto_pwhash_argon2id_opslimit_min() != crypto_pwhash_argon2id_OPSLIMIT_MIN) ||
                (crypto_pwhash_argon2id_saltbytes() != crypto_pwhash_argon2id_SALTBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Blake2b.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  BLAKE2b (unkeyed)
    //
    //  References:
    //
    //      RFC 7693 - The BLAKE2 Cryptographic Hash and Message Authentication
    //          Code (MAC)
    //
    //  Parameters:
    //
    //      Input Size - Between 0 and 2^128-1 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Hash Size - Between 1 and 64 bytes. For 128 bits of security, the
    //          output length should not be less than 32 bytes (BLAKE2b-256).
    //
    public sealed class Blake2b : HashAlgorithm
    {
        public static readonly int MinHashSize = 32;
        public static readonly int MaxHashSize = crypto_generichash_blake2b_BYTES_MAX;

        private static int s_selfTest;

        public Blake2b() : this(
            hashSize: crypto_generichash_blake2b_BYTES)
        {
        }

        public Blake2b(int hashSize) : base(
            hashSize: hashSize)
        {
            if (hashSize < MinHashSize || hashSize > MaxHashSize)
            {
                throw Error.ArgumentOutOfRange_HashSize(nameof(hashSize), hashSize, MinHashSize, MaxHashSize);
            }
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal unsafe override void FinalizeCore(
            ref IncrementalHashState state,
            Span<byte> hash)
        {
            Debug.Assert(hash.Length >= crypto_generichash_blake2b_BYTES_MIN);
            Debug.Assert(hash.Length <= crypto_generichash_blake2b_BYTES_MAX);

            fixed (crypto_generichash_blake2b_state* state_ = &state.blake2b)
            fixed (byte* @out = hash)
            {
                int error = crypto_generichash_blake2b_final(
                    state_,
                    @out,
                    (nuint)hash.Length);

                Debug.Assert(error == 0);
            }
        }

        internal unsafe override void InitializeCore(
            out IncrementalHashState state)
        {
            Debug.Assert(HashSize >= crypto_generichash_blake2b_BYTES_MIN);
            Debug.Assert(HashSize <= crypto_generichash_blake2b_BYTES_MAX);

            fixed (crypto_generichash_blake2b_state* state_ = &state.blake2b)
            {
                int error = crypto_generichash_blake2b_init(
                    state_,
                    IntPtr.Zero,
                    0,
                    (nuint)HashSize);

                Debug.Assert(error == 0);
            }
        }

        internal unsafe override void UpdateCore(
            ref IncrementalHashState state,
            ReadOnlySpan<byte> data)
        {
            fixed (crypto_generichash_blake2b_state* state_ = &state.blake2b)
            fixed (byte* @in = data)
            {
                int error = crypto_generichash_blake2b_update(
                    state_,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        private protected unsafe override void HashCore(
            ReadOnlySpan<byte> data,
            Span<byte> hash)
        {
            Debug.Assert(hash.Length >= crypto_generichash_blake2b_BYTES_MIN);
            Debug.Assert(hash.Length <= crypto_generichash_blake2b_BYTES_MAX);

            fixed (byte* @out = hash)
            fixed (byte* @in = data)
            {
                int error = crypto_generichash_blake2b(
                    @out,
                    (nuint)hash.Length,
                    @in,
                    (ulong)data.Length,
                    IntPtr.Zero,
                    0);

                Debug.Assert(error == 0);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_generichash_blake2b_bytes() != crypto_generichash_blake2b_BYTES) ||
                (crypto_generichash_blake2b_bytes_max() != crypto_generichash_blake2b_BYTES_MAX) ||
                (crypto_generichash_blake2b_bytes_min() != crypto_generichash_blake2b_BYTES_MIN) ||
                (crypto_generichash_blake2b_statebytes() != (nuint)Unsafe.SizeOf<crypto_generichash_blake2b_state>()))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Blake2bMac.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  BLAKE2b (keyed)
    //
    //  References:
    //
    //      RFC 7693 - The BLAKE2 Cryptographic Hash and Message Authentication
    //          Code (MAC)
    //
    //  Parameters:
    //
    //      Key Size - Between 0 and 64 bytes. libsodium recommends a default
    //          size of 32 bytes and a minimum size of 16 bytes.
    //
    //      Input Size - Between 0 and 2^128-1 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      MAC Size - Between 1 and 64 bytes. libsodium recommends a default
    //          size of 32 bytes and a minimum size of 16 bytes.
    //
    public sealed class Blake2bMac : MacAlgorithm
    {
        public static readonly int MinKeySize = crypto_generichash_blake2b_KEYBYTES_MIN;
        public static readonly int MaxKeySize = crypto_generichash_blake2b_KEYBYTES_MAX;
        public static readonly int MinMacSize = crypto_generichash_blake2b_BYTES_MIN;
        public static readonly int MaxMacSize = crypto_generichash_blake2b_BYTES_MAX;

        private const uint NSecBlobHeader = 0xDE6245DE;

        private static int s_selfTest;

        public Blake2bMac() : this(
            keySize: crypto_generichash_blake2b_KEYBYTES,
            macSize: crypto_generichash_blake2b_BYTES)
        {
        }

        public Blake2bMac(int keySize, int macSize) : base(
            keySize: keySize,
            macSize: macSize)
        {
            if (keySize < MinKeySize || keySize > MaxKeySize)
            {
                throw Error.ArgumentOutOfRange_KeySize(nameof(keySize), keySize, MinKeySize, MaxKeySize);
            }
            if (macSize < MinMacSize || macSize > MaxMacSize)
            {
                throw Error.ArgumentOutOfRange_MacSize(nameof(macSize), macSize, MaxMacSize, MaxMacSize);
            }
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            Debug.Assert(seed.Length >= crypto_generichash_blake2b_KEYBYTES_MIN);
            Debug.Assert(seed.Length <= crypto_generichash_blake2b_KEYBYTES_MAX);

            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        internal unsafe override void FinalizeCore(
            ref IncrementalMacState state,
            Span<byte> mac)
        {
            Debug.Assert(mac.Length >= crypto_generichash_blake2b_BYTES_MIN);
            Debug.Assert(mac.Length <= crypto_generichash_blake2b_BYTES_MAX);

            fixed (crypto_generichash_blake2b_state* state_ = &state.blake2b)
            fixed (byte* @out = mac)
            {
                int error = crypto_generichash_blake2b_final(
                    state_,
                    @out,
                    (nuint)mac.Length);

                Debug.Assert(error == 0);
            }
        }

        internal override int GetSeedSize()
        {
            return KeySize;
        }

        internal unsafe override void InitializeCore(
            SecureMemoryHandle keyHandle,
            out IncrementalMacState state)
        {
            Debug.Assert(keyHandle.Size >= crypto_generichash_blake2b_KEYBYTES_MIN);
            Debug.Assert(keyHandle.Size <= crypto_generichash_blake2b_KEYBYTES_MAX);
            Debug.Assert(MacSize >= crypto_generichash_blake2b_BYTES_MIN);
            Debug.Assert(MacSize <= crypto_generichash_blake2b_BYTES_MAX);

            fixed (crypto_generichash_blake2b_state* state_ = &state.blake2b)
            {
                int error = crypto_generichash_blake2b_init(
                    state_,
                    keyHandle,
                    (nuint)keyHandle.Size,
                    (nuint)MacSize);

                Debug.Assert(error == 0);
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, KeySize, MacSize, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(KeySize, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, KeySize, MacSize, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal unsafe override void UpdateCore(
            ref IncrementalMacState state,
            ReadOnlySpan<byte> data)
        {
            fixed (crypto_generichash_blake2b_state* state_ = &state.blake2b)
            fixed (byte* @in = data)
            {
                int error = crypto_generichash_blake2b_update(
                    state_,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        private protected unsafe override void MacCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> data,
            Span<byte> mac)
        {
            Debug.Assert(keyHandle.Size >= crypto_generichash_blake2b_KEYBYTES_MIN);
            Debug.Assert(keyHandle.Size <= crypto_generichash_blake2b_KEYBYTES_MAX);
            Debug.Assert(mac.Length >= crypto_generichash_blake2b_BYTES_MIN);
            Debug.Assert(mac.Length <= crypto_generichash_blake2b_BYTES_MAX);

            fixed (byte* @out = mac)
            fixed (byte* @in = data)
            {
                int error = crypto_generichash_blake2b(
                    @out,
                    (nuint)mac.Length,
                    @in,
                    (ulong)data.Length,
                    keyHandle,
                    (nuint)keyHandle.Size);

                Debug.Assert(error == 0);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_generichash_blake2b_bytes() != crypto_generichash_blake2b_BYTES) ||
                (crypto_generichash_blake2b_bytes_max() != crypto_generichash_blake2b_BYTES_MAX) ||
                (crypto_generichash_blake2b_bytes_min() != crypto_generichash_blake2b_BYTES_MIN) ||
                (crypto_generichash_blake2b_keybytes() != crypto_generichash_blake2b_KEYBYTES) ||
                (crypto_generichash_blake2b_keybytes_max() != crypto_generichash_blake2b_KEYBYTES_MAX) ||
                (crypto_generichash_blake2b_keybytes_min() != crypto_generichash_blake2b_KEYBYTES_MIN) ||
                (crypto_generichash_blake2b_statebytes() != (nuint)Unsafe.SizeOf<crypto_generichash_blake2b_state>()))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/ChaCha20Poly1305.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  ChaCha20-Poly1305
    //
    //      Authenticated Encryption with Associated Data (AEAD) algorithm
    //      based the ChaCha20 stream cipher and the Poly1305 authenticator
    //
    //  References:
    //
    //      RFC 8439 - ChaCha20 and Poly1305 for IETF Protocols
    //
    //      RFC 5116 - An Interface and Algorithms for Authenticated Encryption
    //
    //  Parameters:
    //
    //      Key Size - 32 bytes.
    //
    //      Nonce Size - 12 bytes, i.e., what libsodium calls the IETF variant
    //          of ChaCha20-Poly1305.
    //
    //      Tag Size - 16 bytes.
    //
    //      Plaintext Size - Between 0 and 2^38-64 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Associated Data Size - Between 0 and 2^64-1 bytes.
    //
    //      Ciphertext Size - The ciphertext always has the size of the
    //          plaintext plus the tag size.
    //
    public sealed class ChaCha20Poly1305 : AeadAlgorithm
    {
        private const uint NSecBlobHeader = 0xDE6143DE;

        private static int s_selfTest;

        public ChaCha20Poly1305() : base(
            keySize: crypto_aead_chacha20poly1305_ietf_KEYBYTES,
            nonceSize: crypto_aead_chacha20poly1305_ietf_NPUBBYTES,
            tagSize: crypto_aead_chacha20poly1305_ietf_ABYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            Debug.Assert(seed.Length == crypto_aead_chacha20poly1305_ietf_KEYBYTES);

            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        private protected unsafe override void EncryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_chacha20poly1305_ietf_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
            Debug.Assert(ciphertext.Length == plaintext.Length + crypto_aead_chacha20poly1305_ietf_ABYTES);

            fixed (byte* c = ciphertext)
            fixed (byte* m = plaintext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_chacha20poly1305_ietf_encrypt(
                    c,
                    out ulong clen_p,
                    m,
                    (ulong)plaintext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    null,
                    n,
                    keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)ciphertext.Length == clen_p);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_aead_chacha20poly1305_ietf_KEYBYTES;
        }

        private protected unsafe override bool DecryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext,
            Span<byte> plaintext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_chacha20poly1305_ietf_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
            Debug.Assert(plaintext.Length == ciphertext.Length - crypto_aead_chacha20poly1305_ietf_ABYTES);

            fixed (byte* m = plaintext)
            fixed (byte* c = ciphertext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_chacha20poly1305_ietf_decrypt(
                    m,
                    out ulong mlen_p,
                    null,
                    c,
                    (ulong)ciphertext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    n,
                    keyHandle);

                // libsodium clears plaintext if decryption fails

                Debug.Assert(error != 0 || (ulong)plaintext.Length == mlen_p);
                return error == 0;
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, crypto_aead_chacha20poly1305_ietf_KEYBYTES, crypto_aead_chacha20poly1305_ietf_ABYTES, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(crypto_aead_chacha20poly1305_ietf_KEYBYTES, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, crypto_aead_chacha20poly1305_ietf_KEYBYTES, crypto_aead_chacha20poly1305_ietf_ABYTES, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static void SelfTest()
        {
            if ((crypto_aead_chacha20poly1305_ietf_abytes() != crypto_aead_chacha20poly1305_ietf_ABYTES) ||
                (crypto_aead_chacha20poly1305_ietf_keybytes() != crypto_aead_chacha20poly1305_ietf_KEYBYTES) ||
                (crypto_aead_chacha20poly1305_ietf_npubbytes() != crypto_aead_chacha20poly1305_ietf_NPUBBYTES) ||
                (crypto_aead_chacha20poly1305_ietf_nsecbytes() != crypto_aead_chacha20poly1305_ietf_NSECBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Ed25519.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  Ed25519
    //
    //      Digital Signature Algorithm based on the edwards25519 curve in
    //      pure mode (PureEdDSA)
    //
    //  References:
    //
    //      RFC 8032 - Edwards-Curve Digital Signature Algorithm (EdDSA)
    //
    //      RFC 5958 - Asymmetric Key Packages
    //
    //      RFC 8410 - Algorithm Identifiers for Ed25519, Ed448, X25519, and
    //          X448 for Use in the Internet X.509 Public Key Infrastructure
    //
    //  Parameters:
    //
    //      Private Key Size - The private key is 32 bytes (256 bits). However,
    //          the libsodium representation of a private key is 64 bytes. We
    //          expose private keys as 32-byte byte strings and internally
    //          convert from/to the libsodium format as necessary.
    //
    //      Public Key Size - 32 bytes.
    //
    //      Signature Size - 64 bytes.
    //
    public sealed class Ed25519 : SignatureAlgorithm
    {
        private static readonly PrivateKeyFormatter s_nsecPrivateKeyFormatter = new Ed25519PrivateKeyFormatter(new byte[] { 0xDE, 0x64, 0x42, 0xDE, crypto_sign_ed25519_SEEDBYTES, 0, crypto_sign_ed25519_BYTES, 0 });

        private static readonly PublicKeyFormatter s_nsecPublicKeyFormatter = new Ed25519PublicKeyFormatter(new byte[] { 0xDE, 0x65, 0x42, 0xDE, crypto_sign_ed25519_PUBLICKEYBYTES, 0, crypto_sign_ed25519_BYTES, 0 });

        private static readonly PrivateKeyFormatter s_pkixPrivateKeyFormatter = new Ed25519PrivateKeyFormatter(new byte[]
        {
            // +-- SEQUENCE (3 elements)
            //     +-- INTEGER 0
            //     +-- SEQUENCE (1 element)
            //     |   +-- OBJECT IDENTIFIER 1.3.101.112
            //     +-- OCTET STRING (1 element)
            //         +-- OCTET STRING (32 bytes)
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        });

        private static readonly PublicKeyFormatter s_pkixPublicKeyFormatter = new Ed25519PublicKeyFormatter(new byte[]
        {
            // +-- SEQUENCE (2 elements)
            //     +-- SEQUENCE (1 element)
            //     |   +-- OBJECT IDENTIFIER 1.3.101.112
            //     +-- BIT STRING (256 bits)
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65,
            0x70, 0x03, 0x21, 0x00,
        });

        private static readonly PrivateKeyFormatter s_rawPrivateKeyFormatter = new Ed25519PrivateKeyFormatter(Array.Empty<byte>());

        private static readonly PublicKeyFormatter s_rawPublicKeyFormatter = new Ed25519PublicKeyFormatter(Array.Empty<byte>());

        private static int s_selfTest;

        public Ed25519() : base(
            privateKeySize: crypto_sign_ed25519_SEEDBYTES,
            publicKeySize: crypto_sign_ed25519_PUBLICKEYBYTES,
            signatureSize: crypto_sign_ed25519_BYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override unsafe void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(seed.Length == crypto_sign_ed25519_SEEDBYTES);

            publicKey = new PublicKey(this);
            keyHandle = SecureMemoryHandle.Create(crypto_sign_ed25519_SECRETKEYBYTES);

            fixed (PublicKeyBytes* pk = publicKey)
            fixed (byte* seed_ = seed)
            {
                int error = crypto_sign_ed25519_seed_keypair(pk, keyHandle, seed_);

                Debug.Assert(error == 0);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_sign_ed25519_SEEDBYTES;
        }

        private protected unsafe override void SignCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> data,
            Span<byte> signature)
        {
            Debug.Assert(keyHandle.Size == crypto_sign_ed25519_SECRETKEYBYTES);
            Debug.Assert(signature.Length == crypto_sign_ed25519_BYTES);

            fixed (byte* sig = signature)
            fixed (byte* m = data)
            {
                int error = crypto_sign_ed25519_detached(
                    sig,
                    out ulong signatureLength,
                    m,
                    (ulong)data.Length,
                    keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)signature.Length == signatureLength);
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawPrivateKey => s_rawPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecPrivateKey => s_nsecPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.PkixPrivateKey => s_pkixPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.PkixPrivateKeyText => s_pkixPrivateKeyFormatter.TryExportText(keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryExportPublicKey(
            PublicKey publicKey,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawPublicKey => s_rawPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                KeyBlobFormat.NSecPublicKey => s_nsecPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                KeyBlobFormat.PkixPublicKey => s_pkixPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                KeyBlobFormat.PkixPublicKeyText => s_pkixPublicKeyFormatter.TryExportText(in publicKey.GetPinnableReference(), blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = new PublicKey(this);

            return format switch
            {
                KeyBlobFormat.RawPrivateKey => s_rawPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                KeyBlobFormat.NSecPrivateKey => s_nsecPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPrivateKey => s_pkixPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPrivateKeyText => s_pkixPrivateKeyFormatter.TryImportText(blob, out keyHandle, out publicKey.GetPinnableReference()),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportPublicKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out PublicKey publicKey)
        {
            publicKey = new PublicKey(this);

            return format switch
            {
                KeyBlobFormat.RawPublicKey => s_rawPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                KeyBlobFormat.NSecPublicKey => s_nsecPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPublicKey => s_pkixPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPublicKeyText => s_pkixPublicKeyFormatter.TryImportText(blob, out publicKey.GetPinnableReference()),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private protected unsafe override bool VerifyCore(
            in PublicKeyBytes publicKeyBytes,
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(signature.Length == crypto_sign_ed25519_BYTES);

            fixed (byte* sig = signature)
            fixed (byte* m = data)
            fixed (PublicKeyBytes* pk = &publicKeyBytes)
            {
                int error = crypto_sign_ed25519_verify_detached(
                    sig,
                    m,
                    (ulong)data.Length,
                    pk);

                return error == 0;
            }
        }

        private static void SelfTest()
        {
            if ((crypto_sign_ed25519_bytes() != crypto_sign_ed25519_BYTES) ||
                (crypto_sign_ed25519_publickeybytes() != crypto_sign_ed25519_PUBLICKEYBYTES) ||
                (crypto_sign_ed25519_secretkeybytes() != crypto_sign_ed25519_SECRETKEYBYTES) ||
                (crypto_sign_ed25519_seedbytes() != crypto_sign_ed25519_SEEDBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Ed25519ph.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  Ed25519ph
    //
    //      Digital Signature Algorithm based on the edwards25519 curve in
    //      pre-hash mode (HashEdDSA)
    //
    //  References:
    //
    //      RFC 8032 - Edwards-Curve Digital Signature Algorithm (EdDSA)
    //
    //  Parameters:
    //
    //      Private Key Size - The private key is 32 bytes (256 bits). However,
    //          the libsodium representation of a private key is 64 bytes. We
    //          expose private keys as 32-byte byte strings and internally
    //          convert from/to the libsodium format as necessary.
    //
    //      Public Key Size - 32 bytes.
    //
    //      Signature Size - 64 bytes.
    //
    public sealed class Ed25519ph : SignatureAlgorithm2
    {
        private static readonly PrivateKeyFormatter s_nsecPrivateKeyFormatter = new Ed25519PrivateKeyFormatter(new byte[] { 0xDE, 0x64, 0x48, 0xDE, crypto_sign_ed25519_SEEDBYTES, 0, crypto_sign_ed25519_BYTES, 0 });

        private static readonly PublicKeyFormatter s_nsecPublicKeyFormatter = new Ed25519PublicKeyFormatter(new byte[] { 0xDE, 0x65, 0x48, 0xDE, crypto_sign_ed25519_PUBLICKEYBYTES, 0, crypto_sign_ed25519_BYTES, 0 });

        private static readonly PrivateKeyFormatter s_rawPrivateKeyFormatter = new Ed25519PrivateKeyFormatter(Array.Empty<byte>());

        private static readonly PublicKeyFormatter s_rawPublicKeyFormatter = new Ed25519PublicKeyFormatter(Array.Empty<byte>());

        private static int s_selfTest;

        public Ed25519ph() : base(
            privateKeySize: crypto_sign_ed25519_SEEDBYTES,
            publicKeySize: crypto_sign_ed25519_PUBLICKEYBYTES,
            signatureSize: crypto_sign_ed25519_BYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override unsafe void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(seed.Length == crypto_sign_ed25519_SEEDBYTES);

            publicKey = new PublicKey(this);
            keyHandle = SecureMemoryHandle.Create(crypto_sign_ed25519_SECRETKEYBYTES);

            fixed (PublicKeyBytes* pk = publicKey)
            fixed (byte* seed_ = seed)
            {
                int error = crypto_sign_ed25519_seed_keypair(pk, keyHandle, seed_);

                Debug.Assert(error == 0);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_sign_ed25519_SEEDBYTES;
        }

        private protected unsafe override void SignCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> data,
            Span<byte> signature)
        {
            Debug.Assert(keyHandle.Size == crypto_sign_ed25519_SECRETKEYBYTES);
            Debug.Assert(signature.Length == crypto_sign_ed25519_BYTES);

            fixed (byte* sig = signature)
            fixed (byte* m = data)
            {
                crypto_sign_ed25519ph_state state;

                crypto_sign_ed25519ph_init(
                    &state);

                crypto_sign_ed25519ph_update(
                    &state,
                    m,
                    (ulong)data.Length);

                int error = crypto_sign_ed25519ph_final_create(
                     &state,
                     sig,
                     out ulong signatureLength,
                     keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)signature.Length == signatureLength);
            }
        }

        private protected unsafe override bool VerifyCore(
            in PublicKeyBytes publicKeyBytes,
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(signature.Length == crypto_sign_ed25519_BYTES);

            fixed (byte* sig = signature)
            fixed (byte* m = data)
            fixed (PublicKeyBytes* pk = &publicKeyBytes)
            {
                crypto_sign_ed25519ph_state state;

                crypto_sign_ed25519ph_init(
                    &state);

                crypto_sign_ed25519ph_update(
                    &state,
                    m,
                    (ulong)data.Length);

                int error = crypto_sign_ed25519ph_final_verify(
                    &state,
                    sig,
                    pk);

                return error == 0;
            }
        }

        internal unsafe override void InitializeCore(
            out IncrementalSignatureState state)
        {
            fixed (crypto_sign_ed25519ph_state* state_ = &state.ed25519ph)
            {
                int error = crypto_sign_ed25519ph_init(state_);

                Debug.Assert(error == 0);
            }
        }

        internal unsafe override void UpdateCore(
            ref IncrementalSignatureState state,
            ReadOnlySpan<byte> data)
        {
            fixed (crypto_sign_ed25519ph_state* state_ = &state.ed25519ph)
            fixed (byte* @in = data)
            {
                int error = crypto_sign_ed25519ph_update(
                    state_,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        internal unsafe override void FinalSignCore(
            ref IncrementalSignatureState state,
            SecureMemoryHandle keyHandle,
            Span<byte> signature)
        {
            Debug.Assert(keyHandle.Size == crypto_sign_ed25519_SECRETKEYBYTES);
            Debug.Assert(signature.Length == crypto_sign_ed25519_BYTES);

            fixed (crypto_sign_ed25519ph_state* state_ = &state.ed25519ph)
            fixed (byte* sig = signature)
            {
                int error = crypto_sign_ed25519ph_final_create(
                    state_,
                    sig,
                    out ulong signatureLength,
                    keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)signature.Length == signatureLength);
            }
        }

        internal unsafe override bool FinalVerifyCore(
            ref IncrementalSignatureState state,
            in PublicKeyBytes publicKeyBytes,
            ReadOnlySpan<byte> signature)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(signature.Length == crypto_sign_ed25519_BYTES);

            fixed (crypto_sign_ed25519ph_state* state_ = &state.ed25519ph)
            fixed (byte* sig = signature)
            fixed (PublicKeyBytes* pk = &publicKeyBytes)
            {
                int error = crypto_sign_ed25519ph_final_verify(
                    state_,
                    sig,
                    pk);

                return error == 0;
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawPrivateKey => s_rawPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecPrivateKey => s_nsecPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryExportPublicKey(
            PublicKey publicKey,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawPublicKey => s_rawPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                KeyBlobFormat.NSecPublicKey => s_nsecPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = new PublicKey(this);

            return format switch
            {
                KeyBlobFormat.RawPrivateKey => s_rawPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                KeyBlobFormat.NSecPrivateKey => s_nsecPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportPublicKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out PublicKey publicKey)
        {
            publicKey = new PublicKey(this);

            return format switch
            {
                KeyBlobFormat.RawPublicKey => s_rawPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                KeyBlobFormat.NSecPublicKey => s_nsecPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static void SelfTest()
        {
            if ((crypto_sign_ed25519_bytes() != crypto_sign_ed25519_BYTES) ||
                (crypto_sign_ed25519_publickeybytes() != crypto_sign_ed25519_PUBLICKEYBYTES) ||
                (crypto_sign_ed25519_secretkeybytes() != crypto_sign_ed25519_SECRETKEYBYTES) ||
                (crypto_sign_ed25519_seedbytes() != crypto_sign_ed25519_SEEDBYTES) ||
                (crypto_sign_ed25519ph_statebytes() != (nuint)Unsafe.SizeOf<crypto_sign_ed25519ph_state>()))                
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Error.cs ====
using System;
using System.Reflection;
using System.Resources;
using System.Security.Cryptography;

namespace NSec.Cryptography
{
    internal static class Error
    {
        private static ResourceManager? s_resourceManager;

        private static ResourceManager ResourceManager => s_resourceManager ??= new ResourceManager(typeof(Error).FullName!, typeof(Error).GetTypeInfo().Assembly);

        internal static ArgumentException Argument_BadBase16Length(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_BadBase16Length)), paramName);
        }

        internal static ArgumentException Argument_BadBase32Length(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_BadBase32Length)), paramName);
        }

        internal static ArgumentException Argument_BadBase64Length(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_BadBase64Length)), paramName);
        }

        internal static ArgumentException Argument_CiphertextLength(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_CiphertextLength)), paramName);
        }

        internal static ArgumentException Argument_DeriveInvalidCount(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_DeriveInvalidCount))!, arg0), paramName);
        }

        internal static ArgumentException Argument_DestinationTooShort(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_DestinationTooShort)), paramName);
        }

        internal static ArgumentException Argument_FormatNotSupported(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_FormatNotSupported))!, arg0), paramName);
        }

        internal static ArgumentException Argument_HashLength(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_HashLength))!, arg0), paramName);
        }

        internal static ArgumentException Argument_InvalidArgon2Parameters(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_InvalidArgon2Parameters)), paramName);
        }

        internal static ArgumentException Argument_InvalidPbkdf2Parameters(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_InvalidPbkdf2Parameters)), paramName);
        }

        internal static ArgumentException Argument_InvalidPrkLength(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_InvalidPrkLength))!, arg0), paramName);
        }

        internal static ArgumentException Argument_InvalidPrkLengthExact(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_InvalidPrkLengthExact))!, arg0), paramName);
        }

        internal static ArgumentException Argument_InvalidScryptParameters(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_InvalidScryptParameters)), paramName);
        }

        internal static ArgumentException Argument_KeyAlgorithmMismatch(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_KeyAlgorithmMismatch))!, arg0), paramName);
        }

        internal static ArgumentException Argument_MacKeyRequired(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_MacKeyRequired)), paramName);
        }

        internal static ArgumentException Argument_MacLength(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_MacLength))!, arg0), paramName);
        }

        internal static ArgumentException Argument_MinMaxValue(
            string paramName,
            object? arg0,
            object? arg1)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_MinMaxValue))!, arg0, arg1), paramName);
        }

        internal static ArgumentException Argument_NonceFixedCounterSize(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_NonceFixedCounterSize))!, arg0), paramName);
        }

        internal static ArgumentException Argument_NonceFixedSize(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_NonceFixedSize))!, arg0), paramName);
        }

        internal static ArgumentException Argument_NonceLength(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_NonceLength))!, arg0), paramName);
        }

        internal static ArgumentException Argument_NonceXorSize(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_NonceXorSize)), paramName);
        }

        internal static ArgumentException Argument_OverlapCiphertext(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_OverlapCiphertext)), paramName);
        }

        internal static ArgumentException Argument_OverlapInfo(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_OverlapInfo)), paramName);
        }

        internal static ArgumentException Argument_OverlapPlaintext(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_OverlapPlaintext)), paramName);
        }

        internal static ArgumentException Argument_OverlapPrk(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_OverlapPrk)), paramName);
        }

        internal static ArgumentException Argument_OverlapSalt(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_OverlapSalt)), paramName);
        }

        internal static ArgumentException Argument_PlaintextLength(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_PlaintextLength)), paramName);
        }

        internal static ArgumentException Argument_PlaintextTooLong(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_PlaintextTooLong))!, arg0), paramName);
        }

        internal static ArgumentException Argument_PublicKeyAlgorithmMismatch(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_PublicKeyAlgorithmMismatch))!, arg0), paramName);
        }

        internal static ArgumentException Argument_SaltLength(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_SaltLength))!, arg0), paramName);
        }

        internal static ArgumentException Argument_SaltLengthRange(
            string paramName,
            object? arg0,
            object? arg1)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_SaltLengthRange))!, arg0, arg1), paramName);
        }

        internal static ArgumentException Argument_SharedSecretLength(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_SharedSecretLength))!, arg0), paramName);
        }

        internal static ArgumentException Argument_SignatureKeyRequired(
            string paramName)
        {
            return new ArgumentException(ResourceManager.GetString(nameof(Argument_SignatureKeyRequired)), paramName);
        }

        internal static ArgumentException Argument_SignatureLength(
            string paramName,
            object? arg0)
        {
            return new ArgumentException(string.Format(ResourceManager.GetString(nameof(Argument_SignatureLength))!, arg0), paramName);
        }

        internal static ArgumentNullException ArgumentNull_Algorithm(
            string paramName)
        {
            return new ArgumentNullException(paramName, ResourceManager.GetString(nameof(ArgumentNull_Algorithm)));
        }

        internal static ArgumentNullException ArgumentNull_Key(
            string paramName)
        {
            return new ArgumentNullException(paramName, ResourceManager.GetString(nameof(ArgumentNull_Key)));
        }

        internal static ArgumentNullException ArgumentNull_Password(
            string paramName)
        {
            return new ArgumentNullException(paramName, ResourceManager.GetString(nameof(ArgumentNull_Password)));
        }

        internal static ArgumentNullException ArgumentNull_SharedSecret(
            string paramName)
        {
            return new ArgumentNullException(paramName, ResourceManager.GetString(nameof(ArgumentNull_SharedSecret)));
        }

        internal static ArgumentNullException ArgumentNull_String(
            string paramName)
        {
            return new ArgumentNullException(paramName, ResourceManager.GetString(nameof(ArgumentNull_String)));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_DeriveInvalidCount(
            string paramName,
            object? arg0)
        {
            return new ArgumentOutOfRangeException(paramName, string.Format(ResourceManager.GetString(nameof(ArgumentOutOfRange_DeriveInvalidCount))!, arg0));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_DeriveNegativeCount(
            string paramName)
        {
            return new ArgumentOutOfRangeException(paramName, ResourceManager.GetString(nameof(ArgumentOutOfRange_DeriveNegativeCount)));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_GenerateNegativeCount(
            string paramName)
        {
            return new ArgumentOutOfRangeException(paramName, ResourceManager.GetString(nameof(ArgumentOutOfRange_GenerateNegativeCount)));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_HashSize(
            string paramName,
            object? arg0,
            object? arg1,
            object? arg2)
        {
            return new ArgumentOutOfRangeException(paramName, string.Format(ResourceManager.GetString(nameof(ArgumentOutOfRange_HashSize))!, arg0, arg1, arg2));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_KeySize(
            string paramName,
            object? arg0,
            object? arg1,
            object? arg2)
        {
            return new ArgumentOutOfRangeException(paramName, string.Format(ResourceManager.GetString(nameof(ArgumentOutOfRange_KeySize))!, arg0, arg1, arg2));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_MacSize(
            string paramName,
            object? arg0,
            object? arg1,
            object? arg2)
        {
            return new ArgumentOutOfRangeException(paramName, string.Format(ResourceManager.GetString(nameof(ArgumentOutOfRange_MacSize))!, arg0, arg1, arg2));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_MustBePositive(
            string paramName,
            object? arg0)
        {
            return new ArgumentOutOfRangeException(paramName, string.Format(ResourceManager.GetString(nameof(ArgumentOutOfRange_MustBePositive))!, arg0));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_NonceAddend(
            string paramName)
        {
            return new ArgumentOutOfRangeException(paramName, ResourceManager.GetString(nameof(ArgumentOutOfRange_NonceAddend)));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_NonceCounterSize(
            string paramName,
            object? arg0)
        {
            return new ArgumentOutOfRangeException(paramName, string.Format(ResourceManager.GetString(nameof(ArgumentOutOfRange_NonceCounterSize))!, arg0));
        }

        internal static ArgumentOutOfRangeException ArgumentOutOfRange_NonceFixedCounterSize(
            string paramName,
            object? arg0)
        {
            return new ArgumentOutOfRangeException(paramName, string.Format(ResourceManager.GetString(nameof(ArgumentOutOfRange_NonceFixedCounterSize))!, arg0));
        }

        internal static CryptographicException Cryptographic_PasswordBasedKeyDerivationFailed()
        {
            return new CryptographicException(ResourceManager.GetString(nameof(Cryptographic_PasswordBasedKeyDerivationFailed)));
        }

        internal static FormatException Format_BadBase16()
        {
            return new FormatException(ResourceManager.GetString(nameof(Format_BadBase16)));
        }

        internal static FormatException Format_BadBase32()
        {
            return new FormatException(ResourceManager.GetString(nameof(Format_BadBase32)));
        }

        internal static FormatException Format_BadBase64()
        {
            return new FormatException(ResourceManager.GetString(nameof(Format_BadBase64)));
        }

        internal static FormatException Format_InvalidBlob()
        {
            return new FormatException(ResourceManager.GetString(nameof(Format_InvalidBlob)));
        }

        internal static InvalidOperationException InvalidOperation_AlreadyArchived()
        {
            return new InvalidOperationException(ResourceManager.GetString(nameof(InvalidOperation_AlreadyArchived)));
        }

        internal static InvalidOperationException InvalidOperation_ExportNotAllowed()
        {
            return new InvalidOperationException(ResourceManager.GetString(nameof(InvalidOperation_ExportNotAllowed)));
        }

        internal static InvalidOperationException InvalidOperation_InitializationFailed()
        {
            return new InvalidOperationException(ResourceManager.GetString(nameof(InvalidOperation_InitializationFailed)));
        }

        internal static InvalidOperationException InvalidOperation_InitializationFailed_VersionMismatch(
            object? arg0,
            object? arg1)
        {
            return new InvalidOperationException(string.Format(ResourceManager.GetString(nameof(InvalidOperation_InitializationFailed_VersionMismatch))!, arg0, arg1));
        }

        internal static InvalidOperationException InvalidOperation_InternalError()
        {
            return new InvalidOperationException(ResourceManager.GetString(nameof(InvalidOperation_InternalError)));
        }

        internal static InvalidOperationException InvalidOperation_NoPublicKey()
        {
            return new InvalidOperationException(ResourceManager.GetString(nameof(InvalidOperation_NoPublicKey)));
        }

        internal static InvalidOperationException InvalidOperation_UninitializedState()
        {
            return new InvalidOperationException(ResourceManager.GetString(nameof(InvalidOperation_UninitializedState)));
        }

        internal static NotSupportedException NotSupported_CreateKey()
        {
            return new NotSupportedException(ResourceManager.GetString(nameof(NotSupported_CreateKey)));
        }

        internal static NotSupportedException NotSupported_ExportKey()
        {
            return new NotSupportedException(ResourceManager.GetString(nameof(NotSupported_ExportKey)));
        }

        internal static NotSupportedException NotSupported_ImportKey()
        {
            return new NotSupportedException(ResourceManager.GetString(nameof(NotSupported_ImportKey)));
        }

        internal static NotSupportedException NotSupported_KeyConversion(
            object? arg0,
            object? arg1)
        {
            return new NotSupportedException(string.Format(ResourceManager.GetString(nameof(NotSupported_KeyConversion))!, arg0, arg1));
        }

        internal static NotSupportedException NotSupported_Operation()
        {
            return new NotSupportedException(ResourceManager.GetString(nameof(NotSupported_Operation)));
        }

        internal static OverflowException Overflow_NonceCounter()
        {
            return new OverflowException(ResourceManager.GetString(nameof(Overflow_NonceCounter)));
        }

        internal static PlatformNotSupportedException PlatformNotSupported_Aes256Gcm()
        {
            return new PlatformNotSupportedException(ResourceManager.GetString(nameof(PlatformNotSupported_Aes256Gcm)));
        }

        internal static PlatformNotSupportedException PlatformNotSupported_Initialization(
            Exception innerException)
        {
            return new PlatformNotSupportedException(ResourceManager.GetString(nameof(PlatformNotSupported_Initialization)), innerException);
        }
    }
}
==== src/Cryptography/Formatting/Armor.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace NSec.Cryptography.Formatting
{
    // RFC 7468
    internal static class Armor
    {
        public static void EncodeToUtf8(
            ReadOnlySpan<byte> bytes,
            ReadOnlySpan<byte> utf8BeginLabel,
            ReadOnlySpan<byte> utf8EndLabel,
            Span<byte> utf8)
        {
            Debug.Assert(utf8.Length == GetEncodedToUtf8Length(bytes.Length, utf8BeginLabel, utf8EndLabel));

            int remaining;
            int i = 0;
            int j = 0;

            utf8BeginLabel.CopyTo(utf8.Slice(j));
            j += utf8BeginLabel.Length;
            utf8[j++] = (byte)'\r';
            utf8[j++] = (byte)'\n';

            while ((remaining = bytes.Length - i) > 0)
            {
                System.Buffers.Text.Base64.EncodeToUtf8(
                    bytes.Slice(i, remaining <= 48 ? remaining : 48),
                    utf8.Slice(j),
                    out int consumed,
                    out int written,
                    isFinalBlock: true);
                i += consumed;
                j += written;
                utf8[j++] = (byte)'\r';
                utf8[j++] = (byte)'\n';
            }

            utf8EndLabel.CopyTo(utf8.Slice(j));
            j += utf8EndLabel.Length;
            utf8[j++] = (byte)'\r';
            utf8[j++] = (byte)'\n';

            Debug.Assert(i == bytes.Length);
            Debug.Assert(j == utf8.Length);
        }

        public static int GetEncodedToUtf8Length(
            int inputLength,
            ReadOnlySpan<byte> utf8BeginLabel,
            ReadOnlySpan<byte> utf8EndLabel)
        {
            int base64Utf8Length = System.Buffers.Text.Base64.GetMaxEncodedToUtf8Length(inputLength);
            int crlfCount = (base64Utf8Length + 63) / 64;

            return utf8BeginLabel.Length + 2 +
                   base64Utf8Length + crlfCount * 2 +
                   utf8EndLabel.Length + 2;
        }

        public static bool TryDecodeFromUtf8(
            ReadOnlySpan<byte> utf8,
            ReadOnlySpan<byte> utf8BeginLabel,
            ReadOnlySpan<byte> utf8EndLabel,
            Span<byte> bytes,
            out int written)
        {
            Debug.Assert(!utf8BeginLabel.IsEmpty && utf8BeginLabel[0] == '-');
            Debug.Assert(!utf8EndLabel.IsEmpty && utf8EndLabel[0] == '-');

            ref sbyte decodingMap = ref s_decodingMap[0];

            int padding = 0;
            int buffer = 0;
            int filled = 0;
            int i = 0;
            int j = 0;

            for (; i < utf8.Length; i++)
            {
                int ch = utf8[i];
                if (ch == ' ' || ch >= '\t' && ch <= '\r')
                {
                    continue;
                }
                break;
            }

            if (!utf8.Slice(i).StartsWith(utf8BeginLabel))
            {
                written = 0;
                return false;
            }
            i += utf8BeginLabel.Length;

            for (; i < utf8.Length; i++)
            {
                int ch = utf8[i];
                if (ch == ' ' || ch >= '\t' && ch <= '\r')
                {
                    continue;
                }
                int digit = Unsafe.Add(ref decodingMap, ch);
                if (digit < 0)
                {
                    break;
                }
                buffer = (buffer << 6) | digit;
                filled += 6;
                if (filled >= 8)
                {
                    if (j == bytes.Length)
                    {
                        written = 0;
                        return false;
                    }
                    bytes[j++] = (byte)((buffer >> (filled - 8)) & 255);
                    filled -= 8;
                }
            }

            for (; i < utf8.Length; i++)
            {
                int ch = utf8[i];
                if (ch == ' ' || ch >= '\t' && ch <= '\r')
                {
                    continue;
                }
                if (ch == '=')
                {
                    padding++;
                    filled += 6;
                    if (filled >= 8)
                    {
                        filled -= 8;
                    }
                    continue;
                }
                break;
            }

            if (!utf8.Slice(i).StartsWith(utf8EndLabel))
            {
                written = 0;
                return false;
            }
            i += utf8EndLabel.Length;

            for (; i < utf8.Length; i++)
            {
                int ch = utf8[i];
                if (ch == ' ' || ch >= '\t' && ch <= '\r')
                {
                    continue;
                }
                break;
            }

            if (i < utf8.Length || filled > 0 || padding > 2)
            {
                written = 0;
                return false;
            }

            Debug.Assert(i == utf8.Length);
            written = j;
            return true;
        }

        private static readonly sbyte[] s_decodingMap =
        {
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
            52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
            -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
            15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1,
            -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
            41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        };
    }
}
==== src/Cryptography/Formatting/Ed25519PrivateKeyFormatter.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal sealed class Ed25519PrivateKeyFormatter : PrivateKeyFormatter
    {
        public Ed25519PrivateKeyFormatter(byte[] blobHeader) : base(
            crypto_sign_ed25519_SEEDBYTES,
            blobHeader)
        {
        }

        protected unsafe override void Deserialize(
            ReadOnlySpan<byte> span,
            out SecureMemoryHandle? keyHandle,
            out PublicKeyBytes publicKeyBytes)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(span.Length == crypto_sign_ed25519_SEEDBYTES);

            keyHandle = SecureMemoryHandle.Create(crypto_sign_ed25519_SECRETKEYBYTES);

            fixed (PublicKeyBytes* pk = &publicKeyBytes)
            fixed (byte* seed_ = span)
            {
                int error = crypto_sign_ed25519_seed_keypair(pk, keyHandle, seed_);

                Debug.Assert(error == 0);
            }
        }

        protected unsafe override void Serialize(
            SecureMemoryHandle keyHandle,
            Span<byte> span)
        {
            Debug.Assert(keyHandle.Size == crypto_sign_ed25519_SECRETKEYBYTES);
            Debug.Assert(span.Length == crypto_sign_ed25519_SEEDBYTES);

            fixed (byte* seed_ = span)
            {
                int error = crypto_sign_ed25519_sk_to_seed(seed_, keyHandle);

                Debug.Assert(error == 0);
            }
        }
    }
}
==== src/Cryptography/Formatting/Ed25519PublicKeyFormatter.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal sealed class Ed25519PublicKeyFormatter : PublicKeyFormatter
    {
        public Ed25519PublicKeyFormatter(byte[] blobHeader) : base(
            crypto_sign_ed25519_PUBLICKEYBYTES,
            blobHeader)
        {
        }

        protected override void Deserialize(
            ReadOnlySpan<byte> span,
            out PublicKeyBytes publicKeyBytes)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(span.Length == crypto_sign_ed25519_PUBLICKEYBYTES);

            Unsafe.CopyBlockUnaligned(ref Unsafe.As<PublicKeyBytes, byte>(ref publicKeyBytes), ref Unsafe.AsRef(in span.GetPinnableReference()), crypto_sign_ed25519_PUBLICKEYBYTES);
        }

        protected override void Serialize(
            in PublicKeyBytes publicKeyBytes,
            Span<byte> span)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_sign_ed25519_PUBLICKEYBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(span.Length == crypto_sign_ed25519_PUBLICKEYBYTES);

            Unsafe.CopyBlockUnaligned(ref span.GetPinnableReference(), ref Unsafe.As<PublicKeyBytes, byte>(ref Unsafe.AsRef(in publicKeyBytes)), crypto_sign_ed25519_PUBLICKEYBYTES);
        }
    }
}
==== src/Cryptography/Formatting/NSecKeyFormatter.cs ====
using System;
using System.Buffers.Binary;
using System.Diagnostics;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal static class NSecKeyFormatter
    {
        public static bool TryExport(
            uint blobHeader,
            int keySize,
            int outputSize,
            SecureMemoryHandle keyHandle,
            Span<byte> blob,
            out int blobSize)
        {
            Debug.Assert(keyHandle.Size == keySize);

            blobSize = sizeof(uint) + sizeof(short) + sizeof(short) + keySize;

            if (blob.Length < blobSize)
            {
                return false;
            }

            BinaryPrimitives.WriteUInt32BigEndian(blob, blobHeader);
            BinaryPrimitives.WriteInt16LittleEndian(blob.Slice(sizeof(uint)), (short)keySize);
            BinaryPrimitives.WriteInt16LittleEndian(blob.Slice(sizeof(uint) + sizeof(short)), (short)outputSize);
            keyHandle.CopyTo(blob.Slice(sizeof(uint) + sizeof(short) + sizeof(short), keySize));
            return true;
        }

        public static bool TryImport(
            uint blobHeader,
            int keySize,
            int outputSize,
            ReadOnlySpan<byte> blob,
            out SecureMemoryHandle? keyHandle)
        {
            if (blob.Length != sizeof(uint) + sizeof(short) + sizeof(short) + keySize ||
                BinaryPrimitives.ReadUInt32BigEndian(blob) != blobHeader ||
                BinaryPrimitives.ReadInt16LittleEndian(blob.Slice(sizeof(uint))) != keySize ||
                BinaryPrimitives.ReadInt16LittleEndian(blob.Slice(sizeof(uint) + sizeof(short))) != outputSize)
            {
                keyHandle = default;
                return false;
            }

            keyHandle = SecureMemoryHandle.CreateFrom(blob.Slice(sizeof(uint) + sizeof(short) + sizeof(short), keySize));
            return true;
        }
    }
}
==== src/Cryptography/Formatting/PrivateKeyFormatter.cs ====
using System;
using System.Buffers;
using System.Diagnostics;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal abstract class PrivateKeyFormatter
    {
        private static readonly byte[] s_beginLabel =
        {
            // "-----BEGIN PRIVATE KEY-----"
            0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x42, 0x45, 0x47,
            0x49, 0x4E, 0x20, 0x50, 0x52, 0x49, 0x56, 0x41,
            0x54, 0x45, 0x20, 0x4B, 0x45, 0x59, 0x2D, 0x2D,
            0x2D, 0x2D, 0x2D,
        };

        private static readonly byte[] s_endLabel =
        {
            // "-----END PRIVATE KEY-----"
            0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x45, 0x4E, 0x44,
            0x20, 0x50, 0x52, 0x49, 0x56, 0x41, 0x54, 0x45,
            0x20, 0x4B, 0x45, 0x59, 0x2D, 0x2D, 0x2D, 0x2D,
            0x2D,
        };

        private readonly byte[] _blobHeader;
        private readonly int _blobSize;
        private readonly int _blobTextSize;
        private readonly int _keySize;

        public PrivateKeyFormatter(
            int keySize,
            byte[] blobHeader)
        {
            Debug.Assert(keySize > 0);

            _keySize = keySize;
            _blobHeader = blobHeader;
            _blobSize = blobHeader.Length + keySize;
            _blobTextSize = Armor.GetEncodedToUtf8Length(_blobSize, s_beginLabel, s_endLabel);
        }

        public bool TryExport(
            SecureMemoryHandle keyHandle,
            Span<byte> blob,
            out int blobSize)
        {
            blobSize = _blobSize;

            if (blob.Length < blobSize)
            {
                return false;
            }

            _blobHeader.CopyTo(blob);
            Serialize(keyHandle, blob.Slice(_blobHeader.Length, _keySize));
            return true;
        }

        public bool TryExportText(
            SecureMemoryHandle keyHandle,
            Span<byte> blob,
            out int blobSize)
        {
            blobSize = _blobTextSize;

            if (blob.Length < blobSize)
            {
                return false;
            }

            Span<byte> temp = stackalloc byte[_blobSize];
            try
            {
                _blobHeader.CopyTo(temp);
                Serialize(keyHandle, temp.Slice(_blobHeader.Length));

                Armor.EncodeToUtf8(temp, s_beginLabel, s_endLabel, blob.Slice(0, _blobTextSize));
                return true;
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(temp);
            }
        }

        public bool TryImport(
            ReadOnlySpan<byte> blob,
            out SecureMemoryHandle? keyHandle,
            out PublicKeyBytes publicKeyBytes)
        {
            if (blob.Length != _blobSize || !blob.StartsWith(_blobHeader))
            {
                keyHandle = default;
                publicKeyBytes = default;
                return false;
            }

            Deserialize(blob.Slice(_blobHeader.Length), out keyHandle, out publicKeyBytes);
            return true;
        }

        public bool TryImportText(
            ReadOnlySpan<byte> blob,
            out SecureMemoryHandle? keyHandle,
            out PublicKeyBytes publicKeyBytes)
        {
            Span<byte> temp = stackalloc byte[_blobSize];
            try
            {
                if (!Armor.TryDecodeFromUtf8(blob, s_beginLabel, s_endLabel, temp, out int written) || written != _blobSize)
                {
                    keyHandle = default;
                    publicKeyBytes = default;
                    return false;
                }

                return TryImport(temp, out keyHandle, out publicKeyBytes);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(temp);
            }
        }

        protected abstract void Deserialize(
            ReadOnlySpan<byte> span,
            out SecureMemoryHandle? keyHandle,
            out PublicKeyBytes publicKeyBytes);

        protected abstract void Serialize(
            SecureMemoryHandle keyHandle,
            Span<byte> span);
    }
}
==== src/Cryptography/Formatting/PublicKeyFormatter.cs ====
using System;
using System.Diagnostics;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal abstract class PublicKeyFormatter
    {
        private static readonly byte[] s_beginLabel =
        {
            // "-----BEGIN PUBLIC KEY-----"
            0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x42, 0x45, 0x47,
            0x49, 0x4E, 0x20, 0x50, 0x55, 0x42, 0x4C, 0x49,
            0x43, 0x20, 0x4B, 0x45, 0x59, 0x2D, 0x2D, 0x2D,
            0x2D, 0x2D,
        };

        private static readonly byte[] s_endLabel =
        {
            // "-----END PUBLIC KEY-----"
            0x2D, 0x2D, 0x2D, 0x2D, 0x2D, 0x45, 0x4E, 0x44,
            0x20, 0x50, 0x55, 0x42, 0x4C, 0x49, 0x43, 0x20,
            0x4B, 0x45, 0x59, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D,
        };

        private readonly byte[] _blobHeader;
        private readonly int _blobSize;
        private readonly int _blobTextSize;
        private readonly int _keySize;

        public PublicKeyFormatter(
            int keySize,
            byte[] blobHeader)
        {
            Debug.Assert(keySize > 0);

            _keySize = keySize;
            _blobHeader = blobHeader;
            _blobSize = blobHeader.Length + keySize;
            _blobTextSize = Armor.GetEncodedToUtf8Length(_blobSize, s_beginLabel, s_endLabel);
        }

        public bool TryExport(
            in PublicKeyBytes publicKeyBytes,
            Span<byte> blob,
            out int blobSize)
        {
            blobSize = _blobSize;

            if (blob.Length < blobSize)
            {
                return false;
            }

            _blobHeader.CopyTo(blob);
            Serialize(in publicKeyBytes, blob.Slice(_blobHeader.Length, _keySize));
            return true;
        }

        public bool TryExportText(
            in PublicKeyBytes publicKeyBytes,
            Span<byte> blob,
            out int blobSize)
        {
            blobSize = _blobTextSize;

            if (blob.Length < blobSize)
            {
                return false;
            }

            Span<byte> temp = stackalloc byte[_blobSize];

            _blobHeader.CopyTo(temp);
            Serialize(in publicKeyBytes, temp.Slice(_blobHeader.Length));

            Armor.EncodeToUtf8(temp, s_beginLabel, s_endLabel, blob.Slice(0, _blobTextSize));
            return true;
        }

        public bool TryImport(
            ReadOnlySpan<byte> blob,
            out PublicKeyBytes result)
        {
            if (blob.Length != _blobSize || !blob.StartsWith(_blobHeader))
            {
                result = default;
                return false;
            }

            Deserialize(blob.Slice(_blobHeader.Length), out result);
            return true;
        }

        public bool TryImportText(
            ReadOnlySpan<byte> blob,
            out PublicKeyBytes result)
        {
            Span<byte> temp = stackalloc byte[_blobSize];

            if (!Armor.TryDecodeFromUtf8(blob, s_beginLabel, s_endLabel, temp, out int written) || written != _blobSize)
            {
                result = default;
                return false;
            }

            return TryImport(temp, out result);
        }

        protected abstract void Deserialize(
            ReadOnlySpan<byte> span,
            out PublicKeyBytes publicKeyBytes);

        protected abstract void Serialize(
            in PublicKeyBytes publicKeyBytes,
            Span<byte> span);
    }
}
==== src/Cryptography/Formatting/RawKeyFormatter.cs ====
using System;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal static class RawKeyFormatter
    {
        public static bool TryExport(
            SecureMemoryHandle keyHandle,
            Span<byte> blob,
            out int blobSize)
        {
            blobSize = keyHandle.Size;

            if (blob.Length < blobSize)
            {
                return false;
            }

            keyHandle.CopyTo(blob);
            return true;
        }

        public static bool TryImport(
            int keySize,
            ReadOnlySpan<byte> blob,
            out SecureMemoryHandle? keyHandle)
        {
            if (blob.Length != keySize)
            {
                keyHandle = default;
                return false;
            }

            keyHandle = SecureMemoryHandle.CreateFrom(blob);
            return true;
        }
    }
}
==== src/Cryptography/Formatting/X25519PrivateKeyFormatter.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal sealed class X25519PrivateKeyFormatter : PrivateKeyFormatter
    {
        public X25519PrivateKeyFormatter(byte[] blobHeader) : base(
            crypto_scalarmult_curve25519_SCALARBYTES,
            blobHeader)
        {
        }

        protected override unsafe void Deserialize(
            ReadOnlySpan<byte> span,
            out SecureMemoryHandle? keyHandle,
            out PublicKeyBytes publicKeyBytes)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_scalarmult_curve25519_SCALARBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(span.Length == crypto_scalarmult_curve25519_SCALARBYTES);

            keyHandle = SecureMemoryHandle.CreateFrom(span);

            fixed (PublicKeyBytes* q = &publicKeyBytes)
            {
                int error = crypto_scalarmult_curve25519_base(q, keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((((byte*)q)[crypto_scalarmult_curve25519_SCALARBYTES - 1] & 0x80) == 0);
            }
        }

        protected override void Serialize(
            SecureMemoryHandle keyHandle,
            Span<byte> span)
        {
            Debug.Assert(keyHandle.Size == crypto_scalarmult_curve25519_SCALARBYTES);
            Debug.Assert(span.Length == crypto_scalarmult_curve25519_SCALARBYTES);

            keyHandle.CopyTo(span);
        }
    }
}
==== src/Cryptography/Formatting/X25519PublicKeyFormatter.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using static Interop.Libsodium;

namespace NSec.Cryptography.Formatting
{
    internal sealed class X25519PublicKeyFormatter : PublicKeyFormatter
    {
        public X25519PublicKeyFormatter(byte[] blobHeader) : base(
            crypto_scalarmult_curve25519_SCALARBYTES,
            blobHeader)
        {
        }

        protected override void Deserialize(
            ReadOnlySpan<byte> span,
            out PublicKeyBytes publicKeyBytes)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_scalarmult_curve25519_SCALARBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(span.Length == crypto_scalarmult_curve25519_SCALARBYTES);

            Unsafe.CopyBlockUnaligned(ref Unsafe.As<PublicKeyBytes, byte>(ref publicKeyBytes), ref Unsafe.AsRef(in span.GetPinnableReference()), crypto_scalarmult_curve25519_SCALARBYTES);
            Unsafe.Add(ref Unsafe.As<PublicKeyBytes, byte>(ref publicKeyBytes), crypto_scalarmult_curve25519_SCALARBYTES - 1) &= 0x7F;
        }

        protected override void Serialize(
            in PublicKeyBytes publicKeyBytes,
            Span<byte> span)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_scalarmult_curve25519_SCALARBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(span.Length == crypto_scalarmult_curve25519_SCALARBYTES);

            Unsafe.CopyBlockUnaligned(ref span.GetPinnableReference(), ref Unsafe.As<PublicKeyBytes, byte>(ref Unsafe.AsRef(in publicKeyBytes)), crypto_scalarmult_curve25519_SCALARBYTES);
        }
    }
}
==== src/Cryptography/HashAlgorithm.cs ====
using System;
using System.Diagnostics;
using System.Threading;

namespace NSec.Cryptography
{
    //
    //  A cryptographic hash algorithm
    //
    //  Candidates
    //
    //      | Algorithm | Reference       | Customization | Hash Size |
    //      | --------- | --------------- | ------------- | --------- |
    //      | BLAKE2b   | RFC 7693        | no            | 1..64     |
    //      | SHA-256   | RFC 6234        | no            | 32        |
    //      | SHA-512   | RFC 6234        | no            | 64        |
    //      | SHA3-256  | NIST FIPS 202   | no            | 32        |
    //      | SHA3-512  | NIST FIPS 202   | no            | 64        |
    //      | SHAKE128  | NIST FIPS 202   | no            | any       |
    //      | SHAKE256  | NIST FIPS 202   | no            | any       |
    //      | cSHAKE128 | NIST SP 800-185 | yes           | any       |
    //      | cSHAKE256 | NIST SP 800-185 | yes           | any       |
    //
    public abstract class HashAlgorithm : Algorithm
    {
        private static Blake2b? s_Blake2b_256;
        private static Blake2b? s_Blake2b_512;
        private static Sha256? s_Sha256;
        private static Sha512? s_Sha512;
        private static Sha512? s_Sha512_256;

        private readonly int _hashSize;

        private protected HashAlgorithm(
            int hashSize)
        {
            Debug.Assert(hashSize > 0);

            _hashSize = hashSize;
        }

        public static Blake2b Blake2b_256
        {
            get
            {
                Blake2b? instance = s_Blake2b_256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Blake2b_256, new Blake2b(256 / 8), null);
                    instance = s_Blake2b_256;
                }
                return instance;
            }
        }

        public static Blake2b Blake2b_512
        {
            get
            {
                Blake2b? instance = s_Blake2b_512;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Blake2b_512, new Blake2b(512 / 8), null);
                    instance = s_Blake2b_512;
                }
                return instance;
            }
        }

        public static Sha256 Sha256
        {
            get
            {
                Sha256? instance = s_Sha256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Sha256, new Sha256(256 / 8), null);
                    instance = s_Sha256;
                }
                return instance;
            }
        }

        public static Sha512 Sha512
        {
            get
            {
                Sha512? instance = s_Sha512;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Sha512, new Sha512(512 / 8), null);
                    instance = s_Sha512;
                }
                return instance;
            }
        }

        public static Sha512 Sha512_256
        {
            get
            {
                Sha512? instance = s_Sha512_256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Sha512_256, new Sha512(256 / 8), null);
                    instance = s_Sha512_256;
                }
                return instance;
            }
        }

        public int HashSize => _hashSize;

        public byte[] Hash(
            ReadOnlySpan<byte> data)
        {
            byte[] hash = new byte[_hashSize];
            HashCore(data, hash);
            return hash;
        }

        public void Hash(
            ReadOnlySpan<byte> data,
            Span<byte> hash)
        {
            if (hash.Length != _hashSize)
            {
                throw Error.Argument_HashLength(nameof(hash), _hashSize);
            }

            HashCore(data, hash);
        }

        public bool Verify(
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> hash)
        {
            Span<byte> temp = stackalloc byte[_hashSize];
            HashCore(data, temp);
            return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(temp, hash);
        }

        internal abstract void FinalizeCore(
            ref IncrementalHashState state,
            Span<byte> hash);

        internal sealed override int GetKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal sealed override int GetPublicKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal sealed override int GetSeedSize()
        {
            throw Error.NotSupported_CreateKey();
        }

        internal abstract void InitializeCore(
            out IncrementalHashState state);

        internal abstract void UpdateCore(
            ref IncrementalHashState state,
            ReadOnlySpan<byte> data);

        private protected abstract void HashCore(
            ReadOnlySpan<byte> data,
            Span<byte> hash);
    }
}
==== src/Cryptography/HkdfSha256.cs ====
using System;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  HKDF-SHA-256
    //
    //      HMAC-based Key Derivation Function (HKDF) using HMAC-SHA-256
    //
    //  References:
    //
    //      RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function
    //          (HKDF)
    //
    //      RFC 6234 - US Secure Hash Algorithms (SHA and SHA-based HMAC and
    //          HKDF)
    //
    //  Parameters
    //
    //      Pseudorandom Key Size - The first stage of HKDF-SHA-256 takes the
    //          input keying material and extracts from it a pseudorandom key
    //          of HashLen=32 bytes. The second stage expands a pseudorandom
    //          key of _at least_ HashLen bytes to the desired length.
    //
    //      Salt Size - HKDF is defined to operate with and without random salt.
    //          Ideally, the salt value is a random string of the length
    //          HashLen.
    //
    //      Shared Info Size - Any.
    //
    //      Output Size - The length of the output key material must be less
    //          than or equal to 255*HashLen=8160 bytes.
    //
    public sealed class HkdfSha256 : KeyDerivationAlgorithm2
    {
        public HkdfSha256() : base(
            supportsSalt: true,
            maxCount: byte.MaxValue * crypto_auth_hmacsha256_BYTES,
            pseudorandomKeySize: crypto_auth_hmacsha256_BYTES)
        {
        }

        private protected override void DeriveBytesCore(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            System.Security.Cryptography.HKDF.DeriveKey(
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                inputKeyingMaterial,
                bytes,
                salt,
                info);
        }

        private protected override void ExpandCore(
            ReadOnlySpan<byte> pseudorandomKey,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            System.Security.Cryptography.HKDF.Expand(
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                pseudorandomKey,
                bytes,
                info);
        }

        private protected override void ExtractCore(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            Span<byte> pseudorandomKey)
        {
            System.Security.Cryptography.HKDF.Extract(
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                inputKeyingMaterial,
                salt,
                pseudorandomKey);
        }
    }
}
==== src/Cryptography/HkdfSha512.cs ====
using System;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  HKDF-SHA-512
    //
    //      HMAC-based Key Derivation Function (HKDF) using HMAC-SHA-512
    //
    //  References:
    //
    //      RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function
    //          (HKDF)
    //
    //      RFC 6234 - US Secure Hash Algorithms (SHA and SHA-based HMAC and
    //          HKDF)
    //
    //  Parameters
    //
    //      Pseudorandom Key Size - The first stage of HKDF-SHA-512 takes the
    //          input keying material and extracts from it a pseudorandom key
    //          of HashLen=64 bytes. The second stage expands a pseudorandom
    //          key of _at least_ HashLen bytes to the desired length.
    //
    //      Salt Size - HKDF is defined to operate with and without random salt.
    //          Ideally, the salt value is a random string of the length
    //          HashLen.
    //
    //      Shared Info Size - Any.
    //
    //      Output Size - The length of the output key material must be less
    //          than or equal to 255*HashLen=16320 bytes.
    //
    public sealed class HkdfSha512 : KeyDerivationAlgorithm2
    {
        public HkdfSha512() : base(
            supportsSalt: true,
            maxCount: byte.MaxValue * crypto_auth_hmacsha512_BYTES,
            pseudorandomKeySize: crypto_auth_hmacsha512_BYTES)
        {
        }

        private protected override void DeriveBytesCore(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            System.Security.Cryptography.HKDF.DeriveKey(
                System.Security.Cryptography.HashAlgorithmName.SHA512,
                inputKeyingMaterial,
                bytes,
                salt,
                info);
        }

        private protected override void ExpandCore(
            ReadOnlySpan<byte> pseudorandomKey,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            System.Security.Cryptography.HKDF.Expand(
                   System.Security.Cryptography.HashAlgorithmName.SHA512,
                   pseudorandomKey,
                   bytes,
                   info);
        }

        private protected override void ExtractCore(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            Span<byte> pseudorandomKey)
        {
            System.Security.Cryptography.HKDF.Extract(
                System.Security.Cryptography.HashAlgorithmName.SHA512,
                inputKeyingMaterial,
                salt,
                pseudorandomKey);
        }
    }
}
==== src/Cryptography/HmacSha256.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  HMAC-SHA-256
    //
    //      Hashed Message Authentication Code (HMAC) based on SHA-256
    //
    //  References:
    //
    //      RFC 2104 - HMAC: Keyed-Hashing for Message Authentication
    //
    //      RFC 6234 - US Secure Hash Algorithms (SHA and SHA-based HMAC and
    //          HKDF)
    //
    //  Parameters:
    //
    //      Key Size - The key for HMAC-SHA-256 can be of any length. A length
    //          less than L=32 bytes (the output length of SHA-256) is strongly
    //          discouraged. Keys longer than L do not significantly increase
    //          the function strength.
    //
    //      MAC Size - 32 bytes. The output can be truncated to 16 bytes
    //          (128 bits of security).
    //
    public sealed class HmacSha256 : MacAlgorithm
    {
        public static readonly int MinKeySize = crypto_hash_sha256_BYTES;
        public static readonly int MaxKeySize = crypto_hash_sha256_BYTES;
        public static readonly int MinMacSize = 16;
        public static readonly int MaxMacSize = crypto_auth_hmacsha256_BYTES;

        private const uint NSecBlobHeader = 0xDE6346DE;

        private static int s_selfTest;

        public HmacSha256() : this(
            keySize: crypto_hash_sha256_BYTES,
            macSize: crypto_auth_hmacsha256_BYTES)
        {
        }

        public HmacSha256(int keySize, int macSize) : base(
            keySize: keySize,
            macSize: macSize)
        {
            if (keySize < MinKeySize || keySize > MaxKeySize)
            {
                throw Error.ArgumentOutOfRange_KeySize(nameof(keySize), keySize, MinKeySize, MaxKeySize);
            }
            if (macSize < MinMacSize || macSize > MaxMacSize)
            {
                throw Error.ArgumentOutOfRange_MacSize(nameof(macSize), macSize, MaxMacSize, MaxMacSize);
            }
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        internal unsafe override void FinalizeCore(
            ref IncrementalMacState state,
            Span<byte> mac)
        {
            Debug.Assert(mac.Length <= crypto_auth_hmacsha256_BYTES);

            byte* temp = stackalloc byte[crypto_auth_hmacsha256_BYTES];

            fixed (crypto_auth_hmacsha256_state* state_ = &state.hmacsha256)
            {
                int error = crypto_auth_hmacsha256_final(
                    state_,
                    temp);

                Debug.Assert(error == 0);
            }

            fixed (byte* @out = mac)
            {
                Unsafe.CopyBlockUnaligned(@out, temp, (uint)mac.Length);
            }
        }

        internal override int GetSeedSize()
        {
            return KeySize;
        }

        internal unsafe override void InitializeCore(
            SecureMemoryHandle keyHandle,
            out IncrementalMacState state)
        {
            Debug.Assert(keyHandle.Size == crypto_hash_sha256_BYTES);

            fixed (crypto_auth_hmacsha256_state* state_ = &state.hmacsha256)
            {
                int error = crypto_auth_hmacsha256_init(
                    state_,
                    keyHandle,
                    (nuint)keyHandle.Size);

                Debug.Assert(error == 0);
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, KeySize, MacSize, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(KeySize, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, KeySize, MacSize, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal unsafe override void UpdateCore(
            ref IncrementalMacState state,
            ReadOnlySpan<byte> data)
        {
            fixed (crypto_auth_hmacsha256_state* state_ = &state.hmacsha256)
            fixed (byte* @in = data)
            {
                int error = crypto_auth_hmacsha256_update(
                    state_,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        private protected unsafe override void MacCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> data,
            Span<byte> mac)
        {
            Debug.Assert(keyHandle.Size == crypto_hash_sha256_BYTES);
            Debug.Assert(mac.Length <= crypto_auth_hmacsha256_BYTES);

            byte* temp = stackalloc byte[crypto_auth_hmacsha512_BYTES];

            fixed (byte* @in = data)
            {
                crypto_auth_hmacsha256_state state;

                crypto_auth_hmacsha256_init(
                    &state,
                    keyHandle,
                    (nuint)keyHandle.Size);

                crypto_auth_hmacsha256_update(
                    &state,
                    @in,
                    (ulong)data.Length);

                crypto_auth_hmacsha256_final(
                    &state,
                    temp);
            }

            fixed (byte* @out = mac)
            {
                Unsafe.CopyBlockUnaligned(@out, temp, (uint)mac.Length);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_auth_hmacsha256_bytes() != crypto_auth_hmacsha256_BYTES) ||
                (crypto_auth_hmacsha256_keybytes() != crypto_auth_hmacsha256_KEYBYTES) ||
                (crypto_auth_hmacsha256_statebytes() != (nuint)Unsafe.SizeOf<crypto_auth_hmacsha256_state>()))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/HmacSha512.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  HMAC-SHA-512
    //
    //      Hashed Message Authentication Code (HMAC) based on SHA-512
    //
    //  References:
    //
    //      RFC 2104 - HMAC: Keyed-Hashing for Message Authentication
    //
    //      RFC 6234 - US Secure Hash Algorithms (SHA and SHA-based HMAC and
    //          HKDF)
    //
    //  Parameters:
    //
    //      Key Size - The key for HMAC-SHA-512 can be of any length. A length
    //          less than L=64 bytes (the output length of SHA-512) is strongly
    //          discouraged. (libsodium recommends a default size of
    //          crypto_auth_hmacsha512_KEYBYTES=32 bytes.) Keys longer than L do
    //          not significantly increase the function strength.
    //
    //      MAC Size - 64 bytes. The output can be truncated to 16 bytes
    //          (128 bits of security). To match the security of SHA-512, the
    //          output length should not be less than half of L (i.e., not less
    //          than 32 bytes).
    //
    public sealed class HmacSha512 : MacAlgorithm
    {
        public static readonly int MinKeySize = crypto_hash_sha512_BYTES;
        public static readonly int MaxKeySize = crypto_hash_sha512_BYTES;
        public static readonly int MinMacSize = 16;
        public static readonly int MaxMacSize = crypto_auth_hmacsha512_BYTES;

        private const uint NSecBlobHeader = 0xDE6347DE;

        private static int s_selfTest;

        public HmacSha512() : this(
            keySize: crypto_hash_sha512_BYTES,
            macSize: crypto_auth_hmacsha512_BYTES)
        {
        }

        public HmacSha512(int keySize, int macSize) : base(
            keySize: keySize,
            macSize: macSize)
        {
            if (keySize < MinKeySize || keySize > MaxKeySize)
            {
                throw Error.ArgumentOutOfRange_KeySize(nameof(keySize), keySize, MinKeySize, MaxKeySize);
            }
            if (macSize < MinMacSize || macSize > MaxMacSize)
            {
                throw Error.ArgumentOutOfRange_MacSize(nameof(macSize), macSize, MaxMacSize, MaxMacSize);
            }
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        internal unsafe override void FinalizeCore(
            ref IncrementalMacState state,
            Span<byte> mac)
        {
            Debug.Assert(mac.Length <= crypto_auth_hmacsha512_BYTES);

            byte* temp = stackalloc byte[crypto_auth_hmacsha512_BYTES];

            fixed (crypto_auth_hmacsha512_state* state_ = &state.hmacsha512)
            {
                int error = crypto_auth_hmacsha512_final(
                    state_,
                    temp);

                Debug.Assert(error == 0);
            }

            fixed (byte* @out = mac)
            {
                Unsafe.CopyBlockUnaligned(@out, temp, (uint)mac.Length);
            }
        }

        internal override int GetSeedSize()
        {
            return KeySize;
        }

        internal unsafe override void InitializeCore(
            SecureMemoryHandle keyHandle,
            out IncrementalMacState state)
        {
            Debug.Assert(keyHandle.Size == crypto_hash_sha512_BYTES);

            fixed (crypto_auth_hmacsha512_state* state_ = &state.hmacsha512)
            {
                int error = crypto_auth_hmacsha512_init(
                    state_,
                    keyHandle,
                    (nuint)keyHandle.Size);

                Debug.Assert(error == 0);
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, KeySize, MacSize, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(KeySize, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, KeySize, MacSize, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal unsafe override void UpdateCore(
            ref IncrementalMacState state,
            ReadOnlySpan<byte> data)
        {
            fixed (crypto_auth_hmacsha512_state* state_ = &state.hmacsha512)
            fixed (byte* @in = data)
            {
                int error = crypto_auth_hmacsha512_update(
                    state_,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        private protected unsafe override void MacCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> data,
            Span<byte> mac)
        {
            Debug.Assert(keyHandle.Size == crypto_hash_sha512_BYTES);
            Debug.Assert(mac.Length <= crypto_auth_hmacsha512_BYTES);

            byte* temp = stackalloc byte[crypto_auth_hmacsha512_BYTES];

            fixed (byte* @in = data)
            {
                crypto_auth_hmacsha512_state state;

                crypto_auth_hmacsha512_init(
                    &state,
                    keyHandle,
                    (nuint)keyHandle.Size);

                crypto_auth_hmacsha512_update(
                    &state,
                    @in,
                    (ulong)data.Length);

                crypto_auth_hmacsha512_final(
                    &state,
                    temp);
            }

            fixed (byte* @out = mac)
            {
                Unsafe.CopyBlockUnaligned(@out, temp, (uint)mac.Length);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_auth_hmacsha512_bytes() != crypto_auth_hmacsha512_BYTES) ||
                (crypto_auth_hmacsha512_keybytes() != crypto_auth_hmacsha512_KEYBYTES) ||
                (crypto_auth_hmacsha512_statebytes() != (nuint)Unsafe.SizeOf<crypto_auth_hmacsha512_state>()))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/IncrementalHash.cs ====
using System;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Sequential)]
    public readonly struct IncrementalHash
    {
        private readonly IncrementalHashState _state;
        private readonly HashAlgorithm? _algorithm;

        public HashAlgorithm? Algorithm => _algorithm;

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool Equals(
            object? objA,
            object? objB)
        {
            return object.Equals(objA, objB);
        }

        public static byte[] Finalize(
            ref IncrementalHash state)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            try
            {
                byte[] hash = new byte[state._algorithm.HashSize];
                state._algorithm.FinalizeCore(ref Unsafe.AsRef(in state._state), hash);
                return hash;
            }
            finally
            {
                Unsafe.AsRef<HashAlgorithm?>(in state._algorithm) = null;
            }
        }

        public static void Finalize(
            ref IncrementalHash state,
            Span<byte> hash)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }
            if (hash.Length != state._algorithm.HashSize)
            {
                throw Error.Argument_HashLength(nameof(hash), state._algorithm.HashSize);
            }

            try
            {
                state._algorithm.FinalizeCore(ref Unsafe.AsRef(in state._state), hash);
            }
            finally
            {
                Unsafe.AsRef<HashAlgorithm?>(in state._algorithm) = null;
            }
        }

        public static bool FinalizeAndVerify(
            ref IncrementalHash state,
            ReadOnlySpan<byte> hash)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            try
            {
                Span<byte> temp = stackalloc byte[state._algorithm.HashSize];
                state._algorithm.FinalizeCore(ref Unsafe.AsRef(in state._state), temp);
                return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(temp, hash);
            }
            finally
            {
                Unsafe.AsRef<HashAlgorithm?>(in state._algorithm) = null;
            }
        }

        public static void Initialize(
            HashAlgorithm algorithm,
            out IncrementalHash state)
        {
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            state = default;
            algorithm.InitializeCore(out Unsafe.AsRef(in state._state));
            Unsafe.AsRef(in state._algorithm) = algorithm;
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool ReferenceEquals(
            object? objA,
            object? objB)
        {
            return object.ReferenceEquals(objA, objB);
        }

        public static void Update(
            ref IncrementalHash state,
            ReadOnlySpan<byte> data)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            state._algorithm.UpdateCore(ref Unsafe.AsRef(in state._state), data);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override bool Equals(
            object? obj)
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override int GetHashCode()
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override string? ToString()
        {
            return typeof(IncrementalHash).ToString();
        }
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct IncrementalHashState
    {
        [FieldOffset(0)]
        internal crypto_generichash_blake2b_state blake2b;

        [FieldOffset(0)]
        internal crypto_hash_sha256_state sha256;

        [FieldOffset(0)]
        internal crypto_hash_sha512_state sha512;
    }
}
==== src/Cryptography/IncrementalMac.cs ====
using System;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Sequential)]
    public readonly struct IncrementalMac
    {
        private readonly IncrementalMacState _state;
        private readonly MacAlgorithm? _algorithm;

        public MacAlgorithm? Algorithm => _algorithm;

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool Equals(
            object? objA,
            object? objB)
        {
            return object.Equals(objA, objB);
        }

        public static byte[] Finalize(
            ref IncrementalMac state)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            try
            {
                byte[] mac = new byte[state._algorithm.MacSize];
                state._algorithm.FinalizeCore(ref Unsafe.AsRef(in state._state), mac);
                return mac;
            }
            finally
            {
                Unsafe.AsRef<MacAlgorithm?>(in state._algorithm) = null;
            }
        }

        public static void Finalize(
            ref IncrementalMac state,
            Span<byte> mac)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }
            if (mac.Length != state._algorithm.MacSize)
            {
                throw Error.Argument_MacLength(nameof(mac), state._algorithm.MacSize);
            }

            try
            {
                state._algorithm.FinalizeCore(ref Unsafe.AsRef(in state._state), mac);
            }
            finally
            {
                Unsafe.AsRef<MacAlgorithm?>(in state._algorithm) = null;
            }
        }

        public static bool FinalizeAndVerify(
            ref IncrementalMac state,
            ReadOnlySpan<byte> mac)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            try
            {
                Span<byte> temp = stackalloc byte[state._algorithm.MacSize];
                state._algorithm.FinalizeCore(ref Unsafe.AsRef(in state._state), temp);
                return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(temp, mac);
            }
            finally
            {
                Unsafe.AsRef<MacAlgorithm?>(in state._algorithm) = null;
            }
        }

        public static void Initialize(
            Key key,
            out IncrementalMac state)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm is not MacAlgorithm algorithm)
            {
                throw Error.Argument_MacKeyRequired(nameof(key));
            }

            state = default;
            algorithm.InitializeCore(key.Handle, out Unsafe.AsRef(in state._state));
            Unsafe.AsRef(in state._algorithm) = algorithm;
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool ReferenceEquals(
            object? objA,
            object? objB)
        {
            return object.ReferenceEquals(objA, objB);
        }

        public static void Update(
            ref IncrementalMac state,
            ReadOnlySpan<byte> data)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            state._algorithm.UpdateCore(ref Unsafe.AsRef(in state._state), data);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override bool Equals(
            object? obj)
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override int GetHashCode()
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override string? ToString()
        {
            return typeof(IncrementalMac).ToString();
        }
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct IncrementalMacState
    {
        [FieldOffset(0)]
        internal crypto_generichash_blake2b_state blake2b;

        [FieldOffset(0)]
        internal crypto_auth_hmacsha256_state hmacsha256;

        [FieldOffset(0)]
        internal crypto_auth_hmacsha512_state hmacsha512;
    }
}
==== src/Cryptography/IncrementalSignature.cs ====
using System;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Sequential)]
    public readonly struct IncrementalSignature
    {
        private readonly IncrementalSignatureState _state;
        private readonly SignatureAlgorithm2? _algorithm;
        private readonly Key? _privateKey;

        public SignatureAlgorithm2? Algorithm => _algorithm;

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool Equals(
            object? objA,
            object? objB)
        {
            return object.Equals(objA, objB);
        }

        public static void Initialize(
            Key privateKey,
            out IncrementalSignature state)
        {
            if (privateKey == null)
            {
                throw Error.ArgumentNull_Key(nameof(privateKey));
            }
            if (privateKey.Algorithm is not SignatureAlgorithm2 algorithm)
            {
                throw Error.Argument_SignatureKeyRequired(nameof(privateKey));
            }

            state = default;
            algorithm.InitializeCore(out Unsafe.AsRef(in state._state));
            Unsafe.AsRef(in state._algorithm) = algorithm;
            Unsafe.AsRef(in state._privateKey) = privateKey;
        }

        public static void Update(
            ref IncrementalSignature state,
            ReadOnlySpan<byte> data)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            state._algorithm.UpdateCore(ref Unsafe.AsRef(in state._state), data);
        }

        public static byte[] Finalize(
            ref IncrementalSignature state)
        {
            if (state._algorithm == null || state._privateKey == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            try
            {
                byte[] signature = new byte[state._algorithm.SignatureSize];
                state._algorithm.FinalSignCore(ref Unsafe.AsRef(in state._state), state._privateKey.Handle, signature);
                return signature;
            }
            finally
            {
                Unsafe.AsRef<SignatureAlgorithm2?>(in state._algorithm) = null;
                Unsafe.AsRef<Key?>(in state._privateKey) = null;
            }
        }

        public static void Finalize(
            ref IncrementalSignature state,
            Span<byte> signature)
        {
            if (state._algorithm == null || state._privateKey == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }
            if (signature.Length != state._algorithm.SignatureSize)
            {
                throw Error.Argument_SignatureLength(nameof(signature), state._algorithm.SignatureSize);
            }

            try
            {
                state._algorithm.FinalSignCore(ref Unsafe.AsRef(in state._state), state._privateKey.Handle, signature);
            }
            finally
            {
                Unsafe.AsRef<SignatureAlgorithm2?>(in state._algorithm) = null;
            }
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool ReferenceEquals(
            object? objA,
            object? objB)
        {
            return object.ReferenceEquals(objA, objB);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override bool Equals(
            object? obj)
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override int GetHashCode()
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override string? ToString()
        {
            return typeof(IncrementalSignature).ToString();
        }
    }
}
==== src/Cryptography/IncrementalSignatureState.cs ====
namespace NSec.Cryptography
{
    using System.Runtime.InteropServices;

    [StructLayout(LayoutKind.Explicit)]
    internal struct IncrementalSignatureState
    {
        [FieldOffset(0)]
        internal Interop.Libsodium.crypto_sign_ed25519ph_state ed25519ph;
    }
}
==== src/Cryptography/IncrementalSignatureVerification.cs ====
using System;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Sequential)]
    public readonly struct IncrementalSignatureVerification
    {
        private readonly IncrementalSignatureState _state;
        private readonly SignatureAlgorithm2? _algorithm;
        private readonly PublicKey? _publicKey;

        public SignatureAlgorithm2? Algorithm => _algorithm;

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool Equals(
            object? objA,
            object? objB)
        {
            return object.Equals(objA, objB);
        }

        public static void Initialize(
            PublicKey publicKey,
            out IncrementalSignatureVerification state)
        {
            if (publicKey == null)
            {
                throw Error.ArgumentNull_Key(nameof(publicKey));
            }
            if (publicKey.Algorithm is not SignatureAlgorithm2 algorithm)
            {
                throw Error.Argument_SignatureKeyRequired(nameof(publicKey));
            }

            state = default;
            algorithm.InitializeCore(out Unsafe.AsRef(in state._state));
            Unsafe.AsRef(in state._algorithm) = algorithm;
            Unsafe.AsRef(in state._publicKey) = publicKey;
        }

        public static void Update(
            ref IncrementalSignatureVerification state,
            ReadOnlySpan<byte> data)
        {
            if (state._algorithm == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            state._algorithm.UpdateCore(ref Unsafe.AsRef(in state._state), data);
        }

        public static bool FinalizeAndVerify(
            ref IncrementalSignatureVerification state,
            ReadOnlySpan<byte> signature)
        {
            if (state._algorithm == null || state._publicKey == null)
            {
                throw Error.InvalidOperation_UninitializedState();
            }

            try
            {
                return signature.Length == state._algorithm.SignatureSize &&
                       state._algorithm.FinalVerifyCore(ref Unsafe.AsRef(in state._state), state._publicKey.GetPinnableReference(), signature);
            }
            finally
            {
                Unsafe.AsRef<SignatureAlgorithm2?>(in state._algorithm) = null;
                Unsafe.AsRef<PublicKey?>(in state._publicKey) = null;
            }
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public static new bool ReferenceEquals(
            object? objA,
            object? objB)
        {
            return object.ReferenceEquals(objA, objB);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override bool Equals(
            object? obj)
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override int GetHashCode()
        {
            throw Error.NotSupported_Operation();
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override string? ToString()
        {
            return typeof(IncrementalSignatureVerification).ToString();
        }
    }
}
==== src/Cryptography/Key.cs ====
using System;
using System.ComponentModel;
using System.Diagnostics;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    [DebuggerDisplay("Algorithm = {Algorithm}")]
    public sealed class Key : IDisposable
    {
        private readonly Algorithm _algorithm;
        private readonly KeyExportPolicies _exportPolicy;
        private readonly SecureMemoryHandle _handle;
        private readonly PublicKey? _publicKey;

        private bool _exported;

        public Key(
            Algorithm algorithm,
            in KeyCreationParameters creationParameters = default)
        {
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            int seedSize = algorithm.GetSeedSize();
            Debug.Assert(seedSize > 0 && seedSize <= 64);

            SecureMemoryHandle? keyHandle = default;
            PublicKey? publicKey = default;
            bool success = false;

            try
            {
                Span<byte> seed = stackalloc byte[seedSize];
                try
                {
                    System.Security.Cryptography.RandomNumberGenerator.Fill(seed);
                    algorithm.CreateKey(seed, out keyHandle, out publicKey);
                    success = true;
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
                }
            }
            finally
            {
                if (!success && keyHandle != null)
                {
                    keyHandle.Dispose();
                }
            }

            _algorithm = algorithm;
            _exportPolicy = creationParameters.ExportPolicy;
            _handle = keyHandle;
            _publicKey = publicKey;
        }

        internal Key(
            Algorithm algorithm,
            in KeyCreationParameters creationParameters,
            SecureMemoryHandle keyHandle,
            PublicKey? publicKey)
        {
            _algorithm = algorithm;
            _exportPolicy = creationParameters.ExportPolicy;
            _handle = keyHandle;
            _publicKey = publicKey;
        }

        public Algorithm Algorithm => _algorithm;

        public KeyExportPolicies ExportPolicy => _exportPolicy;

        public bool HasPublicKey => _publicKey != null;

        public PublicKey PublicKey => _publicKey ?? throw Error.InvalidOperation_NoPublicKey();

        public int Size => _algorithm.GetKeySize();

        internal SecureMemoryHandle Handle => _handle;

        public static Key Create(
            Algorithm algorithm,
            in KeyCreationParameters creationParameters = default)
        {
            return new Key(algorithm, in creationParameters);
        }

        public static Key Import(
           Algorithm algorithm,
           ReadOnlySpan<byte> blob,
           KeyBlobFormat format,
           in KeyCreationParameters creationParameters = default)
        {
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            SecureMemoryHandle? keyHandle = default;
            PublicKey? publicKey = default;
            bool success = false;

            try
            {
                success = algorithm.TryImportKey(blob, format, out keyHandle, out publicKey);
            }
            finally
            {
                if (!success && keyHandle != null)
                {
                    keyHandle.Dispose();
                }
            }

            if (!success || keyHandle == null)
            {
                throw Error.Format_InvalidBlob();
            }

            return new Key(algorithm, in creationParameters, keyHandle, publicKey);
        }

        public static bool TryImport(
            Algorithm algorithm,
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out Key? result,
            in KeyCreationParameters creationParameters = default)
        {
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            SecureMemoryHandle? keyHandle = default;
            PublicKey? publicKey = default;
            bool success = false;

            try
            {
                success = algorithm.TryImportKey(blob, format, out keyHandle, out publicKey);
            }
            finally
            {
                if (!success && keyHandle != null)
                {
                    keyHandle.Dispose();
                }
            }

            result = success && keyHandle != null ? new Key(algorithm, in creationParameters, keyHandle, publicKey) : null;
            return success;
        }

        public void Dispose()
        {
            _handle.Dispose();
        }

        public byte[] Export(
            KeyBlobFormat format)
        {
            byte[] blob;
            int blobSize;

            if (format < 0)
            {
                if (_handle.IsClosed)
                {
                    throw new ObjectDisposedException(typeof(Key).FullName);
                }

                if ((_exportPolicy & KeyExportPolicies.AllowPlaintextExport) == 0)
                {
                    if ((_exportPolicy & KeyExportPolicies.AllowPlaintextArchiving) == 0)
                    {
                        throw Error.InvalidOperation_ExportNotAllowed();
                    }
                    if (_exported)
                    {
                        throw Error.InvalidOperation_AlreadyArchived();
                    }
                }

                _algorithm.TryExportKey(_handle, format, Span<byte>.Empty, out blobSize);
                blob = new byte[blobSize];

                if (!_algorithm.TryExportKey(_handle, format, blob, out blobSize))
                {
                    throw Error.InvalidOperation_InternalError();
                }

                Debug.Assert(blobSize == blob.Length);
                _exported = true;
                return blob;
            }
            else
            {
                if (_publicKey == null)
                {
                    throw Error.Argument_FormatNotSupported(nameof(format), format.ToString());
                }

                _algorithm.TryExportPublicKey(_publicKey, format, Span<byte>.Empty, out blobSize);
                blob = new byte[blobSize];

                if (!_algorithm.TryExportPublicKey(_publicKey, format, blob, out blobSize))
                {
                    throw Error.InvalidOperation_InternalError();
                }

                Debug.Assert(blobSize == blob.Length);
                return blob;
            }
        }

        public int GetExportBlobSize(
            KeyBlobFormat format)
        {
            int blobSize;

            if (format < 0)
            {
                if (_handle.IsClosed)
                {
                    throw new ObjectDisposedException(typeof(Key).FullName);
                }

                _algorithm.TryExportKey(_handle, format, Span<byte>.Empty, out blobSize);
            }
            else
            {
                if (_publicKey == null)
                {
                    throw Error.Argument_FormatNotSupported(nameof(format), format.ToString());
                }

                _algorithm.TryExportPublicKey(_publicKey, format, Span<byte>.Empty, out blobSize);
            }

            return blobSize;
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override string? ToString()
        {
            return typeof(Key).ToString();
        }

        public bool TryExport(
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            if (format < 0)
            {
                if (_handle.IsClosed)
                {
                    throw new ObjectDisposedException(typeof(Key).FullName);
                }

                if ((_exportPolicy & KeyExportPolicies.AllowPlaintextExport) == 0)
                {
                    if ((_exportPolicy & KeyExportPolicies.AllowPlaintextArchiving) == 0)
                    {
                        throw Error.InvalidOperation_ExportNotAllowed();
                    }
                    if (_exported)
                    {
                        throw Error.InvalidOperation_AlreadyArchived();
                    }
                }

                if (!_algorithm.TryExportKey(_handle, format, blob, out blobSize))
                {
                    return false;
                }

                _exported = true;
                return true;
            }
            else
            {
                if (_publicKey == null)
                {
                    throw Error.Argument_FormatNotSupported(nameof(format), format.ToString());
                }

                if (!_algorithm.TryExportPublicKey(_publicKey, format, blob, out blobSize))
                {
                    return false;
                }

                return true;
            }
        }
    }
}
==== src/Cryptography/KeyAgreementAlgorithm.cs ====
using System.Diagnostics;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  A key agreement algorithm
    //
    //  Candidates
    //
    //      | Algorithm  | Reference  | Key Size | Shared Secret Size |
    //      | ---------- | ---------- | -------- | ------------------ |
    //      | ECDH P-256 | FIPS 186-3 | 32       | 32                 |
    //      | ECDH P-521 | FIPS 186-3 | 66       | 66                 |
    //      | X25519     | RFC 7748   | 32       | 32                 |
    //      | X448       | RFC 7748   | 56       | 56                 |
    //
    public abstract class KeyAgreementAlgorithm : Algorithm
    {
        private static X25519? s_X25519;

        private readonly int _privateKeySize;
        private readonly int _publicKeySize;
        private readonly int _sharedSecretSize;

        private protected KeyAgreementAlgorithm(
            int privateKeySize,
            int publicKeySize,
            int sharedSecretSize)
        {
            Debug.Assert(privateKeySize > 0);
            Debug.Assert(publicKeySize > 0);
            Debug.Assert(sharedSecretSize > 0);

            _privateKeySize = privateKeySize;
            _publicKeySize = publicKeySize;
            _sharedSecretSize = sharedSecretSize;
        }

        public static X25519 X25519
        {
            get
            {
                X25519? instance = s_X25519;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_X25519, new X25519(), null);
                    instance = s_X25519;
                }
                return instance;
            }
        }

        public int PrivateKeySize => _privateKeySize;

        public int PublicKeySize => _publicKeySize;

        public int SharedSecretSize => _sharedSecretSize;

        public SharedSecret? Agree(
            Key key,
            PublicKey otherPartyPublicKey,
            in SharedSecretCreationParameters creationParameters = default)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }
            if (otherPartyPublicKey == null)
            {
                throw Error.ArgumentNull_Key(nameof(otherPartyPublicKey));
            }
            if (otherPartyPublicKey.Algorithm != this)
            {
                throw Error.Argument_PublicKeyAlgorithmMismatch(nameof(otherPartyPublicKey), nameof(otherPartyPublicKey));
            }

            SecureMemoryHandle? sharedSecretHandle = default;
            bool success = false;

            try
            {
                success = AgreeCore(key.Handle, in otherPartyPublicKey.GetPinnableReference(), out sharedSecretHandle);
            }
            finally
            {
                if (!success && sharedSecretHandle != null)
                {
                    sharedSecretHandle.Dispose();
                }
            }

            return success && sharedSecretHandle != null ? new SharedSecret(in creationParameters, sharedSecretHandle) : null;
        }

        internal sealed override int GetKeySize()
        {
            return _privateKeySize;
        }

        internal sealed override int GetPublicKeySize()
        {
            return _publicKeySize;
        }

        internal abstract override int GetSeedSize();

        private protected abstract bool AgreeCore(
            SecureMemoryHandle keyHandle,
            in PublicKeyBytes otherPartyPublicKey,
            out SecureMemoryHandle? sharedSecretHandle);
    }
}
==== src/Cryptography/KeyBlobFormat.cs ====
namespace NSec.Cryptography
{
    public enum KeyBlobFormat
    {
        // --- Secret Key Formats ---

        RawSymmetricKey = -1,
        RawPrivateKey = -2,

        NSecSymmetricKey = -101,
        NSecPrivateKey = -102,

        PkixPrivateKey = -202,
        PkixPrivateKeyText = -203,

        // --- Public Key Formats ---

        RawPublicKey = 1,

        NSecPublicKey = 101,

        PkixPublicKey = 201,
        PkixPublicKeyText = 202,
    }
}
==== src/Cryptography/KeyCreationParameters.cs ====
using System.Runtime.InteropServices;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Auto)]
    public ref struct KeyCreationParameters
    {
        public KeyExportPolicies ExportPolicy;
    }
}
==== src/Cryptography/KeyDerivationAlgorithm.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  A key derivation algorithm
    //
    //  Candidates
    //
    //      | Algorithm       | Reference | Salt Size | Info Size | Output Size   |
    //      | --------------- | --------- | --------- | --------- | ------------- |
    //      | HKDF            | RFC 5869  | any       | any       | 0..L*(2^8-1)  |
    //      | ANSI X9.63 KDF  | [1]       | 0         | any       | 0..L*(2^32-1) |
    //      | ConcatKDF  Hash | [2][3]    | 0         | any       | 0..L*(2^32-1) |
    //      | ConcatKDF  HMAC | [2][3]    | any       | any       | 0..L*(2^32-1) |
    //      | SP 800-56C Hash | [4]       | 0         | any       | 0..L*(2^32-1) |
    //      | SP 800-56C HMAC | [4]       | any       | any       | 0..L*(2^32-1) |
    //      | SP 800-56C KMAC | [4]       | 2^2037–1  | any       | 0..L*(2^32-1) |
    //
    //      where L is the length (in bytes) of the output of the auxiliary function
    //
    //      [1] SEC 1: Elliptic Curve Cryptography, Section 3.6.1
    //      [2] NIST Special Publication 800-56A, Revision 3, Section 5.8
    //      [3] NIST Special Publication 800-56B, Revision 1, Section 5.5
    //      [4] NIST Special Publication 800-56C, Revision 1
    //
    public abstract class KeyDerivationAlgorithm : Algorithm
    {
        private static HkdfSha256? s_HkdfSha256;
        private static HkdfSha512? s_HkdfSha512;

        private readonly int _maxCount;
        private readonly int _maxSaltSize;
        private readonly int _minSaltSize;

        private protected KeyDerivationAlgorithm(
            bool supportsSalt,
            int maxCount)
        {
            Debug.Assert(maxCount > 0);

            _maxCount = maxCount;
            _maxSaltSize = supportsSalt ? int.MaxValue : 0;
            _minSaltSize = 0;
        }

        public static HkdfSha256 HkdfSha256
        {
            get
            {
                HkdfSha256? instance = s_HkdfSha256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_HkdfSha256, new HkdfSha256(), null);
                    instance = s_HkdfSha256;
                }
                return instance;
            }
        }

        public static HkdfSha512 HkdfSha512
        {
            get
            {
                HkdfSha512? instance = s_HkdfSha512;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_HkdfSha512, new HkdfSha512(), null);
                    instance = s_HkdfSha512;
                }
                return instance;
            }
        }

        public int MaxCount => _maxCount;

        public int MaxSaltSize => _maxSaltSize;

        public int MinSaltSize => _minSaltSize;

        public byte[] DeriveBytes(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            int count)
        {
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (count < 0)
            {
                throw Error.ArgumentOutOfRange_DeriveNegativeCount(nameof(count));
            }
            if (count > _maxCount)
            {
                throw Error.ArgumentOutOfRange_DeriveInvalidCount(nameof(count), _maxCount);
            }
            if (count == 0)
            {
                return Array.Empty<byte>();
            }

            byte[] bytes = new byte[count];
            DeriveBytesCore(inputKeyingMaterial, salt, info, bytes);
            return bytes;
        }

        public void DeriveBytes(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (bytes.Length > _maxCount)
            {
                throw Error.Argument_DeriveInvalidCount(nameof(bytes), _maxCount);
            }
            if (bytes.Overlaps(salt))
            {
                throw Error.Argument_OverlapSalt(nameof(bytes));
            }
            if (bytes.Overlaps(info))
            {
                throw Error.Argument_OverlapInfo(nameof(bytes));
            }
            if (bytes.IsEmpty)
            {
                return;
            }

            DeriveBytesCore(inputKeyingMaterial, salt, info, bytes);
        }

        public Key DeriveKey(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Algorithm algorithm,
            in KeyCreationParameters creationParameters = default)
        {
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            int seedSize = algorithm.GetSeedSize();
            if (seedSize > _maxCount)
            {
                throw Error.NotSupported_CreateKey();
            }
            Debug.Assert(seedSize > 0 && seedSize <= 64);

            SecureMemoryHandle? keyHandle = default;
            PublicKey? publicKey = default;
            bool success = false;

            try
            {
                Span<byte> seed = stackalloc byte[seedSize];
                try
                {
                    DeriveBytesCore(inputKeyingMaterial, salt, info, seed);
                    algorithm.CreateKey(seed, out keyHandle, out publicKey);
                    success = true;
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
                }
            }
            finally
            {
                if (!success && keyHandle != null)
                {
                    keyHandle.Dispose();
                }
            }

            return new Key(algorithm, in creationParameters, keyHandle, publicKey);
        }

        public byte[] DeriveBytes(
            SharedSecret sharedSecret,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            int count)
        {
            if (sharedSecret == null)
            {
                throw Error.ArgumentNull_SharedSecret(nameof(sharedSecret));
            }
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (count < 0)
            {
                throw Error.ArgumentOutOfRange_DeriveNegativeCount(nameof(count));
            }
            if (count > _maxCount)
            {
                throw Error.ArgumentOutOfRange_DeriveInvalidCount(nameof(count), _maxCount);
            }
            if (count == 0)
            {
                return Array.Empty<byte>();
            }

            byte[] bytes = new byte[count];
            DeriveBytesCore(sharedSecret.Handle, salt, info, bytes);
            return bytes;
        }

        public void DeriveBytes(
            SharedSecret sharedSecret,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            if (sharedSecret == null)
            {
                throw Error.ArgumentNull_SharedSecret(nameof(sharedSecret));
            }
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (bytes.Length > _maxCount)
            {
                throw Error.Argument_DeriveInvalidCount(nameof(bytes), _maxCount);
            }
            if (bytes.Overlaps(salt))
            {
                throw Error.Argument_OverlapSalt(nameof(bytes));
            }
            if (bytes.Overlaps(info))
            {
                throw Error.Argument_OverlapInfo(nameof(bytes));
            }
            if (bytes.IsEmpty)
            {
                return;
            }

            DeriveBytesCore(sharedSecret.Handle, salt, info, bytes);
        }

        public Key DeriveKey(
            SharedSecret sharedSecret,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Algorithm algorithm,
            in KeyCreationParameters creationParameters = default)
        {
            if (sharedSecret == null)
            {
                throw Error.ArgumentNull_SharedSecret(nameof(sharedSecret));
            }
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            int seedSize = algorithm.GetSeedSize();
            if (seedSize > _maxCount)
            {
                throw Error.NotSupported_CreateKey();
            }
            Debug.Assert(seedSize > 0 && seedSize <= 64);

            SecureMemoryHandle? keyHandle = default;
            PublicKey? publicKey = default;
            bool success = false;

            try
            {
                Span<byte> seed = stackalloc byte[seedSize];
                try
                {
                    DeriveBytesCore(sharedSecret.Handle, salt, info, seed);
                    algorithm.CreateKey(seed, out keyHandle, out publicKey);
                    success = true;
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
                }
            }
            finally
            {
                if (!success && keyHandle != null)
                {
                    keyHandle.Dispose();
                }
            }

            return new Key(algorithm, in creationParameters, keyHandle, publicKey);
        }

        internal sealed override int GetKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal sealed override int GetPublicKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal sealed override int GetSeedSize()
        {
            throw Error.NotSupported_CreateKey();
        }

        private protected virtual void DeriveBytesCore(
            SecureMemoryHandle sharedSecretHandle,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            bool mustCallRelease = false;
            try
            {
                sharedSecretHandle.DangerousAddRef(ref mustCallRelease);

                DeriveBytesCore(sharedSecretHandle.DangerousGetSpan(), salt, info, bytes);
            }
            finally
            {
                if (mustCallRelease)
                {
                    sharedSecretHandle.DangerousRelease();
                }
            }
        }

        private protected abstract void DeriveBytesCore(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Span<byte> bytes);
    }
}
==== src/Cryptography/KeyDerivationAlgorithm2.cs ====
using System;
using System.Diagnostics;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  A key derivation algorithm following the "extract-then-expand" paradigm
    //
    //  Candidates
    //
    //      | Algorithm       | Reference | PRK Size  | Salt Size | Info Size | Output Size   |
    //      | --------------- | --------- | --------- | --------- | --------- | ------------- |
    //      | HKDF-SHA-256    | RFC 5869  | 32        | any       | any       | 0..8160       |
    //      | HKDF-SHA-512    | RFC 5869  | 64        | any       | any       | 0..16320      |
    //
    public abstract class KeyDerivationAlgorithm2 : KeyDerivationAlgorithm
    {
        private readonly int _pseudorandomKeySize;

        private protected KeyDerivationAlgorithm2(
            bool supportsSalt,
            int maxCount,
            int pseudorandomKeySize)
            : base(supportsSalt, maxCount)
        {
            Debug.Assert(pseudorandomKeySize > 0);
            Debug.Assert(maxCount > 0);

            _pseudorandomKeySize = pseudorandomKeySize;
        }

        public int PseudorandomKeySize => _pseudorandomKeySize;

        public byte[] Extract(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt)
        {
            if (salt.Length < MinSaltSize || salt.Length > MaxSaltSize)
            {
                throw (MinSaltSize == MaxSaltSize) ? Error.Argument_SaltLength(nameof(salt), MinSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), MinSaltSize, MaxSaltSize);
            }

            byte[] pseudorandomKey = new byte[_pseudorandomKeySize];
            ExtractCore(inputKeyingMaterial, salt, pseudorandomKey);
            return pseudorandomKey;
        }

        public void Extract(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            Span<byte> pseudorandomKey)
        {
            if (salt.Length < MinSaltSize || salt.Length > MaxSaltSize)
            {
                throw (MinSaltSize == MaxSaltSize) ? Error.Argument_SaltLength(nameof(salt), MinSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), MinSaltSize, MaxSaltSize);
            }
            if (pseudorandomKey.Length != _pseudorandomKeySize)
            {
                throw Error.Argument_InvalidPrkLengthExact(nameof(pseudorandomKey), _pseudorandomKeySize);
            }

            ExtractCore(inputKeyingMaterial, salt, pseudorandomKey);
        }

        public byte[] Extract(
            SharedSecret sharedSecret,
            ReadOnlySpan<byte> salt)
        {
            if (sharedSecret == null)
            {
                throw Error.ArgumentNull_SharedSecret(nameof(sharedSecret));
            }
            if (salt.Length < MinSaltSize || salt.Length > MaxSaltSize)
            {
                throw (MinSaltSize == MaxSaltSize) ? Error.Argument_SaltLength(nameof(salt), MinSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), MinSaltSize, MaxSaltSize);
            }

            byte[] pseudorandomKey = new byte[_pseudorandomKeySize];
            ExtractCore(sharedSecret.Handle, salt, pseudorandomKey);
            return pseudorandomKey;
        }

        public void Extract(
            SharedSecret sharedSecret,
            ReadOnlySpan<byte> salt,
            Span<byte> pseudorandomKey)
        {
            if (sharedSecret == null)
            {
                throw Error.ArgumentNull_SharedSecret(nameof(sharedSecret));
            }
            if (salt.Length < MinSaltSize || salt.Length > MaxSaltSize)
            {
                throw (MinSaltSize == MaxSaltSize) ? Error.Argument_SaltLength(nameof(salt), MinSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), MinSaltSize, MaxSaltSize);
            }
            if (pseudorandomKey.Length != _pseudorandomKeySize)
            {
                throw Error.Argument_InvalidPrkLengthExact(nameof(pseudorandomKey), _pseudorandomKeySize);
            }

            ExtractCore(sharedSecret.Handle, salt, pseudorandomKey);
        }

        public byte[] Expand(
            ReadOnlySpan<byte> pseudorandomKey,
            ReadOnlySpan<byte> info,
            int count)
        {
            if (pseudorandomKey.Length < _pseudorandomKeySize)
            {
                throw Error.Argument_InvalidPrkLength(nameof(pseudorandomKey), _pseudorandomKeySize);
            }
            if (count < 0)
            {
                throw Error.ArgumentOutOfRange_DeriveNegativeCount(nameof(count));
            }
            if (count > MaxCount)
            {
                throw Error.ArgumentOutOfRange_DeriveInvalidCount(nameof(count), MaxCount);
            }
            if (count == 0)
            {
                return Array.Empty<byte>();
            }

            byte[] bytes = new byte[count];
            ExpandCore(pseudorandomKey, info, bytes);
            return bytes;
        }

        public void Expand(
            ReadOnlySpan<byte> pseudorandomKey,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            if (pseudorandomKey.Length < _pseudorandomKeySize)
            {
                throw Error.Argument_InvalidPrkLength(nameof(pseudorandomKey), _pseudorandomKeySize);
            }
            if (bytes.Length > MaxCount)
            {
                throw Error.Argument_DeriveInvalidCount(nameof(bytes), MaxCount);
            }
            if (bytes.Overlaps(pseudorandomKey))
            {
                throw Error.Argument_OverlapPrk(nameof(bytes));
            }
            if (bytes.Overlaps(info))
            {
                throw Error.Argument_OverlapInfo(nameof(bytes));
            }
            if (bytes.IsEmpty)
            {
                return;
            }

            ExpandCore(pseudorandomKey, info, bytes);
        }

        public Key ExpandKey(
            ReadOnlySpan<byte> pseudorandomKey,
            ReadOnlySpan<byte> info,
            Algorithm algorithm,
            in KeyCreationParameters creationParameters = default)
        {
            if (pseudorandomKey.Length < _pseudorandomKeySize)
            {
                throw Error.Argument_InvalidPrkLength(nameof(pseudorandomKey), _pseudorandomKeySize);
            }
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            int seedSize = algorithm.GetSeedSize();
            if (seedSize > MaxCount)
            {
                throw Error.NotSupported_CreateKey();
            }
            Debug.Assert(seedSize > 0 && seedSize <= 64);

            SecureMemoryHandle? keyHandle = default;
            PublicKey? publicKey = default;
            bool success = false;

            try
            {
                Span<byte> seed = stackalloc byte[seedSize];
                try
                {
                    ExpandCore(pseudorandomKey, info, seed);
                    algorithm.CreateKey(seed, out keyHandle, out publicKey);
                    success = true;
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
                }
            }
            finally
            {
                if (!success && keyHandle != null)
                {
                    keyHandle.Dispose();
                }
            }

            return new Key(algorithm, in creationParameters, keyHandle, publicKey);
        }

        private protected override void DeriveBytesCore(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> info,
            Span<byte> bytes)
        {
            Debug.Assert(bytes.Length <= byte.MaxValue * _pseudorandomKeySize);

            Span<byte> pseudorandomKey = stackalloc byte[_pseudorandomKeySize];
            try
            {
                ExtractCore(inputKeyingMaterial, salt, pseudorandomKey);

                ExpandCore(pseudorandomKey, info, bytes);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(pseudorandomKey);
            }
        }

        private protected abstract void ExpandCore(
            ReadOnlySpan<byte> pseudorandomKey,
            ReadOnlySpan<byte> info,
            Span<byte> bytes);

        private protected virtual void ExtractCore(
            SecureMemoryHandle sharedSecretHandle,
            ReadOnlySpan<byte> salt,
            Span<byte> pseudorandomKey)
        {
            bool mustCallRelease = false;
            try
            {
                sharedSecretHandle.DangerousAddRef(ref mustCallRelease);

                ExtractCore(sharedSecretHandle.DangerousGetSpan(), salt, pseudorandomKey);
            }
            finally
            {
                if (mustCallRelease)
                {
                    sharedSecretHandle.DangerousRelease();
                }
            }
        }

        private protected abstract void ExtractCore(
            ReadOnlySpan<byte> inputKeyingMaterial,
            ReadOnlySpan<byte> salt,
            Span<byte> pseudorandomKey);
    }
}
==== src/Cryptography/KeyExportPolicies.cs ====
using System;

namespace NSec.Cryptography
{
    [Flags]
    public enum KeyExportPolicies
    {
        // Secret key can not be exported
        None = 0,

        // Secret key can be exported multiple times
        AllowPlaintextExport = 1,

        // Secret key can be exported one time
        AllowPlaintextArchiving = 2,
    }
}
==== src/Cryptography/MacAlgorithm.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  A message authentication code (MAC) algorithm
    //
    //  Candidates
    //
    //      | Algorithm    | Reference       | Key Size | Customization | MAC Size |
    //      | ------------ | --------------- | -------- | ------------- | -------- |
    //      | AES-CMAC     | RFC 4493        | 16       | no            | 16       |
    //      | BLAKE2b      | RFC 7693        | 0..64    | no            | 1..64    |
    //      | HMAC-SHA-256 | RFC 2104        | any      | no            | 32       |
    //      | HMAC-SHA-512 | RFC 2104        | any      | no            | 64       |
    //      | KMAC128      | NIST SP 800-185 | any      | yes           | any      |
    //      | KMAC256      | NIST SP 800-185 | any      | yes           | any      |
    //      | KMACXOF128   | NIST SP 800-185 | any      | yes           | any      |
    //      | KMACXOF256   | NIST SP 800-185 | any      | yes           | any      |
    //
    public abstract class MacAlgorithm : Algorithm
    {
        private static Blake2bMac? s_Blake2b_128;
        private static Blake2bMac? s_Blake2b_256;
        private static Blake2bMac? s_Blake2b_512;
        private static HmacSha256? s_HmacSha256;
        private static HmacSha256? s_HmacSha256_128;
        private static HmacSha512? s_HmacSha512;
        private static HmacSha512? s_HmacSha512_256;

        private readonly int _keySize;
        private readonly int _macSize;

        private protected MacAlgorithm(
            int keySize,
            int macSize)
        {
            Debug.Assert(keySize > 0);
            Debug.Assert(macSize > 0);

            _keySize = keySize;
            _macSize = macSize;
        }

        public static Blake2bMac Blake2b_128
        {
            get
            {
                Blake2bMac? instance = s_Blake2b_128;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Blake2b_128, new Blake2bMac(crypto_generichash_blake2b_KEYBYTES, 128 / 8), null);
                    instance = s_Blake2b_128;
                }
                return instance;
            }
        }

        public static Blake2bMac Blake2b_256
        {
            get
            {
                Blake2bMac? instance = s_Blake2b_256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Blake2b_256, new Blake2bMac(crypto_generichash_blake2b_KEYBYTES, 256 / 8), null);
                    instance = s_Blake2b_256;
                }
                return instance;
            }
        }

        public static Blake2bMac Blake2b_512
        {
            get
            {
                Blake2bMac? instance = s_Blake2b_512;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Blake2b_512, new Blake2bMac(crypto_generichash_blake2b_KEYBYTES, 512 / 8), null);
                    instance = s_Blake2b_512;
                }
                return instance;
            }
        }

        public static HmacSha256 HmacSha256
        {
            get
            {
                HmacSha256? instance = s_HmacSha256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_HmacSha256, new HmacSha256(crypto_hash_sha256_BYTES, 256 / 8), null);
                    instance = s_HmacSha256;
                }
                return instance;
            }
        }

        public static HmacSha256 HmacSha256_128
        {
            get
            {
                HmacSha256? instance = s_HmacSha256_128;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_HmacSha256_128, new HmacSha256(crypto_hash_sha256_BYTES, 128 / 8), null);
                    instance = s_HmacSha256_128;
                }
                return instance;
            }
        }

        public static HmacSha512 HmacSha512
        {
            get
            {
                HmacSha512? instance = s_HmacSha512;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_HmacSha512, new HmacSha512(crypto_hash_sha512_BYTES, 512 / 8), null);
                    instance = s_HmacSha512;
                }
                return instance;
            }
        }

        public static HmacSha512 HmacSha512_256
        {
            get
            {
                HmacSha512? instance = s_HmacSha512_256;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_HmacSha512_256, new HmacSha512(crypto_hash_sha512_BYTES, 256 / 8), null);
                    instance = s_HmacSha512_256;
                }
                return instance;
            }
        }

        public int KeySize => _keySize;

        public int MacSize => _macSize;

        public byte[] Mac(
            Key key,
            ReadOnlySpan<byte> data)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }

            byte[] mac = new byte[_macSize];
            MacCore(key.Handle, data, mac);
            return mac;
        }

        public void Mac(
            Key key,
            ReadOnlySpan<byte> data,
            Span<byte> mac)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }
            if (mac.Length != _macSize)
            {
                throw Error.Argument_MacLength(nameof(mac), _macSize);
            }

            MacCore(key.Handle, data, mac);
        }

        public bool Verify(
            Key key,
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> mac)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }

            Span<byte> temp = stackalloc byte[_macSize];
            MacCore(key.Handle, data, temp);
            return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(temp, mac);
        }

        internal abstract void FinalizeCore(
            ref IncrementalMacState state,
            Span<byte> mac);

        internal sealed override int GetKeySize()
        {
            return _keySize;
        }

        internal sealed override int GetPublicKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal abstract override int GetSeedSize();

        internal abstract void InitializeCore(
            SecureMemoryHandle keyHandle,
            out IncrementalMacState state);

        internal abstract void UpdateCore(
            ref IncrementalMacState state,
            ReadOnlySpan<byte> data);

        private protected abstract void MacCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> data,
            Span<byte> mac);
    }
}
==== src/Cryptography/PasswordBasedKeyDerivationAlgorithm.cs ====
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  A password hashing algorithm
    //
    //  Candidates
    //
    //      | Algorithm | Reference |
    //      | --------- | --------- |
    //      | Argon2d   | RFC 9106  |
    //      | Argon2i   | RFC 9106  |
    //      | Argon2id  | RFC 9106  |
    //      | scrypt    | RFC 7914  |
    //
    public abstract class PasswordBasedKeyDerivationAlgorithm : Algorithm
    {
        private readonly int _maxCount;
        private readonly int _maxSaltSize;
        private readonly int _minSaltSize;

        private protected PasswordBasedKeyDerivationAlgorithm(
            int saltSize,
            int maxCount)
        {
            Debug.Assert(saltSize > 0);
            Debug.Assert(maxCount > 0);

            _maxCount = maxCount;
            _maxSaltSize = saltSize;
            _minSaltSize = saltSize;
        }

        public int MaxCount => _maxCount;

        public int MaxSaltSize => _maxSaltSize;

        public int MinSaltSize => _minSaltSize;

        public static Argon2id Argon2id(
            in Argon2Parameters parameters)
        {
            return new Argon2id(in parameters);
        }

        public static Scrypt Scrypt(
            in ScryptParameters parameters)
        {
            return new Scrypt(in parameters);
        }

        public byte[] DeriveBytes(
            string password,
            ReadOnlySpan<byte> salt,
            int count)
        {
            if (password == null)
            {
                throw Error.ArgumentNull_Password(nameof(password));
            }

            return DeriveBytes(MemoryMarshal.AsBytes(password.AsSpan()), salt, count);
        }

        public void DeriveBytes(
            string password,
            ReadOnlySpan<byte> salt,
            Span<byte> bytes)
        {
            if (password == null)
            {
                throw Error.ArgumentNull_Password(nameof(password));
            }

            DeriveBytes(MemoryMarshal.AsBytes(password.AsSpan()), salt, bytes);
        }

        public Key DeriveKey(
            string password,
            ReadOnlySpan<byte> salt,
            Algorithm algorithm,
            in KeyCreationParameters creationParameters = default)
        {
            if (password == null)
            {
                throw Error.ArgumentNull_Password(nameof(password));
            }

            return DeriveKey(MemoryMarshal.AsBytes(password.AsSpan()), salt, algorithm, in creationParameters);
        }

        public byte[] DeriveBytes(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            int count)
        {
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (count < 0)
            {
                throw Error.ArgumentOutOfRange_DeriveNegativeCount(nameof(count));
            }
            if (count > _maxCount)
            {
                throw Error.ArgumentOutOfRange_DeriveInvalidCount(nameof(count), _maxCount);
            }
            if (count == 0)
            {
                return Array.Empty<byte>();
            }

            byte[] bytes = new byte[count];
            if (!TryDeriveBytesCore(password, salt, bytes))
            {
                throw Error.Cryptographic_PasswordBasedKeyDerivationFailed();
            }
            return bytes;
        }

        public void DeriveBytes(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            Span<byte> bytes)
        {
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (bytes.Length > _maxCount)
            {
                throw Error.Argument_DeriveInvalidCount(nameof(bytes), _maxCount);
            }
            if (bytes.IsEmpty)
            {
                return;
            }

            if (!TryDeriveBytesCore(password, salt, bytes))
            {
                throw Error.Cryptographic_PasswordBasedKeyDerivationFailed();
            }
        }

        public Key DeriveKey(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            Algorithm algorithm,
            in KeyCreationParameters creationParameters = default)
        {
            if (salt.Length < _minSaltSize || salt.Length > _maxSaltSize)
            {
                throw (_minSaltSize == _maxSaltSize) ? Error.Argument_SaltLength(nameof(salt), _minSaltSize) : Error.Argument_SaltLengthRange(nameof(salt), _minSaltSize, _maxSaltSize);
            }
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            int seedSize = algorithm.GetSeedSize();
            if (seedSize > _maxCount)
            {
                throw Error.NotSupported_CreateKey();
            }
            Debug.Assert(seedSize > 0 && seedSize <= 64);

            SecureMemoryHandle? keyHandle = default;
            PublicKey? publicKey = default;
            bool success = false;

            try
            {
                Span<byte> seed = stackalloc byte[seedSize];
                try
                {
                    if (!TryDeriveBytesCore(password, salt, seed))
                    {
                        throw Error.Cryptographic_PasswordBasedKeyDerivationFailed();
                    }
                    algorithm.CreateKey(seed, out keyHandle, out publicKey);
                    success = true;
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
                }
            }
            finally
            {
                if (!success && keyHandle != null)
                {
                    keyHandle.Dispose();
                }
            }

            return new Key(algorithm, in creationParameters, keyHandle, publicKey);
        }

        internal sealed override int GetKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal sealed override int GetPublicKeySize()
        {
            throw Error.InvalidOperation_InternalError();
        }

        internal sealed override int GetSeedSize()
        {
            throw Error.NotSupported_CreateKey();
        }

        internal abstract bool TryDeriveBytesCore(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            Span<byte> bytes);
    }
}
==== src/Cryptography/PublicKey.cs ====
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    [DebuggerDisplay("Algorithm = {Algorithm}")]
    public sealed class PublicKey : IEquatable<PublicKey>
    {
        private readonly Algorithm _algorithm;

        private PublicKeyBytes _bytes;

        internal PublicKey(
            Algorithm algorithm)
        {
            _algorithm = algorithm;
        }

        public Algorithm Algorithm => _algorithm;

        public int Size => _algorithm.GetPublicKeySize();

        public static PublicKey Import(
            Algorithm algorithm,
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format)
        {
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            if (!algorithm.TryImportPublicKey(blob, format, out PublicKey publicKey))
            {
                throw Error.Format_InvalidBlob();
            }

            return publicKey;
        }

        public static bool TryImport(
            Algorithm algorithm,
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out PublicKey? result)
        {
            if (algorithm == null)
            {
                throw Error.ArgumentNull_Algorithm(nameof(algorithm));
            }

            if (!algorithm.TryImportPublicKey(blob, format, out PublicKey publicKey))
            {
                result = null;
                return false;
            }

            result = publicKey;
            return true;
        }

        public bool Equals(
            PublicKey? other)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != 8 * sizeof(uint))
            {
                throw Error.InvalidOperation_InternalError();
            }
            if (other == this)
            {
                return true;
            }
            if (other == null || other._algorithm != _algorithm)
            {
                return false;
            }

            ref byte x = ref Unsafe.As<PublicKeyBytes, byte>(ref _bytes);
            ref byte y = ref Unsafe.As<PublicKeyBytes, byte>(ref other._bytes);

            return Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 0 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 0 * sizeof(uint)))
                && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 1 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 1 * sizeof(uint)))
                && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 2 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 2 * sizeof(uint)))
                && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 3 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 3 * sizeof(uint)))
                && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 4 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 4 * sizeof(uint)))
                && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 5 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 5 * sizeof(uint)))
                && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 6 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 6 * sizeof(uint)))
                && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 7 * sizeof(uint))) == Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref y, 7 * sizeof(uint)));
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override bool Equals(
            object? obj)
        {
            return Equals(obj as PublicKey);
        }

        public byte[] Export(
            KeyBlobFormat format)
        {
            _algorithm.TryExportPublicKey(this, format, Span<byte>.Empty, out int blobSize);
            byte[] blob = new byte[blobSize];

            if (!_algorithm.TryExportPublicKey(this, format, blob, out blobSize))
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(blobSize == blob.Length);
            return blob;
        }

        public int GetExportBlobSize(
            KeyBlobFormat format)
        {
            _algorithm.TryExportPublicKey(this, format, Span<byte>.Empty, out int blobSize);
            return blobSize;
        }

        public override int GetHashCode()
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != 8 * sizeof(uint))
            {
                throw Error.InvalidOperation_InternalError();
            }

            ref byte x = ref Unsafe.As<PublicKeyBytes, byte>(ref _bytes);
            uint hashCode = unchecked((uint)_algorithm.GetHashCode());

            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 0 * sizeof(uint))));
            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 1 * sizeof(uint))));
            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 2 * sizeof(uint))));
            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 3 * sizeof(uint))));
            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 4 * sizeof(uint))));
            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 5 * sizeof(uint))));
            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 6 * sizeof(uint))));
            hashCode = unchecked(hashCode * 0xA5555529 + Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref x, 7 * sizeof(uint))));

            return unchecked((int)hashCode);
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override string? ToString()
        {
            return typeof(PublicKey).ToString();
        }

        public bool TryExport(
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return _algorithm.TryExportPublicKey(this, format, blob, out blobSize);
        }

        internal ref PublicKeyBytes GetPinnableReference()
        {
            return ref _bytes;
        }
    }
}
==== src/Cryptography/Scrypt.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  scrypt
    //
    //  References
    //
    //      RFC 7914 - The scrypt Password-Based Key Derivation Function
    //
    //  Parameters
    //
    //      Password Size - Any length.
    //
    //      Salt Size - libsodium uses a length of 32 bytes.
    //
    //      Block Size (r) - libsodium does not accept this parameter and always
    //          uses a default value of 8.
    //
    //      CPU/Memory Cost (N) - Must be larger than 1, a power of 2, and less
    //          than 2^(128*r/8). libsodium computes this parameter from the
    //          'opslimit' and 'memlimit' arguments.
    //
    //      Parallelization (p) - A positive integer less than or equal to
    //          ((2^32-1)*32)/(128*r). libsodium computes this parameter from
    //          the 'opslimit' and 'memlimit' arguments.
    //
    //      Output Size - A positive integer less than or equal to (2^32-1)*32.
    //          libsodium requires this parameter to be at least 16 bytes.
    //
    //  Recommended Parameters
    //
    //      The parameters N, r, and p should be tuned to match CPU power and
    //      memory capacity. RFC 7914, Section 2, mentions r=8 and p=1 as
    //      yielding good results at the time of writing (August 2016).
    //
    //      libsodium includes the following three parameter sets:
    //
    //      | Strength      | opslimit | memlimit              | N    | r | p |
    //      | ------------- | -------- | --------------------- | ---- | - | - |
    //      | "Interactive" | 2^19     | 2^24 bytes   (16 MiB) | 2^14 | 8 | 1 |
    //      | "Moderate"    | 2^22     | 2^27 bytes  (128 MiB) | 2^17 | 8 | 1 |
    //      | "Sensitive"   | 2^25     | 2^30 bytes (1024 MiB) | 2^20 | 8 | 1 |
    //
    public sealed class Scrypt : PasswordBasedKeyDerivationAlgorithm
    {
        private static int s_selfTest;

        private readonly ulong _n;
        private readonly uint _r;
        private readonly uint _p;

        public Scrypt(
            in ScryptParameters parameters) : base(
            saltSize: crypto_pwhash_scryptsalsa208sha256_SALTBYTES,
            maxCount: int.MaxValue)
        {
            long n = parameters.Cost;
            int r = parameters.BlockSize;
            int p = parameters.Parallelization;

            // checks from libsodium/crypto_pwhash/scryptsalsa208sha256/nosse/pwhash_scryptsalsa208sha256_nosse.c
            if (n < 2 || n > uint.MaxValue || unchecked(n & (n - 1)) != 0)
            {
                throw Error.Argument_InvalidScryptParameters(nameof(parameters));
            }
            if (r < 1 || p < 1 || (long)r * p >= 1 << 30)
            {
                throw Error.Argument_InvalidScryptParameters(nameof(parameters));
            }
            if (IntPtr.Size == sizeof(long) ? n > (long)(ulong.MaxValue / 128) / r : n > (int)(uint.MaxValue / 128) / r)
            {
                throw Error.Argument_InvalidScryptParameters(nameof(parameters));
            }
            if (IntPtr.Size == sizeof(long) ? r > (long)(ulong.MaxValue / 128) / p : r > (int)(uint.MaxValue / 128) / p || r > (int)(uint.MaxValue / 256))
            {
                throw Error.Argument_InvalidScryptParameters(nameof(parameters));
            }

            _n = (ulong)n;
            _r = (uint)r;
            _p = (uint)p;

            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal void GetParameters(
            out ScryptParameters parameters)
        {
            parameters.Cost = (long)_n;
            parameters.BlockSize = (int)_r;
            parameters.Parallelization = (int)_p;
        }

        internal override unsafe bool TryDeriveBytesCore(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            Span<byte> bytes)
        {
            Debug.Assert(salt.Length == crypto_pwhash_scryptsalsa208sha256_SALTBYTES);

            const int MinCount = crypto_pwhash_scryptsalsa208sha256_BYTES_MIN;
            bool min = bytes.Length < MinCount;
            byte* temp = stackalloc byte[MinCount];

            try
            {
                fixed (byte* @in = password)
                fixed (byte* salt_ = salt)
                fixed (byte* @out = bytes)
                {
                    int error = crypto_pwhash_scryptsalsa208sha256_ll(
                        @in,
                        (nuint)password.Length,
                        salt_,
                        (nuint)salt.Length,
                        _n,
                        _r,
                        _p,
                        min ? temp : @out,
                        (nuint)(min ? MinCount : bytes.Length));

                    if (min)
                    {
                        Unsafe.CopyBlockUnaligned(@out, temp, (uint)bytes.Length);
                    }

                    return error == 0;
                }
            }
            finally
            {
                Unsafe.InitBlockUnaligned(temp, 0, MinCount);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_pwhash_scryptsalsa208sha256_bytes_max() != (nuint)(IntPtr.Size == sizeof(long) ? 0x1fffffffe0 : uint.MaxValue)) ||
                (crypto_pwhash_scryptsalsa208sha256_bytes_min() != crypto_pwhash_scryptsalsa208sha256_BYTES_MIN) ||
                (crypto_pwhash_scryptsalsa208sha256_memlimit_max() != (nuint)(IntPtr.Size == sizeof(long) ? 68719476736 : uint.MaxValue)) ||
                (crypto_pwhash_scryptsalsa208sha256_memlimit_min() != crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_MIN) ||
                (crypto_pwhash_scryptsalsa208sha256_opslimit_max() != crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_MAX) ||
                (crypto_pwhash_scryptsalsa208sha256_opslimit_min() != crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_MIN) ||
                (crypto_pwhash_scryptsalsa208sha256_saltbytes() != crypto_pwhash_scryptsalsa208sha256_SALTBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/ScryptParameters.cs ====
using System.Runtime.InteropServices;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Auto)]
    public struct ScryptParameters
    {
        public long Cost;
        public int BlockSize;
        public int Parallelization;
    }
}
==== src/Cryptography/Sha256.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  SHA-256
    //
    //      FIPS Secure Hash Algorithm (SHA) with a 256-bit message digest
    //
    //  References:
    //
    //      RFC 6234 - US Secure Hash Algorithms (SHA and SHA-based HMAC and
    //          HKDF)
    //
    //  Parameters:
    //
    //      Input Size - Between 0 and 2^61-1 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Hash Size - 32 bytes (128 bits of security).
    //
    public sealed class Sha256 : HashAlgorithm
    {
        public static readonly int MinHashSize = crypto_hash_sha256_BYTES;
        public static readonly int MaxHashSize = crypto_hash_sha256_BYTES;

        private static int s_selfTest;

        public Sha256() : this(
            hashSize: crypto_hash_sha256_BYTES)
        {
        }

        public Sha256(int hashSize) : base(
            hashSize: hashSize)
        {
            if (hashSize < MinHashSize || hashSize > MaxHashSize)
            {
                throw Error.ArgumentOutOfRange_HashSize(nameof(hashSize), hashSize, MinHashSize, MaxHashSize);
            }
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal unsafe override void FinalizeCore(
            ref IncrementalHashState state,
            Span<byte> hash)
        {
            Debug.Assert(hash.Length == crypto_hash_sha256_BYTES);

            fixed (crypto_hash_sha256_state* state_ = &state.sha256)
            fixed (byte* @out = hash)
            {
                int error = crypto_hash_sha256_final(
                    state_,
                    @out);

                Debug.Assert(error == 0);
            }
        }

        internal unsafe override void InitializeCore(
            out IncrementalHashState state)
        {
            fixed (crypto_hash_sha256_state* state_ = &state.sha256)
            {
                int error = crypto_hash_sha256_init(
                    state_);

                Debug.Assert(error == 0);
            }
        }

        internal unsafe override void UpdateCore(
            ref IncrementalHashState state,
            ReadOnlySpan<byte> data)
        {
            fixed (crypto_hash_sha256_state* state_ = &state.sha256)
            fixed (byte* @in = data)
            {
                int error = crypto_hash_sha256_update(
                    state_,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        private protected unsafe override void HashCore(
            ReadOnlySpan<byte> data,
            Span<byte> hash)
        {
            Debug.Assert(hash.Length == crypto_hash_sha256_BYTES);

            fixed (byte* @out = hash)
            fixed (byte* @in = data)
            {
                int error = crypto_hash_sha256(
                    @out,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_hash_sha256_bytes() != crypto_hash_sha256_BYTES) ||
                (crypto_hash_sha256_statebytes() != (nuint)Unsafe.SizeOf<crypto_hash_sha256_state>()))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/Sha512.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  SHA-512
    //
    //      FIPS Secure Hash Algorithm (SHA) with a 512-bit message digest
    //
    //  References:
    //
    //      RFC 6234 - US Secure Hash Algorithms (SHA and SHA-based HMAC and
    //          HKDF)
    //
    //  Parameters:
    //
    //      Input Size - Between 0 and 2^125-1 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Hash Size - 64 bytes (256 bits of security). The output can be
    //          truncated to 32 bytes (128 bits of security). Note that SHA-512
    //          truncated to 32 bytes/256 bits is not the same as SHA-512/256,
    //          which uses a different initial hash value.
    //
    public sealed class Sha512 : HashAlgorithm
    {
        public static readonly int MinHashSize = 32;
        public static readonly int MaxHashSize = crypto_hash_sha512_BYTES;

        private static int s_selfTest;

        public Sha512() : this(
            hashSize: crypto_hash_sha512_BYTES)
        {
        }

        public Sha512(int hashSize) : base(
            hashSize: hashSize)
        {
            if (hashSize < MinHashSize || hashSize > MaxHashSize)
            {
                throw Error.ArgumentOutOfRange_HashSize(nameof(hashSize), hashSize, MinHashSize, MaxHashSize);
            }
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal unsafe override void FinalizeCore(
            ref IncrementalHashState state,
            Span<byte> hash)
        {
            Debug.Assert(hash.Length <= crypto_hash_sha512_BYTES);

            byte* temp = stackalloc byte[crypto_hash_sha512_BYTES];

            fixed (crypto_hash_sha512_state* state_ = &state.sha512)
            {
                int error = crypto_hash_sha512_final(
                    state_,
                    temp);

                Debug.Assert(error == 0);
            }

            fixed (byte* @out = hash)
            {
                Unsafe.CopyBlockUnaligned(@out, temp, (uint)hash.Length);
            }
        }

        internal unsafe override void InitializeCore(
            out IncrementalHashState state)
        {
            fixed (crypto_hash_sha512_state* state_ = &state.sha512)
            {
                int error = crypto_hash_sha512_init(
                    state_);

                Debug.Assert(error == 0);
            }
        }

        internal unsafe override void UpdateCore(
            ref IncrementalHashState state,
            ReadOnlySpan<byte> data)
        {
            fixed (crypto_hash_sha512_state* state_ = &state.sha512)
            fixed (byte* @in = data)
            {
                int error = crypto_hash_sha512_update(
                    state_,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }
        }

        private protected unsafe override void HashCore(
            ReadOnlySpan<byte> data,
            Span<byte> hash)
        {
            Debug.Assert(hash.Length <= crypto_hash_sha512_BYTES);

            byte* temp = stackalloc byte[crypto_hash_sha512_BYTES];

            fixed (byte* @in = data)
            {
                int error = crypto_hash_sha512(
                    temp,
                    @in,
                    (ulong)data.Length);

                Debug.Assert(error == 0);
            }

            fixed (byte* @out = hash)
            {
                Unsafe.CopyBlockUnaligned(@out, temp, (uint)hash.Length);
            }
        }

        private static void SelfTest()
        {
            if ((crypto_hash_sha512_bytes() != crypto_hash_sha512_BYTES) ||
                (crypto_hash_sha512_statebytes() != (nuint)Unsafe.SizeOf<crypto_hash_sha512_state>()))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/SharedSecret.cs ====
using System;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    [DebuggerDisplay("Size = {Size}")]
    public sealed class SharedSecret : IDisposable
    {
        private const uint NSecBlobHeader = 0xDE7000DE;
        private const int MaxSize = 128;

        private readonly KeyExportPolicies _exportPolicy;
        private readonly SecureMemoryHandle _handle;

        private bool _exported;

        internal SharedSecret(
            in SharedSecretCreationParameters creationParameters,
            SecureMemoryHandle sharedSecretHandle)
        {
            _exportPolicy = creationParameters.ExportPolicy;
            _handle = sharedSecretHandle;
        }

        public KeyExportPolicies ExportPolicy => _exportPolicy;

        public int Size => _handle.Size;

        internal SecureMemoryHandle Handle => _handle;

        public static SharedSecret Import(
            ReadOnlySpan<byte> blob,
            SharedSecretBlobFormat format,
            in SharedSecretCreationParameters creationParameters = default)
        {
            Sodium.Initialize();

            SecureMemoryHandle? sharedSecretHandle = default;
            bool success = false;

            try
            {
                success = TryImportCore(blob, format, out sharedSecretHandle);
            }
            finally
            {
                if (!success && sharedSecretHandle != null)
                {
                    sharedSecretHandle.Dispose();
                }
            }

            if (!success || sharedSecretHandle == null)
            {
                throw Error.Format_InvalidBlob();
            }

            return new SharedSecret(in creationParameters, sharedSecretHandle);
        }

        public static bool TryImport(
            ReadOnlySpan<byte> blob,
            SharedSecretBlobFormat format,
            out SharedSecret? result,
            in SharedSecretCreationParameters creationParameters = default)
        {
            Sodium.Initialize();

            SecureMemoryHandle? sharedSecretHandle = default;
            bool success = false;

            try
            {
                success = TryImportCore(blob, format, out sharedSecretHandle);
            }
            finally
            {
                if (!success && sharedSecretHandle != null)
                {
                    sharedSecretHandle.Dispose();
                }
            }

            result = success && sharedSecretHandle != null ? new SharedSecret(in creationParameters, sharedSecretHandle) : null;
            return success;
        }

        public void Dispose()
        {
            _handle.Dispose();
        }

        public byte[] Export(
            SharedSecretBlobFormat format)
        {
            if (_handle.IsClosed)
            {
                throw new ObjectDisposedException(typeof(SharedSecret).FullName);
            }

            if ((_exportPolicy & KeyExportPolicies.AllowPlaintextExport) == 0)
            {
                if ((_exportPolicy & KeyExportPolicies.AllowPlaintextArchiving) == 0)
                {
                    throw Error.InvalidOperation_ExportNotAllowed();
                }
                if (_exported)
                {
                    throw Error.InvalidOperation_AlreadyArchived();
                }
            }

            TryExportCore(_handle, format, Span<byte>.Empty, out int blobSize);
            byte[] blob = new byte[blobSize];

            if (!TryExportCore(_handle, format, blob, out blobSize))
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(blobSize == blob.Length);
            _exported = true;
            return blob;
        }

        public int GetExportBlobSize(
            SharedSecretBlobFormat format)
        {
            if (_handle.IsClosed)
            {
                throw new ObjectDisposedException(typeof(SharedSecret).FullName);
            }

            TryExportCore(_handle, format, Span<byte>.Empty, out int blobSize);
            return blobSize;
        }

        [EditorBrowsable(EditorBrowsableState.Never)]
        public override string? ToString()
        {
            return typeof(SharedSecret).ToString();
        }

        public bool TryExport(
            SharedSecretBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            if (_handle.IsClosed)
            {
                throw new ObjectDisposedException(typeof(SharedSecret).FullName);
            }

            if ((_exportPolicy & KeyExportPolicies.AllowPlaintextExport) == 0)
            {
                if ((_exportPolicy & KeyExportPolicies.AllowPlaintextArchiving) == 0)
                {
                    throw Error.InvalidOperation_ExportNotAllowed();
                }
                if (_exported)
                {
                    throw Error.InvalidOperation_AlreadyArchived();
                }
            }

            if (!TryExportCore(_handle, format, blob, out blobSize))
            {
                return false;
            }

            _exported = true;
            return true;
        }

        private static bool TryExportCore(
            SecureMemoryHandle sharedSecretHandle,
            SharedSecretBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                SharedSecretBlobFormat.RawSharedSecret => TryExportRaw(sharedSecretHandle, blob, out blobSize),
                SharedSecretBlobFormat.NSecSharedSecret => TryExportNSec(sharedSecretHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static bool TryExportNSec(
            SecureMemoryHandle sharedSecretHandle,
            Span<byte> blob,
            out int blobSize)
        {
            blobSize = sizeof(uint) + sizeof(short) + sizeof(short) + sharedSecretHandle.Size;

            if (blob.Length < blobSize)
            {
                return false;
            }

            BinaryPrimitives.WriteUInt32BigEndian(blob, NSecBlobHeader);
            BinaryPrimitives.WriteInt16LittleEndian(blob[sizeof(uint)..], (short)sharedSecretHandle.Size);
            BinaryPrimitives.WriteInt16LittleEndian(blob[(sizeof(uint) + sizeof(short))..], 0);
            sharedSecretHandle.CopyTo(blob[(sizeof(uint) + sizeof(short) + sizeof(short))..]);
            return true;
        }

        private static bool TryExportRaw(
            SecureMemoryHandle sharedSecretHandle,
            Span<byte> blob,
            out int blobSize)
        {
            blobSize = sharedSecretHandle.Size;

            if (blob.Length < blobSize)
            {
                return false;
            }

            sharedSecretHandle.CopyTo(blob);
            return true;
        }

        private static bool TryImportCore(
            ReadOnlySpan<byte> blob,
            SharedSecretBlobFormat format,
            out SecureMemoryHandle? sharedSecretHandle)
        {
            return format switch
            {
                SharedSecretBlobFormat.RawSharedSecret => TryImportRaw(blob, out sharedSecretHandle),
                SharedSecretBlobFormat.NSecSharedSecret => TryImportNSec(blob, out sharedSecretHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static bool TryImportNSec(
            ReadOnlySpan<byte> blob,
            out SecureMemoryHandle? sharedSecretHandle)
        {
            if (blob.Length < sizeof(uint) + sizeof(short) + sizeof(short) ||
                blob.Length > sizeof(uint) + sizeof(short) + sizeof(short) + MaxSize ||
                BinaryPrimitives.ReadUInt32BigEndian(blob) != NSecBlobHeader ||
                BinaryPrimitives.ReadInt16LittleEndian(blob[sizeof(uint)..]) != blob.Length - (sizeof(uint) + sizeof(short) + sizeof(short)))
            {
                sharedSecretHandle = null;
                return false;
            }

            sharedSecretHandle = SecureMemoryHandle.CreateFrom(blob[(sizeof(uint) + sizeof(short) + sizeof(short))..]);
            return true;
        }

        private static bool TryImportRaw(
            ReadOnlySpan<byte> blob,
            out SecureMemoryHandle? sharedSecretHandle)
        {
            if (blob.Length > MaxSize)
            {
                sharedSecretHandle = null;
                return false;
            }

            sharedSecretHandle = SecureMemoryHandle.CreateFrom(blob);
            return true;
        }
    }
}
==== src/Cryptography/SharedSecretBlobFormat.cs ====
namespace NSec.Cryptography
{
    public enum SharedSecretBlobFormat
    {
        RawSharedSecret = 1,

        NSecSharedSecret = 101,
    }
}
==== src/Cryptography/SharedSecretCreationParameters.cs ====
using System.Runtime.InteropServices;

namespace NSec.Cryptography
{
    [StructLayout(LayoutKind.Auto)]
    public ref struct SharedSecretCreationParameters
    {
        public KeyExportPolicies ExportPolicy;
    }
}
==== src/Cryptography/SignatureAlgorithm.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  A digital signature algorithm
    //
    //  Candidates
    //
    //      | Algorithm   | Reference  | Key Size | Signature Size |
    //      | ----------- | ---------- | -------- | -------------- |
    //      | ECDSA P-256 | FIPS 186-3 | 32       | 64             |
    //      | ECDSA P-521 | FIPS 186-3 | 66       | 132            |
    //      | Ed25519     | RFC 8032   | 32       | 64             |
    //      | Ed448       | RFC 8032   | 57       | 114            |
    //
    public abstract class SignatureAlgorithm : Algorithm
    {
        private static Ed25519? s_Ed25519;
        private static Ed25519ph? s_Ed25519ph;

        private readonly int _privateKeySize;
        private readonly int _publicKeySize;
        private readonly int _signatureSize;

        private protected SignatureAlgorithm(
            int privateKeySize,
            int publicKeySize,
            int signatureSize)
        {
            Debug.Assert(privateKeySize > 0);
            Debug.Assert(publicKeySize > 0);
            Debug.Assert(signatureSize > 0);

            _privateKeySize = privateKeySize;
            _publicKeySize = publicKeySize;
            _signatureSize = signatureSize;
        }

        public static Ed25519 Ed25519
        {
            get
            {
                Ed25519? instance = s_Ed25519;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Ed25519, new Ed25519(), null);
                    instance = s_Ed25519;
                }
                return instance;
            }
        }

        public static Ed25519ph Ed25519ph
        {
            get
            {
                Ed25519ph? instance = s_Ed25519ph;
                if (instance == null)
                {
                    Interlocked.CompareExchange(ref s_Ed25519ph, new Ed25519ph(), null);
                    instance = s_Ed25519ph;
                }
                return instance;
            }
        }

        public int PrivateKeySize => _privateKeySize;

        public int PublicKeySize => _publicKeySize;

        public int SignatureSize => _signatureSize;

        public byte[] Sign(
            Key key,
            ReadOnlySpan<byte> data)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }

            byte[] signature = new byte[_signatureSize];
            SignCore(key.Handle, data, signature);
            return signature;
        }

        public void Sign(
            Key key,
            ReadOnlySpan<byte> data,
            Span<byte> signature)
        {
            if (key == null)
            {
                throw Error.ArgumentNull_Key(nameof(key));
            }
            if (key.Algorithm != this)
            {
                throw Error.Argument_KeyAlgorithmMismatch(nameof(key), nameof(key));
            }
            if (signature.Length != _signatureSize)
            {
                throw Error.Argument_SignatureLength(nameof(signature), _signatureSize);
            }

            SignCore(key.Handle, data, signature);
        }

        public bool Verify(
            PublicKey publicKey,
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature)
        {
            if (publicKey == null)
            {
                throw Error.ArgumentNull_Key(nameof(publicKey));
            }
            if (publicKey.Algorithm != this)
            {
                throw Error.Argument_PublicKeyAlgorithmMismatch(nameof(publicKey), nameof(publicKey));
            }

            return signature.Length == _signatureSize && VerifyCore(in publicKey.GetPinnableReference(), data, signature);
        }

        internal sealed override int GetKeySize()
        {
            return _privateKeySize;
        }

        internal sealed override int GetPublicKeySize()
        {
            return _publicKeySize;
        }

        internal abstract override int GetSeedSize();

        private protected abstract void SignCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> data,
            Span<byte> signature);

        private protected abstract bool VerifyCore(
            in PublicKeyBytes publicKeyBytes,
            ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature);
    }
}
==== src/Cryptography/SignatureAlgorithm2.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  A digital signature algorithm supporting the "init, update, final" interface
    //
    //  Candidates
    //
    //      | Algorithm   | Reference  | Key Size | Signature Size |
    //      | ----------- | ---------- | -------- | -------------- |
    //      | Ed25519ph   | RFC 8032   | 32       | 64             |
    //      | Ed448ph     | RFC 8032   | 57       | 114            |
    //
    public abstract class SignatureAlgorithm2 : SignatureAlgorithm
    {
        private protected SignatureAlgorithm2(
            int privateKeySize,
            int publicKeySize,
            int signatureSize)
            : base(privateKeySize, publicKeySize, signatureSize)
        {
        }

        internal abstract void InitializeCore(
            out IncrementalSignatureState state);

        internal abstract void UpdateCore(
            ref IncrementalSignatureState state,
            ReadOnlySpan<byte> data);

        internal abstract void FinalSignCore(
            ref IncrementalSignatureState state,
            SecureMemoryHandle keyHandle,
            Span<byte> signature);

        internal abstract bool FinalVerifyCore(
            ref IncrementalSignatureState state,
            in PublicKeyBytes publicKeyBytes,
            ReadOnlySpan<byte> signature);
    }
}
==== src/Cryptography/Sodium.cs ====
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    internal static class Sodium
    {
        private static int s_initialized;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static void Initialize()
        {
            if (s_initialized == 0)
            {
                InitializeCore();
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static unsafe void InitializeCore()
        {
            try
            {
                if (sodium_library_version_major() != SODIUM_LIBRARY_VERSION_MAJOR ||
                    sodium_library_version_minor() != SODIUM_LIBRARY_VERSION_MINOR)
                {
                    string? version = Marshal.PtrToStringAnsi(sodium_version_string());
                    throw (version != null && version != SODIUM_VERSION_STRING)
                        ? Error.InvalidOperation_InitializationFailed_VersionMismatch(SODIUM_VERSION_STRING, version)
                        : Error.InvalidOperation_InitializationFailed();
                }

                if (sodium_set_misuse_handler(&InternalError) != 0)
                {
                    throw Error.InvalidOperation_InitializationFailed();
                }

                // sodium_init() returns 0 on success, -1 on failure, and 1 if the
                // library had already been initialized.
                if (sodium_init() < 0)
                {
                    throw Error.InvalidOperation_InitializationFailed();
                }
            }
            catch (DllNotFoundException e)
            {
                throw Error.PlatformNotSupported_Initialization(e);
            }
            catch (BadImageFormatException e)
            {
                throw Error.PlatformNotSupported_Initialization(e);
            }

            Interlocked.Exchange(ref s_initialized, 1);
        }

        [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
        private static void InternalError()
        {
            throw Error.InvalidOperation_InternalError();
        }
    }
}
==== src/Cryptography/X25519.cs ====
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  X25519
    //
    //      Elliptic Curve Diffie-Hellman (ECDH) based on the curve25519 curve
    //
    //  References:
    //
    //      RFC 7748 - Elliptic Curves for Security
    //
    //      RFC 5958 - Asymmetric Key Packages
    //
    //      RFC 8410 - Algorithm Identifiers for Ed25519, Ed448, X25519, and
    //          X448 for Use in the Internet X.509 Public Key Infrastructure
    //
    //  Parameters:
    //
    //      Private Key Size - 32 bytes.
    //
    //      Public Key Size - 32 bytes.
    //
    //      Shared Secret Size - 32 bytes.
    //
    public sealed class X25519 : KeyAgreementAlgorithm
    {
        private static readonly PrivateKeyFormatter s_nsecPrivateKeyFormatter = new X25519PrivateKeyFormatter(new byte[] { 0xDE, 0x66, 0x41, 0xDE, crypto_scalarmult_curve25519_SCALARBYTES, 0, crypto_scalarmult_curve25519_BYTES, 0 });

        private static readonly PublicKeyFormatter s_nsecPublicKeyFormatter = new X25519PublicKeyFormatter(new byte[] { 0xDE, 0x67, 0x41, 0xDE, crypto_scalarmult_curve25519_SCALARBYTES, 0, crypto_scalarmult_curve25519_BYTES, 0 });

        private static readonly PrivateKeyFormatter s_pkixPrivateKeyFormatter = new X25519PrivateKeyFormatter(new byte[]
        {
            // +-- SEQUENCE (3 elements)
            //     +-- INTEGER 0
            //     +-- SEQUENCE (1 element)
            //     |   +-- OBJECT IDENTIFIER 1.3.101.110
            //     +-- OCTET STRING (1 element)
            //         +-- OCTET STRING (32 bytes)
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2B, 0x65, 0x6E, 0x04, 0x22, 0x04, 0x20,
        });

        private static readonly PublicKeyFormatter s_pkixPublicKeyFormatter = new X25519PublicKeyFormatter(new byte[]
        {
            // +-- SEQUENCE (2 elements)
            //     +-- SEQUENCE (1 element)
            //     |   +-- OBJECT IDENTIFIER 1.3.101.110
            //     +-- BIT STRING (256 bits)
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65,
            0x6E, 0x03, 0x21, 0x00,
        });

        private static readonly PrivateKeyFormatter s_rawPrivateKeyFormatter = new X25519PrivateKeyFormatter(Array.Empty<byte>());

        private static readonly PublicKeyFormatter s_rawPublicKeyFormatter = new X25519PublicKeyFormatter(Array.Empty<byte>());

        private static int s_selfTest;

        public X25519() : base(
            privateKeySize: crypto_scalarmult_curve25519_SCALARBYTES,
            publicKeySize: crypto_scalarmult_curve25519_SCALARBYTES,
            sharedSecretSize: crypto_scalarmult_curve25519_BYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override unsafe void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_scalarmult_curve25519_SCALARBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(seed.Length == crypto_scalarmult_curve25519_SCALARBYTES);

            publicKey = new PublicKey(this);
            keyHandle = SecureMemoryHandle.CreateFrom(seed);

            fixed (PublicKeyBytes* q = publicKey)
            {
                int error = crypto_scalarmult_curve25519_base(q, keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((((byte*)q)[crypto_scalarmult_curve25519_SCALARBYTES - 1] & 0x80) == 0);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_scalarmult_curve25519_SCALARBYTES;
        }

        private protected unsafe override bool AgreeCore(
            SecureMemoryHandle keyHandle,
            in PublicKeyBytes otherPartyPublicKey,
            out SecureMemoryHandle? sharedSecretHandle)
        {
            if (Unsafe.SizeOf<PublicKeyBytes>() != crypto_scalarmult_curve25519_SCALARBYTES)
            {
                throw Error.InvalidOperation_InternalError();
            }

            Debug.Assert(keyHandle.Size == crypto_scalarmult_curve25519_SCALARBYTES);

            sharedSecretHandle = SecureMemoryHandle.Create(crypto_scalarmult_curve25519_BYTES);

            fixed (PublicKeyBytes* p = &otherPartyPublicKey)
            {
                int error = crypto_scalarmult_curve25519(sharedSecretHandle, keyHandle, p);

                return error == 0;
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawPrivateKey => s_rawPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecPrivateKey => s_nsecPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.PkixPrivateKey => s_pkixPrivateKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.PkixPrivateKeyText => s_pkixPrivateKeyFormatter.TryExportText(keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryExportPublicKey(
            PublicKey publicKey,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawPublicKey => s_rawPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                KeyBlobFormat.NSecPublicKey => s_nsecPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                KeyBlobFormat.PkixPublicKey => s_pkixPublicKeyFormatter.TryExport(in publicKey.GetPinnableReference(), blob, out blobSize),
                KeyBlobFormat.PkixPublicKeyText => s_pkixPublicKeyFormatter.TryExportText(in publicKey.GetPinnableReference(), blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = new PublicKey(this);

            return format switch
            {
                KeyBlobFormat.RawPrivateKey => s_rawPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                KeyBlobFormat.NSecPrivateKey => s_nsecPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPrivateKey => s_pkixPrivateKeyFormatter.TryImport(blob, out keyHandle, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPrivateKeyText => s_pkixPrivateKeyFormatter.TryImportText(blob, out keyHandle, out publicKey.GetPinnableReference()),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportPublicKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out PublicKey publicKey)
        {
            publicKey = new PublicKey(this);

            return format switch
            {
                KeyBlobFormat.RawPublicKey => s_rawPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                KeyBlobFormat.NSecPublicKey => s_nsecPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPublicKey => s_pkixPublicKeyFormatter.TryImport(blob, out publicKey.GetPinnableReference()),
                KeyBlobFormat.PkixPublicKeyText => s_pkixPublicKeyFormatter.TryImportText(blob, out publicKey.GetPinnableReference()),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static void SelfTest()
        {
            if ((crypto_scalarmult_curve25519_bytes() != crypto_scalarmult_curve25519_BYTES) ||
                (crypto_scalarmult_curve25519_scalarbytes() != crypto_scalarmult_curve25519_SCALARBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
==== src/Cryptography/XChaCha20Poly1305.cs ====
using System;
using System.Diagnostics;
using System.Threading;
using NSec.Cryptography.Formatting;
using static Interop.Libsodium;

namespace NSec.Cryptography
{
    //
    //  XChaCha20-Poly1305
    //
    //      Authenticated Encryption with Associated Data (AEAD) algorithm
    //      based the XChaCha20 stream cipher and the Poly1305 authenticator
    //
    //  References:
    //
    //      draft-irtf-cfrg-xchacha-03 - XChaCha: eXtended-nonce ChaCha and
    //          AEAD_XChaCha20_Poly1305
    //
    //      RFC 5116 - An Interface and Algorithms for Authenticated Encryption
    //
    //  Parameters:
    //
    //      Key Size - 32 bytes.
    //
    //      Nonce Size - 24 bytes.
    //
    //      Tag Size - 16 bytes.
    //
    //      Plaintext Size - Between 0 and 2^38-64 bytes. (A Span<byte> can hold
    //          only up to 2^31-1 bytes.)
    //
    //      Associated Data Size - Between 0 and 2^64-1 bytes.
    //
    //      Ciphertext Size - The ciphertext always has the size of the
    //          plaintext plus the tag size.
    //
    public sealed class XChaCha20Poly1305 : AeadAlgorithm
    {
        private const uint NSecBlobHeader = 0xDE6148DE;

        private static int s_selfTest;

        public XChaCha20Poly1305() : base(
            keySize: crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
            nonceSize: crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
            tagSize: crypto_aead_xchacha20poly1305_ietf_ABYTES)
        {
            if (s_selfTest == 0)
            {
                SelfTest();
                Interlocked.Exchange(ref s_selfTest, 1);
            }
        }

        internal override void CreateKey(
            ReadOnlySpan<byte> seed,
            out SecureMemoryHandle keyHandle,
            out PublicKey? publicKey)
        {
            Debug.Assert(seed.Length == crypto_aead_xchacha20poly1305_ietf_KEYBYTES);

            publicKey = null;
            keyHandle = SecureMemoryHandle.CreateFrom(seed);
        }

        private protected unsafe override void EncryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> ciphertext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
            Debug.Assert(ciphertext.Length == plaintext.Length + crypto_aead_xchacha20poly1305_ietf_ABYTES);

            fixed (byte* c = ciphertext)
            fixed (byte* m = plaintext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_xchacha20poly1305_ietf_encrypt(
                    c,
                    out ulong clen_p,
                    m,
                    (ulong)plaintext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    null,
                    n,
                    keyHandle);

                Debug.Assert(error == 0);
                Debug.Assert((ulong)ciphertext.Length == clen_p);
            }
        }

        internal override int GetSeedSize()
        {
            return crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
        }

        private protected unsafe override bool DecryptCore(
            SecureMemoryHandle keyHandle,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> associatedData,
            ReadOnlySpan<byte> ciphertext,
            Span<byte> plaintext)
        {
            Debug.Assert(keyHandle.Size == crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
            Debug.Assert(nonce.Length == crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
            Debug.Assert(plaintext.Length == ciphertext.Length - crypto_aead_xchacha20poly1305_ietf_ABYTES);

            fixed (byte* m = plaintext)
            fixed (byte* c = ciphertext)
            fixed (byte* ad = associatedData)
            fixed (byte* n = nonce)
            {
                int error = crypto_aead_xchacha20poly1305_ietf_decrypt(
                    m,
                    out ulong mlen_p,
                    null,
                    c,
                    (ulong)ciphertext.Length,
                    ad,
                    (ulong)associatedData.Length,
                    n,
                    keyHandle);

                // libsodium clears plaintext if decryption fails

                Debug.Assert(error != 0 || (ulong)plaintext.Length == mlen_p);
                return error == 0;
            }
        }

        internal override bool TryExportKey(
            SecureMemoryHandle keyHandle,
            KeyBlobFormat format,
            Span<byte> blob,
            out int blobSize)
        {
            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryExport(keyHandle, blob, out blobSize),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryExport(NSecBlobHeader, crypto_aead_xchacha20poly1305_ietf_KEYBYTES, crypto_aead_xchacha20poly1305_ietf_ABYTES, keyHandle, blob, out blobSize),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        internal override bool TryImportKey(
            ReadOnlySpan<byte> blob,
            KeyBlobFormat format,
            out SecureMemoryHandle? keyHandle,
            out PublicKey? publicKey)
        {
            publicKey = null;

            return format switch
            {
                KeyBlobFormat.RawSymmetricKey => RawKeyFormatter.TryImport(crypto_aead_xchacha20poly1305_ietf_KEYBYTES, blob, out keyHandle),
                KeyBlobFormat.NSecSymmetricKey => NSecKeyFormatter.TryImport(NSecBlobHeader, crypto_aead_xchacha20poly1305_ietf_KEYBYTES, crypto_aead_xchacha20poly1305_ietf_ABYTES, blob, out keyHandle),
                _ => throw Error.Argument_FormatNotSupported(nameof(format), format.ToString()),
            };
        }

        private static void SelfTest()
        {
            if ((crypto_aead_xchacha20poly1305_ietf_abytes() != crypto_aead_xchacha20poly1305_ietf_ABYTES) ||
                (crypto_aead_xchacha20poly1305_ietf_keybytes() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) ||
                (crypto_aead_xchacha20poly1305_ietf_npubbytes() != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) ||
                (crypto_aead_xchacha20poly1305_ietf_nsecbytes() != crypto_aead_xchacha20poly1305_ietf_NSECBYTES))
            {
                throw Error.InvalidOperation_InitializationFailed();
            }
        }
    }
}
