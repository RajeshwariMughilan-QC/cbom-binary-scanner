// Fixture for the .NET library rules (tests/_internal/params/test_dotnet_library_rules.py):
// NSec algorithm properties, Sodium.Core methods and PasswordHash strengths, IdentityModel
// credentials. One method per case; LibUsage.dll in tests/fixtures/managed/dotnet_dll/ is the
// Release build of LibUsage.csproj.
using Microsoft.IdentityModel.Tokens;
using NSec.Cryptography;

public static class LibUsage
{
    public static object NsecAes() => Key.Create(AeadAlgorithm.Aes256Gcm);

    public static object NsecEd25519() => Key.Create(SignatureAlgorithm.Ed25519);

    public static object NsecHmacTruncated() => MacAlgorithm.HmacSha256_128;

    public static object NsecSha512Truncated() => HashAlgorithm.Sha512_256;

    public static object NsecArgon2() => PasswordBasedKeyDerivationAlgorithm.Argon2id(
        new Argon2Parameters { DegreeOfParallelism = 1, MemorySize = 1 << 16, NumberOfPasses = 3 });

    public static string SodiumArgonModerate() =>
        Sodium.PasswordHash.ArgonHashString("pw", Sodium.PasswordHash.StrengthArgon.Moderate);

    public static string SodiumArgonExplicit() =>
        Sodium.PasswordHash.ArgonHashString("pw", 5, 1 << 26);

    public static byte[] SodiumAes(byte[] m, byte[] n, byte[] k) =>
        Sodium.SecretAeadAes.Encrypt(m, n, k);

    public static object JwtRs256(SecurityKey key) =>
        new SigningCredentials(key, SecurityAlgorithms.RsaSha256);

    public static object JwtHmacUri(SecurityKey key) =>
        new SigningCredentials(key, SecurityAlgorithms.HmacSha512Signature);

    public static object JweRsaOaep(SecurityKey key) =>
        new EncryptingCredentials(key, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512);
}
