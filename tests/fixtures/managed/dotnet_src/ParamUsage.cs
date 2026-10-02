// Fixture for the .NET parameter extraction (tests/_internal/managed/test_dotnet_parameters.py).
// Built with `dotnet build -c Release` (SDK 8.0.400) from ParamUsage.csproj; the checked-in
// tests/fixtures/managed/dotnet_dll/ParamUsage.dll is that output. One method per case.
#pragma warning disable SYSLIB0021, SYSLIB0022, SYSLIB0023, SYSLIB0027, SYSLIB0045, CS0618
using System.Security.Cryptography;

public static class ParamUsage
{
    public static RSA Rsa1024() => RSA.Create(1024);

    public static RSA Rsa4096() => RSA.Create(4096);

    public static RSA RsaProvider() => new RSACryptoServiceProvider(2048);

    public static RSA RsaCngKey() => new RSACng(3072);

    public static RSA RsaFromLocal()
    {
        int bits = 3072;
        return RSA.Create(bits);
    }

    public static RSA TernarySize(bool strong) => RSA.Create(strong ? 4096 : 2048);

    public static ECDsa EcNamed() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public static ECDsa EcFriendly() => ECDsa.Create(ECCurve.CreateFromFriendlyName("nistP384"));

    public static ECDiffieHellman EcdhP521() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP521);

    public static Aes Aes256Cbc()
    {
        Aes a = Aes.Create();
        a.KeySize = 256;
        a.Mode = CipherMode.CBC;
        a.Padding = PaddingMode.PKCS7;
        return a;
    }

    public static Aes AesManagedDefault() => new AesManaged();

    public static AesGcm Gcm() => new AesGcm(new byte[32], 16);

    public static TripleDES TripleDesDefault() => TripleDES.Create();

    public static SymmetricAlgorithm LegacyDes() => new DESCryptoServiceProvider();

    public static HashAlgorithm Sha256() => SHA256.Create();

    public static HashAlgorithm Md5Provider() => new MD5CryptoServiceProvider();

    public static RandomNumberGenerator Rng() => RandomNumberGenerator.Create();

    public static byte[] Pbkdf2(string password, byte[] salt) =>
        new Rfc2898DeriveBytes(password, salt, 100000, HashAlgorithmName.SHA256).GetBytes(32);
}
