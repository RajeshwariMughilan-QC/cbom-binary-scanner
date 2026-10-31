using System;
using System.Security.Cryptography;
using System.Text;

static class Program
{
    static int Main(string[] args)
    {
        byte[] data = Encoding.UTF8.GetBytes(args.Length > 0 ? args[0] : "bundle");
        byte[] digest = SHA256.HashData(data);

        using Aes aes = Aes.Create();
        aes.KeySize = 256;
        byte[] sealedBytes = aes.EncryptCbc(digest, aes.IV);

        using RSA rsa = RSA.Create(3072);
        byte[] signature = rsa.SignData(sealedBytes, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);

        Console.WriteLine(Convert.ToHexString(signature).Length);
        return 0;
    }
}
