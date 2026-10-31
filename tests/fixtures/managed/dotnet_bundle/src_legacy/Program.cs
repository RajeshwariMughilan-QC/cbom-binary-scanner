using System;
using System.Security.Cryptography;
using System.Text;

static class Program
{
    static int Main(string[] args)
    {
        byte[] data = Encoding.UTF8.GetBytes(args.Length > 0 ? args[0] : "bundle");
        using (SHA256 sha = SHA256.Create())
        using (Aes aes = Aes.Create())
        using (RSA rsa = RSA.Create())
        {
            byte[] digest = sha.ComputeHash(data);
            aes.KeySize = 256;
            byte[] sealedBytes = aes.CreateEncryptor().TransformFinalBlock(digest, 0, digest.Length);
            byte[] signature = rsa.SignData(sealedBytes, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
            Console.WriteLine(signature.Length);
        }
        return 0;
    }
}
