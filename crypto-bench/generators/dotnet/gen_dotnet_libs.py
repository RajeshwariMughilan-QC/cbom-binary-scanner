#!/usr/bin/env python3
""".NET library inputs (GAPS.md step 5).

Libraries (NuGet, pinned, MIT): BouncyCastle.Cryptography 2.4.0, NSec.Cryptography 24.4.0, Sodium.Core 1.3.5,
System.IdentityModel.Tokens.Jwt 8.2.0; and the .NET 10 base library's ML-KEM / ML-DSA (`MLKem`, `MLDsa`) plus the
.NET algorithm cells missing so far (AES-128-CBC, RSA-2048 OAEP).

Built in mcr.microsoft.com/dotnet/sdk:10.0; apps target net8.0 (RollForward=Major, run on the .NET 10 runtime) or
net10.0 for the PQC types.  Every app is RUN before emission; the emitted input is its compiled assembly (.dll).
Layer 2 (.NET had only single-file before): reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256,
SHA-256, MD5, ML-KEM-768) as T1, T2 wrappers, T3 names in an embedded JSON resource, T4 reflection +
CryptoConfig by computed name, T5 base64 names, T6 Obfuscar (renaming + string hiding), T8 single-file
(framework-dependent, linux-x64), T10 P/Invoke into libcrypto (SHA-256, AES-256-GCM in OpenSSL), T12 Obfuscar +
single-file.  Negatives: hello world, names only in strings.
"""
import base64
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter  # noqa: E402
from script_common import Snippets, docker, findings_from  # noqa: E402

ROOT = HERE.parent.parent
W = Path(os.environ.get("BDOTNETLIBGEN", ROOT / "build" / "dotnetlib_work"))
IMG = "mcr.microsoft.com/dotnet/sdk:10.0"
NUGET = {"bc": ("BouncyCastle.Cryptography", "2.4.0"), "nsec": ("NSec.Cryptography", "24.4.0"), "sodium": ("Sodium.Core", "1.3.5"),
         "jwt": ("System.IdentityModel.Tokens.Jwt", "8.2.0")}
OBFUSCAR = "2.2.40"
USINGS = {"bcl": ["System", "System.Security.Cryptography"],
          "bc": ["Org.BouncyCastle.Crypto", "Org.BouncyCastle.Crypto.Engines", "Org.BouncyCastle.Crypto.Modes", "Org.BouncyCastle.Crypto.Paddings",
                 "Org.BouncyCastle.Crypto.Parameters", "Org.BouncyCastle.Crypto.Generators", "Org.BouncyCastle.Crypto.Encodings",
                 "Org.BouncyCastle.Crypto.Digests", "Org.BouncyCastle.Crypto.Macs", "Org.BouncyCastle.Crypto.Signers", "Org.BouncyCastle.Security",
                 "Org.BouncyCastle.Asn1.Sec"],
          "nsec": ["NSec.Cryptography"], "sodium": ["Sodium"],
          "jwt": ["System.IdentityModel.Tokens.Jwt", "Microsoft.IdentityModel.Tokens", "System.Security.Cryptography"]}
CAT = ["dotnet-api"]
S = Snippets()
S256 = ("SHA-256", {})
NET10 = {"n10_mlkem", "n10_mldsa"}
# ---- base library gaps + .NET 10 PQC
S.add("n_aes128cbc", ["bcl"], "using (var a = Aes.Create()) { a.KeySize = 128; a.Key = new byte[16]; a.EncryptCbc(new byte[16], new byte[16]); }", [("AES-128-CBC", {})], "a.KeySize = 128")
S.add("n_rsa2048_oaep", ["bcl"], "using (var r = RSA.Create(2048)) { r.Encrypt(new byte[8], RSAEncryptionPadding.OaepSHA256); }",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "RSA.Create(2048)")
S.add("n10_mlkem", ["bcl"], "if (MLKem.IsSupported) { using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); k.Encapsulate(out byte[] ct, out byte[] ss); }",
      [("ML-KEM-768", {})], "MLKemAlgorithm.MLKem768")
S.add("n10_mldsa", ["bcl"], "if (MLDsa.IsSupported) { using var k = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65); k.SignData(new byte[4]); }",
      [("ML-DSA-65", {})], "MLDsaAlgorithm.MLDsa65")
# ---- BouncyCastle.Cryptography
S.add("bc_aesgcm", ["bc"], "var g = new GcmBlockCipher(new AesEngine()); g.Init(true, new AeadParameters(new KeyParameter(new byte[32]), 128, new byte[12]));",
      [("AES-256-GCM", {})], "new GcmBlockCipher(new AesEngine())")
S.add("bc_chacha", ["bc"], "var cp = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305(); cp.Init(true, new AeadParameters(new KeyParameter(new byte[32]), 128, new byte[12]));",
      [("ChaCha20-Poly1305", {})], "new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305()")
S.add("bc_3des", ["bc"], "var t = new PaddedBufferedBlockCipher(new CbcBlockCipher(new DesEdeEngine())); t.Init(true, new ParametersWithIV(new KeyParameter(new byte[24]), new byte[8]));",
      [("3DES", {"mode": "CBC"})], "new DesEdeEngine()")
S.add("bc_blowfish", ["bc"], "var bf = new BlowfishEngine(); bf.Init(true, new KeyParameter(new byte[16]));", [("Blowfish", {})], "new BlowfishEngine()")
S.add("bc_rsa_oaep", ["bc"], "var rg = new RsaKeyPairGenerator(); rg.Init(new KeyGenerationParameters(new SecureRandom(), 2048)); var rkp = rg.GenerateKeyPair(); "
      "var oe = new OaepEncoding(new RsaEngine(), new Sha256Digest()); oe.Init(true, rkp.Public); oe.ProcessBlock(new byte[4], 0, 4);",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "new KeyGenerationParameters(new SecureRandom(), 2048)")
S.add("bc_ecdsa", ["bc"], "var eg = GeneratorUtilities.GetKeyPairGenerator(\"ECDSA\"); eg.Init(new ECKeyGenerationParameters(SecObjectIdentifiers.SecP256r1, new SecureRandom())); "
      "var ekp = eg.GenerateKeyPair(); var es = SignerUtilities.GetSigner(\"SHA256withECDSA\"); es.Init(true, ekp.Private); es.BlockUpdate(new byte[4], 0, 4); es.GenerateSignature();",
      [("ECDSA", {"curve": "secp256r1"}), S256], "SecObjectIdentifiers.SecP256r1")
S.add("bc_ed25519", ["bc"], "var dg = new Ed25519KeyPairGenerator(); dg.Init(new Ed25519KeyGenerationParameters(new SecureRandom())); var dkp = dg.GenerateKeyPair(); "
      "var ds = new Ed25519Signer(); ds.Init(true, dkp.Private); ds.BlockUpdate(new byte[4], 0, 4); ds.GenerateSignature();", [("Ed25519", {})], "new Ed25519KeyPairGenerator()")
S.add("bc_x25519", ["bc"], "var xg = new X25519KeyPairGenerator(); xg.Init(new X25519KeyGenerationParameters(new SecureRandom())); xg.GenerateKeyPair();", [("X25519", {})], "new X25519KeyPairGenerator()")
S.add("bc_sha3", ["bc"], "var s3 = new Sha3Digest(256); s3.BlockUpdate(new byte[4], 0, 4); s3.DoFinal(new byte[32], 0);", [("SHA3-256", {})], "new Sha3Digest(256)")
S.add("bc_md5", ["bc"], "var m5 = new MD5Digest(); m5.BlockUpdate(new byte[4], 0, 4); m5.DoFinal(new byte[16], 0);", [("MD5", {})], "new MD5Digest()")
S.add("bc_hmac", ["bc"], "var hm = new HMac(new Sha256Digest()); hm.Init(new KeyParameter(new byte[32])); hm.BlockUpdate(new byte[4], 0, 4); hm.DoFinal(new byte[32], 0);",
      [("HMAC", {"hash": "SHA-256"}), S256], "new HMac(new Sha256Digest())")
S.add("bc_scrypt", ["bc"], "SCrypt.Generate(new byte[4], new byte[16], 16384, 8, 1, 32);", [("scrypt", {})], "SCrypt.Generate(")
S.add("bc_bcrypt", ["bc"], "OpenBsdBCrypt.Generate(\"pw\".ToCharArray(), new byte[16], 10);", [("bcrypt", {})], "OpenBsdBCrypt.Generate(")   # BC.NET 2.4.0 has no Argon2
# ---- NSec
for key, expr, gt in [("ns_aesgcm", "AeadAlgorithm.Aes256Gcm", ("AES-256-GCM", {})), ("ns_chacha", "AeadAlgorithm.ChaCha20Poly1305", ("ChaCha20-Poly1305", {})),
                      ("ns_xchacha", "AeadAlgorithm.XChaCha20Poly1305", ("XChaCha20-Poly1305", {}))]:
    S.add(key, ["nsec"], f"{{ var alg = {expr}; using var k = Key.Create(alg); alg.Encrypt(k, new byte[alg.NonceSize], null, new byte[4]); }}", [gt], expr)
S.add("ns_ed25519", ["nsec"], "{ var sa = SignatureAlgorithm.Ed25519; using var k = Key.Create(sa); sa.Sign(k, new byte[4]); }", [("Ed25519", {})], "SignatureAlgorithm.Ed25519")
S.add("ns_x25519", ["nsec"], "{ using var k = Key.Create(KeyAgreementAlgorithm.X25519); }", [("X25519", {})], "KeyAgreementAlgorithm.X25519")
S.add("ns_blake2b", ["nsec"], "NSec.Cryptography.HashAlgorithm.Blake2b_256.Hash(new byte[4]);", [("BLAKE2b", {})], "HashAlgorithm.Blake2b_256")
S.add("ns_sha512", ["nsec"], "NSec.Cryptography.HashAlgorithm.Sha512.Hash(new byte[4]);", [("SHA-512", {})], "HashAlgorithm.Sha512")
S.add("ns_hmac", ["nsec"], "{ var ma = MacAlgorithm.HmacSha256; using var k = Key.Create(ma); ma.Mac(k, new byte[4]); }", [("HMAC", {"hash": "SHA-256"}), S256], "MacAlgorithm.HmacSha256")
S.add("ns_argon2", ["nsec"], "PasswordBasedKeyDerivationAlgorithm.Argon2id(new Argon2Parameters { DegreeOfParallelism = 1, MemorySize = 1 << 16, NumberOfPasses = 3 })"
      ".DeriveBytes(\"pw\", new byte[16], 32);", [("Argon2id", {})], "PasswordBasedKeyDerivationAlgorithm.Argon2id(")
# ---- Sodium.Core
S.add("sc_secretbox", ["sodium"], "SecretBox.Create(new byte[4], new byte[24], new byte[32]);", [("XSalsa20-Poly1305", {})], "SecretBox.Create(")
S.add("sc_sign", ["sodium"], "var skp = PublicKeyAuth.GenerateKeyPair(); PublicKeyAuth.Sign(new byte[4], skp.PrivateKey);", [("Ed25519", {})], "PublicKeyAuth.GenerateKeyPair()")
S.add("sc_box", ["sodium"], "PublicKeyBox.GenerateKeyPair();", [("X25519", {})], "PublicKeyBox.GenerateKeyPair()")
S.add("sc_generichash", ["sodium"], "GenericHash.Hash(new byte[4], null, 32);", [("BLAKE2b", {})], "GenericHash.Hash(")
S.add("sc_pwhash", ["sodium"], "PasswordHash.ArgonHashString(\"pw\", PasswordHash.StrengthArgon.Interactive);", [("Argon2id", {})], "PasswordHash.ArgonHashString(")
S.add("sc_aead", ["sodium"], "SecretAeadChaCha20Poly1305IETF.Encrypt(new byte[4], new byte[12], new byte[32]);", [("ChaCha20-Poly1305", {})], "SecretAeadChaCha20Poly1305IETF.Encrypt(")
# ---- IdentityModel JWT
for key, cred, gt, needle in [
        ("jwt_hs256", "new SigningCredentials(new SymmetricSecurityKey(new byte[32]), SecurityAlgorithms.HmacSha256)", [("HMAC", {"hash": "SHA-256"}), S256], "SecurityAlgorithms.HmacSha256"),
        ("jwt_rs256", "new SigningCredentials(new RsaSecurityKey(RSA.Create(2048)), SecurityAlgorithms.RsaSha256)", [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "SecurityAlgorithms.RsaSha256"),
        ("jwt_es256", "new SigningCredentials(new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)), SecurityAlgorithms.EcdsaSha256)", [("ECDSA", {"curve": "secp256r1"}), S256], "SecurityAlgorithms.EcdsaSha256")]:
    S.add(key, ["jwt"], f"{{ var h = new JwtSecurityTokenHandler(); h.WriteToken(h.CreateToken(new SecurityTokenDescriptor {{ SigningCredentials = {cred} }})); }}", gt, needle)


def csproj(libs, tfm, extra=""):
    refs = "".join(f'<PackageReference Include="{NUGET[l][0]}" Version="{NUGET[l][1]}" />' for l in libs if l in NUGET)
    return (f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>{tfm}</TargetFramework><AssemblyName>BenchApp</AssemblyName>'
            '<Nullable>disable</Nullable><ImplicitUsings>disable</ImplicitUsings><RollForward>Major</RollForward><Deterministic>true</Deterministic>'
            '<NoWarn>CS0618;SYSLIB0021;SYSLIB0022;SYSLIB0023;SYSLIB0041;SYSLIB5006;CS8981</NoWarn><TreatWarningsAsErrors>false</TreatWarningsAsErrors>'
            f'<NuGetAudit>false</NuGetAudit>{extra}</PropertyGroup><ItemGroup>{refs}</ItemGroup></Project>\n')


def program(keys=None, body=None, usings=()):
    us = []
    for lib in (S.libs_of(keys) if keys else []) + ["bcl"] + list(usings):
        for u in USINGS.get(lib, [lib] if "." in lib or lib == "System" else []):
            if u not in us:
                us.append(u)
    lines = ["// generated by generators/dotnet/gen_dotnet_libs.py (crypto-bench); every call below is expected in the answer key"]
    lines += [f"using {u};" for u in us]
    lines += ["", "static class BenchApp", "{", "    static void Main()", "    {"]
    lines += ["        " + S[k]["code"] for k in keys or []] + ["        " + b for b in body or []]
    lines += ['        Console.WriteLine("ok");', "    }", "}", ""]
    return "\n".join(lines)


def b64(s):
    return base64.b64encode(s.encode()).decode()


def main():
    shutil.rmtree(W, ignore_errors=True)
    (W / "apps").mkdir(parents=True)
    em = Emitter("dotnet_libs")
    sdk = docker(W, IMG, "dotnet --version").stdout.strip()
    plan = []
    for pi, ks in enumerate(S.programs(sizes=(1, 2, 1, 2))):
        name = f"nl{pi:02d}_" + "+".join(ks)[:60]
        d = W / "apps" / name
        d.mkdir()
        tfm = "net10.0" if set(ks) & NET10 else "net8.0"
        (d / "BenchApp.csproj").write_text(csproj(S.libs_of(ks), tfm), encoding="utf-8")
        (d / "Program.cs").write_text(program(ks), encoding="utf-8", newline="\n")
        plan.append((pi, name, ks, tfm))
    print(f"{len(plan)} apps: dotnet build + run ...", flush=True)
    env = {"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "NUGET_PACKAGES": "/w/.nuget"}
    r = docker(W, IMG, "fail=0; for d in apps/*/; do dotnet build -c Release -nologo -v q $d > $d/build.log 2>&1 || { echo \"BUILD $d\"; grep -E 'error' $d/build.log | head -5; fail=1; continue; }; "
                       "dll=$(ls $d/bin/Release/*/BenchApp.dll | head -1); out=$(timeout 300 dotnet $dll 2>&1) || { echo \"RUN $d: $out\" | tail -c 1200; fail=1; }; done; exit $fail",
               check=False, timeout=7200, env=env)
    if r.returncode:
        raise RuntimeError("generated .NET programs failed:\n" + r.stdout[-8000:] + r.stderr[-2000:])
    for pi, name, ks, tfm in plan:
        d = W / "apps" / name
        src = (d / "Program.cs").read_text(encoding="utf-8")
        libs = [l for l in S.libs_of(ks) if l in NUGET]
        common = dict(group=f"dotnetlib/{name}", categories=CAT, libraries=[{"name": NUGET[l][0], "version": NUGET[l][1]} for l in libs],
                      licences=["generated"] + [f"{NUGET[l][0]} {NUGET[l][1]} (MIT)" for l in libs])
        dll = next((d / "bin" / "Release").glob("*/BenchApp.dll"))
        em.emit(f"dotnet/libs/{tfm}/{name}.dll", dll, type="dotnet", findings=S.findings(ks, src, "Program.cs", "dotnet-api"),
                recipe=f"generators/dotnet/gen_dotnet_libs.py (dotnet build -c Release, SDK {sdk}, {tfm}; run before emission)",
                derivation="Program generated from snippet templates, built and run against the pinned packages; each finding is the call at the evidence line.",
                tags=["managed", "release", tfm], **common)
    hiding(em, sdk, env)
    negatives(em, sdk, env)
    em.flush()
    print("emitted", len(em.ids), ".NET library inputs")


RSA_OAEP = {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}
REF_TABLE = [("AES-256-GCM", {}, "new AesGcm(new byte[32], 16)"), ("RSA", RSA_OAEP, "RSA.Create(2048)"), ("ECDSA", {"curve": "secp256r1"}, "ECCurve.NamedCurves.nistP256"),
             ("SHA-256", {}, "SHA256.HashData("), ("MD5", {}, "MD5.HashData("), ("ML-KEM-768", {}, "MLKemAlgorithm.MLKem768")]
T1_BODY = ["using (var g = new AesGcm(new byte[32], 16)) { g.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); }",
           "using (var r = RSA.Create(2048)) { r.Encrypt(new byte[8], RSAEncryptionPadding.OaepSHA256); }",
           "using (var e = ECDsa.Create(ECCurve.NamedCurves.nistP256)) { e.SignData(new byte[4], HashAlgorithmName.SHA256); }",
           "SHA256.HashData(new byte[4]);", "MD5.HashData(new byte[4]);",
           "if (MLKem.IsSupported) { using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); k.Encapsulate(out byte[] ct, out byte[] ss); }"]


def hiding(em, sdk, env):
    H = W / "hid"
    variants = {}
    variants["t1"] = (program(body=T1_BODY), "")
    t2 = program(body=["Wrap.Gcm(32);", "using (var r = Wrap.Rsa(2048)) { r.Encrypt(new byte[8], RSAEncryptionPadding.OaepSHA256); }",
                       "Wrap.Sign(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);", "Wrap.Digest(\"SHA256\");", "Wrap.Digest(\"MD5\");", "Wrap.Kem(MLKemAlgorithm.MLKem768);"])
    t2 += ("static class Wrap\n{\n"
           "    public static void Gcm(int keyLen) { using (var g = new AesGcm(new byte[keyLen], 16)) { g.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); } }\n"
           "    public static RSA Rsa(int bits) => RSA.Create(bits);\n"
           "    public static void Sign(ECCurve curve, HashAlgorithmName h) { using (var e = ECDsa.Create(curve)) { e.SignData(new byte[4], h); } }\n"
           "    public static byte[] Digest(string name) => name == \"MD5\" ? MD5.HashData(new byte[4]) : SHA256.HashData(new byte[4]);\n"
           "    public static void Kem(MLKemAlgorithm a) { if (MLKem.IsSupported) { using var k = MLKem.GenerateKey(a); } }\n}\n")
    variants["t2"] = (t2, "")
    t3 = program(body=["var doc = System.Text.Json.JsonDocument.Parse(new System.IO.StreamReader(typeof(BenchApp).Assembly.GetManifestResourceStream(\"BenchApp.config.json\")).ReadToEnd()).RootElement;",
                       "var keyBytes = doc.GetProperty(\"aesKeyBits\").GetInt32() / 8;",
                       "using (var g = new AesGcm(new byte[keyBytes], 16)) { g.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); }",
                       "using (var r = RSA.Create(doc.GetProperty(\"rsaBits\").GetInt32())) { r.Encrypt(new byte[8], RSAEncryptionPadding.OaepSHA256); }",
                       "using (var e = ECDsa.Create(ECCurve.CreateFromFriendlyName(doc.GetProperty(\"curve\").GetString()))) { e.SignData(new byte[4], new HashAlgorithmName(doc.GetProperty(\"sign\").GetString())); }",
                       "foreach (var h in doc.GetProperty(\"hashes\").EnumerateArray()) { using (var ha = (HashAlgorithm)CryptoConfig.CreateFromName(h.GetString())) { ha.ComputeHash(new byte[4]); } }",
                       "if (MLKem.IsSupported) { using var k = MLKem.GenerateKey(doc.GetProperty(\"kem\").GetString() == \"ML-KEM-768\" ? MLKemAlgorithm.MLKem768 : MLKemAlgorithm.MLKem1024); }"])
    variants["t3"] = (t3, '<EmbeddedResource Include="config.json" LogicalName="BenchApp.config.json" />')
    t4 = program(body=["var cc = typeof(Aes).Assembly.GetType(string.Concat(\"System.Security.Cryptography.\", \"Crypto\", \"Config\"));",
                       "object Make(string n) => cc.GetMethod(\"CreateFromName\", new[] { typeof(string) }).Invoke(null, new object[] { n });",
                       "using (var g = new AesGcm(new byte[32], 16)) { g.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); }",
                       "using (var r = (RSA)typeof(RSA).GetMethod(\"Cre\" + \"ate\", new[] { typeof(int) }).Invoke(null, new object[] { 2048 })) { r.Encrypt(new byte[8], RSAEncryptionPadding.OaepSHA256); }",
                       "using (var e = ECDsa.Create(ECCurve.NamedCurves.nistP256)) { typeof(ECDsa).GetMethod(\"SignData\", new[] { typeof(byte[]), typeof(HashAlgorithmName) }).Invoke(e, new object[] { new byte[4], HashAlgorithmName.SHA256 }); }",
                       "((HashAlgorithm)Make(\"SHA\" + \"256\")).ComputeHash(new byte[4]);", "((HashAlgorithm)Make(\"M\" + \"D5\")).ComputeHash(new byte[4]);",
                       "if (MLKem.IsSupported) { using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); }"])
    variants["t4"] = (t4, "")
    t5 = program(body=["string D(string s) => System.Text.Encoding.ASCII.GetString(Convert.FromBase64String(s));",
                       "using (var g = new AesGcm(new byte[32], 16)) { g.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); }",
                       f"using (var r = RSA.Create(2048)) {{ r.Encrypt(new byte[8], RSAEncryptionPadding.CreateOaep(new HashAlgorithmName(D(\"{b64('SHA256')}\")))); }}",
                       f"using (var e = ECDsa.Create(ECCurve.CreateFromFriendlyName(D(\"{b64('nistP256')}\")))) {{ e.SignData(new byte[4], new HashAlgorithmName(D(\"{b64('SHA256')}\"))); }}",
                       f"((HashAlgorithm)CryptoConfig.CreateFromName(D(\"{b64('SHA256')}\"))).ComputeHash(new byte[4]);",
                       f"((HashAlgorithm)CryptoConfig.CreateFromName(D(\"{b64('MD5')}\"))).ComputeHash(new byte[4]);",
                       "if (MLKem.IsSupported) { using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); }"])
    variants["t5"] = (t5, "")
    t10 = program(body=["var md = Native.EVP_sha256(); var out1 = new byte[32]; Native.EVP_Digest(new byte[4], (UIntPtr)4, out1, IntPtr.Zero, md, IntPtr.Zero);",
                        "var ctx = Native.EVP_CIPHER_CTX_new(); Native.EVP_EncryptInit_ex(ctx, Native.EVP_aes_256_gcm(), IntPtr.Zero, new byte[32], new byte[12]); Native.EVP_CIPHER_CTX_free(ctx);"],
                  usings=["System.Runtime.InteropServices"])
    t10 += ("static class Native\n{\n    const string L = \"libcrypto.so.3\";\n"
            "    [DllImport(L)] public static extern IntPtr EVP_sha256();\n"
            "    [DllImport(L)] public static extern int EVP_Digest(byte[] data, UIntPtr count, byte[] md, IntPtr size, IntPtr type, IntPtr engine);\n"
            "    [DllImport(L)] public static extern IntPtr EVP_aes_256_gcm();\n"
            "    [DllImport(L)] public static extern IntPtr EVP_CIPHER_CTX_new();\n"
            "    [DllImport(L)] public static extern void EVP_CIPHER_CTX_free(IntPtr ctx);\n"
            "    [DllImport(L)] public static extern int EVP_EncryptInit_ex(IntPtr ctx, IntPtr cipher, IntPtr engine, byte[] key, byte[] iv);\n}\n")
    variants["t10"] = (t10, "")
    for t, (src, extra) in variants.items():
        (H / t).mkdir(parents=True)
        (H / t / "Program.cs").write_text(src, encoding="utf-8", newline="\n")
        (H / t / "BenchApp.csproj").write_text(csproj([], "net10.0", "<AllowUnsafeBlocks>true</AllowUnsafeBlocks>").replace("<ItemGroup>", f"<ItemGroup>{extra}"), encoding="utf-8")
    (H / "t3" / "config.json").write_text('{ "aesKeyBits": 256, "rsaBits": 2048, "curve": "nistP256", "sign": "SHA256", "hashes": ["SHA256", "MD5"], "kem": "ML-KEM-768" }\n')
    (W / "obfuscar.xml").write_text('<?xml version="1.0"?><Obfuscator><Var name="InPath" value="/w/hid/t1/bin/Release/net10.0" /><Var name="OutPath" value="/w/hid/t6" />'
                                    '<Var name="HideStrings" value="true" /><Var name="RenameProperties" value="true" /><Var name="RenameFields" value="true" />'
                                    '<Module file="$(InPath)/BenchApp.dll" /></Obfuscator>\n')
    (W / "obfuscar_t12.xml").write_text((W / "obfuscar.xml").read_text().replace("/w/hid/t1/", "/w/hid/t5/").replace("/w/hid/t6", "/w/hid/t12"))
    print(".NET hiding variants: build, run, Obfuscar, single-file ...", flush=True)
    docker(W, IMG, "set -e; for t in t1 t2 t3 t4 t5 t10; do dotnet build -c Release -nologo -v q hid/$t > hid/$t.log 2>&1 || { cat hid/$t.log | grep error | head; exit 1; }; "
                   "dotnet hid/$t/bin/Release/net10.0/BenchApp.dll | grep -q ok; done; "
                   f"dotnet tool install --tool-path /w/tools Obfuscar.GlobalTool --version {OBFUSCAR} > /dev/null; DOTNET_ROLL_FORWARD=Major /w/tools/obfuscar.console obfuscar.xml > /dev/null; "
                   "cp hid/t1/bin/Release/net10.0/BenchApp.runtimeconfig.json hid/t6/ && dotnet hid/t6/BenchApp.dll | grep -q ok; "
                   "dotnet publish hid/t1 -c Release -r linux-x64 --self-contained false -p:PublishSingleFile=true -o hid/t8 -nologo -v q > /dev/null && hid/t8/BenchApp | grep -q ok; "
                   "DOTNET_ROLL_FORWARD=Major /w/tools/obfuscar.console obfuscar_t12.xml > /dev/null; cp hid/t5/bin/Release/net10.0/BenchApp.runtimeconfig.json hid/t12/ && dotnet hid/t12/BenchApp.dll | grep -q ok", timeout=3600, env=env)

    def emit(rel, path, table, src, tags, how, rec):
        em.emit(f"dotnet/hiding/{rel}", path, type="dotnet", group="dotnetlib/hiding_ref", categories=CAT, findings=findings_from(table, src, "Program.cs", "dotnet-api"),
                libraries=[], licences=["generated"], recipe=f"generators/dotnet/gen_dotnet_libs.py (hiding reference app, {rec}; SDK {sdk}, net10.0)", tags=tags + ["managed", "net10.0"],
                derivation=f"Reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256, MD5, ML-KEM-768) {how}; the same calls are expected.")

    dll = lambda t: H / t / "bin" / "Release" / "net10.0" / "BenchApp.dll"  # noqa: E731
    same = [(a, p, "same calls as dotnet/hiding/t1_plain.dll (transformed)") for a, p, _ in REF_TABLE]
    emit("t1_plain.dll", dll("t1"), REF_TABLE, variants["t1"][0], ["release"], "in plain view", "plain")
    emit("t2_wrappers.dll", dll("t2"), [("AES-256-GCM", {}, "Wrap.Gcm(32)"), ("RSA", RSA_OAEP, "Wrap.Rsa(2048)"), ("ECDSA", {"curve": "secp256r1"}, "ECCurve.NamedCurves.nistP256"),
                                        ("SHA-256", {}, "Wrap.Digest(\"SHA256\")"), ("MD5", {}, "Wrap.Digest(\"MD5\")"), ("ML-KEM-768", {}, "Wrap.Kem(MLKemAlgorithm.MLKem768)")],
         variants["t2"][0], ["wrapper"], "with every call going through the program's own wrapper class", "wrappers")
    emit("t3_embedded_config.dll", dll("t3"), [("AES-256-GCM", {}, "config.json (embedded resource): aesKeyBits=256"), ("RSA", RSA_OAEP, "config.json (embedded resource): rsaBits=2048"),
                                               ("ECDSA", {"curve": "secp256r1"}, "config.json (embedded resource): curve=nistP256, sign=SHA256"),
                                               ("SHA-256", {}, "config.json (embedded resource): hashes=[SHA256]"), ("MD5", {}, "config.json (embedded resource): hashes=[MD5]"),
                                               ("ML-KEM-768", {}, "config.json (embedded resource): kem=ML-KEM-768")],
         "", ["runtime-config"], "taking key sizes, curve and hash names from a JSON resource embedded in the assembly", "embedded config")
    emit("t4_reflection.dll", dll("t4"), [("AES-256-GCM", {}, "new AesGcm(new byte[32], 16)"), ("RSA", RSA_OAEP, "new object[] { 2048 }"), ("ECDSA", {"curve": "secp256r1"}, "ECCurve.NamedCurves.nistP256"),
                                          ("SHA-256", {}, "Make(\"SHA\" + \"256\")"), ("MD5", {}, "Make(\"M\" + \"D5\")"), ("ML-KEM-768", {}, "MLKemAlgorithm.MLKem768")],
         variants["t4"][0], ["dynamic-load"], "creating algorithms through reflection on CryptoConfig with computed names", "reflection")
    emit("t5_base64_names.dll", dll("t5"), [("AES-256-GCM", {}, "new AesGcm(new byte[32], 16)"), ("RSA", RSA_OAEP, "RSA.Create(2048)"), ("ECDSA", {"curve": "secp256r1"}, b64("nistP256")),
                                            ("SHA-256", {}, f"CreateFromName(D(\"{b64('SHA256')}\"))"), ("MD5", {}, b64("MD5")), ("ML-KEM-768", {}, "MLKemAlgorithm.MLKem768")],
         variants["t5"][0], ["encoded-strings"], "with algorithm names base64-encoded", "base64 names")
    emit("t6_obfuscar.dll", H / "t6" / "BenchApp.dll", same, "", ["obfuscated"], f"after Obfuscar {OBFUSCAR} (renaming, HideStrings)", "Obfuscar")
    emit("t8_singlefile", H / "t8" / "BenchApp", same, "", ["singlefile"], "published as a framework-dependent single-file executable (linux-x64)", "single-file")
    emit("t10_pinvoke_openssl.dll", dll("t10"), [("SHA-256", {}, "EVP_sha256()"), ("AES-256-GCM", {}, "EVP_aes_256_gcm()")], variants["t10"][0], ["cross-language", "jni-native-lib"],
         "calling OpenSSL's libcrypto through P/Invoke (SHA-256 digest, AES-256-GCM context) -- only those two", "P/Invoke")
    emit("t12_base64_obfuscar.dll", H / "t12" / "BenchApp.dll", same, "", ["encoded-strings", "obfuscated"],
         "with base64-encoded algorithm names and then Obfuscar (renaming, HideStrings): two techniques stacked", "base64 names + Obfuscar")


def negatives(em, sdk, env):
    N = W / "neg"
    srcs = {"hello_world": ['Console.WriteLine("hello, world");'],
            "strings_only": ['var help = "usage: tool [--cipher AES-256-GCM] [--hash SHA256] (options ignored)";',
                             'var note = "server keys are RSA-2048 and certificates use ECDSA P-256";', "Console.WriteLine(help.Length + note.Length);"]}
    for n, body in srcs.items():
        (N / n).mkdir(parents=True)
        (N / n / "Program.cs").write_text(program(body=body).replace("using System.Security.Cryptography;\n", ""), encoding="utf-8", newline="\n")
        (N / n / "BenchApp.csproj").write_text(csproj([], "net8.0"), encoding="utf-8")
    docker(W, IMG, "set -e; for n in hello_world strings_only; do dotnet build -c Release -nologo -v q neg/$n > /dev/null; dotnet neg/$n/bin/Release/net8.0/BenchApp.dll | grep -q ok; done", env=env)
    for n, decoys, tags in [("hello_world", ["AES", "SHA-256"], ["no-crypto"]), ("strings_only", ["AES", "RSA", "SHA-256", "ECDSA"], ["documentation-strings", "decoy"])]:
        em.emit(f"negatives/dotnet/{n}.dll", N / n / "bin" / "Release" / "net8.0" / "BenchApp.dll", type="negative", group=f"neg/dotnetlib_{n}", categories=CAT, findings=[],
                negative=True, derivation="C# program with no cryptography" + (" (algorithm names only in string literals)" if n == "strings_only" else "") + f"; SDK {sdk}, net8.0.",
                recipe="generators/dotnet/gen_dotnet_libs.py", must_not_report=decoys, tags=tags + ["net8.0"], licences=["generated"])


if __name__ == "__main__":
    main()
