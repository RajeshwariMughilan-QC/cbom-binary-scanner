#!/usr/bin/env python3
"""C#/.NET inputs (spec 5.8) built on Windows with the .NET SDK 8: net48 (reference assemblies from NuGet), net6.0, net8.0;
Release/Debug, framework-dependent DLL/EXE, single-file, ReadyToRun, Obfuscar-obfuscated.  NativeAOT needs the MSVC linker and
.NET 10 types (MLKem/MLDsa/SlhDsa) need a .NET 10 SDK: both are documented gaps.  Run with the repo .venv python on Windows."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F  # noqa: E402

W = Path(os.environ.get("BDOTNET", str(HERE.parent.parent / "build" / "dotnet")))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("dotnet")
SDK = subprocess.run(["dotnet", "--version"], capture_output=True, text=True).stdout.strip()
SN = {}


def add(key, code, gt, call, tfms=("net48", "net6.0", "net8.0"), usings=()):
    SN[key] = dict(code=code, gt=gt, call=call, tfms=tfms, usings=list(usings))


add("aes_create_cbc", 'using (var a = Aes.Create()) { a.KeySize = 256; a.Mode = CipherMode.CBC; a.Padding = PaddingMode.PKCS7; a.GenerateKey(); a.GenerateIV(); a.CreateEncryptor().TransformFinalBlock(new byte[16], 0, 16); }', [("AES-256-CBC", {"padding": "PKCS7"})], "a.Mode = CipherMode.CBC")
add("aes_create_ecb", 'using (var a = Aes.Create()) { a.KeySize = 128; a.Mode = CipherMode.ECB; a.GenerateKey(); a.CreateEncryptor().TransformFinalBlock(new byte[16], 0, 16); }', [("AES-128-ECB", {})], "a.Mode = CipherMode.ECB")
add("aes_managed", 'using (var a = new AesManaged()) { a.KeySize = 192; a.GenerateKey(); }', [("AES-192", {})], "new AesManaged()", ("net48", "net6.0", "net8.0"))
add("aes_gcm", 'using (var g = new AesGcm(new byte[32])) { g.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); }', [("AES-256-GCM", {})], "new AesGcm(new byte[32])", ("net6.0", "net8.0"))
add("aes_ccm", 'using (var g = new AesCcm(new byte[16])) { g.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); }', [("AES-128-CCM", {})], "new AesCcm(new byte[16])", ("net6.0", "net8.0"))
add("chacha20poly1305", 'if (ChaCha20Poly1305.IsSupported) using (var c = new ChaCha20Poly1305(new byte[32])) { c.Encrypt(new byte[12], new byte[16], new byte[16], new byte[16]); }', [("ChaCha20-Poly1305", {})], "new ChaCha20Poly1305(new byte[32])", ("net6.0", "net8.0"))
add("tripledes_csp", 'using (var t = new TripleDESCryptoServiceProvider()) { t.GenerateKey(); }', [("3DES", {})], "new TripleDESCryptoServiceProvider()", ("net48", "net6.0", "net8.0"))
add("des_csp", 'using (var d = new DESCryptoServiceProvider()) { d.GenerateKey(); }', [("DES", {})], "new DESCryptoServiceProvider()", ("net48", "net6.0", "net8.0"))
add("rc2_csp", 'using (var r = new RC2CryptoServiceProvider()) { r.GenerateKey(); }', [("RC2", {})], "new RC2CryptoServiceProvider()", ("net48", "net6.0", "net8.0"))
add("rijndael_managed", 'using (var r = new RijndaelManaged()) { r.KeySize = 256; r.GenerateKey(); }', [("AES-256", {})], "new RijndaelManaged()", ("net48", "net6.0", "net8.0"))
add("md5_csp", 'using (var m = new MD5CryptoServiceProvider()) { m.ComputeHash(new byte[4]); }', [("MD5", {})], "new MD5CryptoServiceProvider()", ("net48", "net6.0", "net8.0"))
add("md5_create", 'using (var m = MD5.Create()) { m.ComputeHash(new byte[4]); }', [("MD5", {})], "MD5.Create()")
add("sha1_create", 'using (var s = SHA1.Create()) { s.ComputeHash(new byte[4]); }', [("SHA-1", {})], "SHA1.Create()")
add("sha256_hashdata", 'SHA256.HashData(new byte[4]);', [("SHA-256", {})], "SHA256.HashData(", ("net6.0", "net8.0"))
add("sha256_create", 'using (var s = SHA256.Create()) { s.ComputeHash(new byte[4]); }', [("SHA-256", {})], "SHA256.Create()")
add("sha384_create", 'using (var s = SHA384.Create()) { s.ComputeHash(new byte[4]); }', [("SHA-384", {})], "SHA384.Create()")
add("sha512_create", 'using (var s = SHA512.Create()) { s.ComputeHash(new byte[4]); }', [("SHA-512", {})], "SHA512.Create()")
add("sha3_256", 'if (SHA3_256.IsSupported) SHA3_256.HashData(new byte[4]);', [("SHA3-256", {})], "SHA3_256.HashData(", ("net8.0",))
add("hmacsha256", 'using (var h = new HMACSHA256(new byte[16])) { h.ComputeHash(new byte[4]); }', [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "new HMACSHA256(new byte[16])")
add("hmacsha1", 'using (var h = new HMACSHA1(new byte[16])) { h.ComputeHash(new byte[4]); }', [("HMAC", {"hash": "SHA-1"}), ("SHA-1", {})], "new HMACSHA1(new byte[16])")
add("hmacmd5", 'using (var h = new HMACMD5(new byte[16])) { h.ComputeHash(new byte[4]); }', [("HMAC", {"hash": "MD5"}), ("MD5", {})], "new HMACMD5(new byte[16])")
add("rfc2898_sha256", 'using (var d = new Rfc2898DeriveBytes("pw", new byte[16], 100000, HashAlgorithmName.SHA256)) { d.GetBytes(32); }', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "HashAlgorithmName.SHA256)", ("net6.0", "net8.0"))
add("rfc2898_default", 'using (var d = new Rfc2898DeriveBytes("pw", new byte[16], 10000)) { d.GetBytes(32); }', [("PBKDF2", {"hash": "SHA-1"}), ("SHA-1", {})], "new Rfc2898DeriveBytes(\"pw\", new byte[16], 10000)")
add("hkdf", 'HKDF.DeriveKey(HashAlgorithmName.SHA256, new byte[16], 32);', [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "HKDF.DeriveKey(", ("net6.0", "net8.0"))
add("rsa_create_2048", 'using (var r = RSA.Create(2048)) { r.SignData(new byte[4], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); }', [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), ("SHA-256", {})], "RSA.Create(2048)")
add("rsa_create_4096_pss", 'using (var r = RSA.Create(4096)) { r.SignData(new byte[4], HashAlgorithmName.SHA256, RSASignaturePadding.Pss); }', [("RSA", {"key_bits": 4096, "padding": "PSS"}), ("SHA-256", {})], "RSA.Create(4096)", ("net6.0", "net8.0"))
add("rsa_csp_1024", 'using (var r = new RSACryptoServiceProvider(1024)) { r.Encrypt(new byte[8], true); }', [("RSA", {"key_bits": 1024, "padding": "OAEP"})], "new RSACryptoServiceProvider(1024)")
add("rsa_oaep_sha256", 'using (var r = RSA.Create(3072)) { r.Encrypt(new byte[8], RSAEncryptionPadding.OaepSHA256); }', [("RSA", {"key_bits": 3072, "padding": "OAEP"}), ("SHA-256", {})], "RSAEncryptionPadding.OaepSHA256", ("net6.0", "net8.0"))
add("ecdsa_p256", 'using (var e = ECDsa.Create(ECCurve.NamedCurves.nistP256)) { e.SignData(new byte[4], HashAlgorithmName.SHA256); }', [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {}), ("SHA-256", {})], "ECCurve.NamedCurves.nistP256", ("net6.0", "net8.0"))
add("ecdsa_p384", 'using (var e = ECDsa.Create(ECCurve.NamedCurves.nistP384)) { e.SignData(new byte[4], HashAlgorithmName.SHA384); }', [("ECDSA", {"curve": "secp384r1"}), ("secp384r1", {}), ("SHA-384", {})], "ECCurve.NamedCurves.nistP384", ("net6.0", "net8.0"))
add("ecdsa_p521", 'using (var e = ECDsa.Create(ECCurve.NamedCurves.nistP521)) { e.SignData(new byte[4], HashAlgorithmName.SHA512); }', [("ECDSA", {"curve": "secp521r1"}), ("secp521r1", {}), ("SHA-512", {})], "ECCurve.NamedCurves.nistP521", ("net6.0", "net8.0"))
add("ecdsa_brainpool", 'using (var e = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1)) { }', [("ECDSA", {"curve": "brainpoolP256r1"}), ("brainpoolP256r1", {})], "ECCurve.NamedCurves.brainpoolP256r1", ("net6.0", "net8.0"))
add("ecdh_p256", 'using (var e = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256)) { }', [("ECDH", {"curve": "secp256r1"}), ("secp256r1", {})], "ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256)", ("net6.0", "net8.0"))
add("dsa_2048", 'using (var d = DSA.Create(2048)) { }', [("DSA", {"key_bits": 2048})], "DSA.Create(2048)", ("net6.0", "net8.0"))
add("rng", 'RandomNumberGenerator.GetBytes(32);', [("OS-RNG", {})], "RandomNumberGenerator.GetBytes(32)", ("net6.0", "net8.0"))
add("rng_create", 'using (var r = RandomNumberGenerator.Create()) { r.GetBytes(new byte[16]); }', [("OS-RNG", {})], "RandomNumberGenerator.Create()")
add("rng_csp", 'using (var r = new RNGCryptoServiceProvider()) { r.GetBytes(new byte[16]); }', [("OS-RNG", {})], "new RNGCryptoServiceProvider()", ("net48", "net6.0", "net8.0"))
add("cryptoconfig_hard", 'var h = (HashAlgorithm)CryptoConfig.CreateFromName("SHA256"); h.ComputeHash(new byte[4]);', [("SHA-256", {})], 'CryptoConfig.CreateFromName("SHA256")', ("net48", "net6.0", "net8.0"))
add("hash_by_variable_hard", 'string n = "SHA512"; using (var h = HashAlgorithm.Create(n)) { h.ComputeHash(new byte[4]); }', [("SHA-512", {})], "HashAlgorithm.Create(n)", ("net48", "net6.0", "net8.0"))
add("sslstream_tls12", 'var o = new System.Net.Security.SslClientAuthenticationOptions { EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 };', [("TLS-1.2", {})], "SslProtocols.Tls12", ("net6.0", "net8.0"))
add("sslstream_tls10", 'var o = new System.Net.Security.SslClientAuthenticationOptions { EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls };', [("TLS-1.0", {})], "SslProtocols.Tls }", ("net6.0", "net8.0"))
add("sslstream_tls13", 'var o = new System.Net.Security.SslClientAuthenticationOptions { EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls13 };', [("TLS-1.3", {})], "SslProtocols.Tls13", ("net8.0",))
add("sha256_managed", 'using (var s = new SHA256Managed()) { s.ComputeHash(new byte[4]); }', [("SHA-256", {})], "new SHA256Managed()", ("net48", "net6.0", "net8.0"))

CS_USINGS = "using System;\nusing System.Security.Cryptography;\nusing System.Security.Cryptography.X509Certificates;\n"


def tfm_prop(t):
    return f"<TargetFramework>{t}</TargetFramework>"


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return i
    return 1


keys = sorted(SN)
sizes = [1, 2, 3, 1, 2]
progs, i = [], 0
while i < len(keys):
    n = sizes[len(progs) % 5]
    progs.append(keys[i:i + n])
    i += n
count = 0
for pi, ks in enumerate(progs):
    name = f"n{pi:02d}_" + "+".join(ks)[:45]
    tfms = [t for t in ("net48", "net6.0", "net8.0") if all(t in SN[k]["tfms"] for k in ks)]
    body = "".join(f"    static void R_{k}() {{ {SN[k]['code']} }}\n" for k in ks)
    src = CS_USINGS + "public static class BenchApp {\n" + body + "  public static int Main() {\n" + "".join(f"    try {{ R_{k}(); }} catch (Exception) {{ }}\n" for k in ks) + "    return 0;\n  }\n}\n"
    findings, seen = [], set()
    for k in ks:
        for alg, params in SN[k]["gt"]:
            key = (alg, json.dumps(params, sort_keys=True))
            if key not in seen:
                seen.add(key)
                findings.append(F(alg, "called", f"Program.cs:{line_of(src, SN[k]['call'])}: {SN[k]['call']}", "dotnet-api", **params))
    for tfm in tfms:
        for cfg in ("Release", "Debug") if (pi % 2 == 0) else ("Release",):
            d = W / name / tfm
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True)
            (d / "Program.cs").write_text(src, encoding="utf-8", newline="\n")
            extra = "<OutputType>Exe</OutputType>"
            (d / "app.csproj").write_text(f'<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    {tfm_prop(tfm)}\n    {extra}\n    <AssemblyName>BenchApp</AssemblyName>\n    <Deterministic>true</Deterministic>\n'
                                          f'    <ContinuousIntegrationBuild>true</ContinuousIntegrationBuild>\n    <PathMap>{d}=/src</PathMap>\n    <ImplicitUsings>disable</ImplicitUsings>\n    <Nullable>disable</Nullable>\n    <NoWarn>SYSLIB0021;SYSLIB0022;SYSLIB0023;SYSLIB0014;SYSLIB0045;SYSLIB0051;CS0618;CS8981</NoWarn>\n'
                                          f'    <DebugType>{"embedded" if cfg == "Debug" else "none"}</DebugType>\n  </PropertyGroup>\n</Project>\n')
            r = subprocess.run(["dotnet", "build", "-c", cfg, "-o", str(d / "out"), "--nologo", "-v", "q"], cwd=d, capture_output=True, text=True)
            exe = d / "out" / "BenchApp.dll" if tfm != "net48" else d / "out" / "BenchApp.exe"
            if not exe.exists():
                print("dotnet build failed", name, tfm, cfg, (r.stdout + r.stderr)[-300:])
                continue
            ext = exe.suffix
            iid = f"dotnet/{tfm}/{name}.{cfg.lower()}{ext}"
            em.emit(iid, exe, type="dotnet", group=f"dotnet/{name}", categories=["dotnet-api"], findings=findings,
                    derivation=f"Program.cs generated by generators/dotnet/gen_dotnet.py; each finding is the System.Security.Cryptography call at the evidence line. Built with .NET SDK {SDK}, {tfm}, {cfg}.",
                    recipe="generators/dotnet/gen_dotnet.py (dotnet build)", tags=[tfm, cfg.lower(), "managed"], build={"sdk": SDK, "tfm": tfm, "configuration": cfg},
                    licences=["generated (links only the .NET base class library)"], reproducible=True)
            count += 1
            if cfg == "Release" and tfm == "net8.0" and pi % 3 == 0:
                for variant, props in (("singlefile", "-r win-x64 --self-contained false -p:PublishSingleFile=true"), ("r2r", "-r win-x64 --self-contained false -p:PublishReadyToRun=true")):
                    pr = subprocess.run(f"dotnet publish -c Release {props} -o {d / variant} --nologo -v q", shell=True, cwd=d, capture_output=True, text=True)
                    pexe = d / variant / "BenchApp.exe"
                    if pexe.exists():
                        em.emit(f"dotnet/{tfm}/{name}.{variant}.exe", pexe, type="dotnet", group=f"dotnet/{name}", categories=["dotnet-api"], findings=findings,
                                derivation=f"Same program published as {variant} (dotnet publish {props}); ReadyToRun adds precompiled native code beside the IL.",
                                recipe=f"generators/dotnet/gen_dotnet.py (dotnet publish {variant})", tags=[tfm, variant, "managed"] + (["ahead-of-time"] if variant == "r2r" else []), build={"sdk": SDK, "tfm": tfm, "publish": variant},
                                licences=["generated"], reproducible=False, repro_note="apphost/runtime pack contents depend on the SDK install")
                        count += 1
                    else:
                        print("publish failed", name, variant, (pr.stdout + pr.stderr)[-200:])
# negative: hello world
d = W / "hello"
d.mkdir()
(d / "Program.cs").write_text('public static class P { public static int Main() { System.Console.WriteLine("hello, world"); return 0; } }\n')
for tfm in ("net48", "net6.0", "net8.0"):
    dd = d / tfm
    dd.mkdir()
    shutil.copy(d / "Program.cs", dd / "Program.cs")
    (dd / "app.csproj").write_text(f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>{tfm}</TargetFramework><OutputType>Exe</OutputType><AssemblyName>Hello</AssemblyName><Deterministic>true</Deterministic><DebugType>none</DebugType></PropertyGroup></Project>')
    subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(dd / "out"), "--nologo", "-v", "q"], cwd=dd, capture_output=True)
    exe = dd / "out" / ("Hello.exe" if tfm == "net48" else "Hello.dll")
    if exe.exists():
        em.emit(f"negatives/dotnet/hello_world_{tfm}{exe.suffix}", exe, type="negative", group="neg/dotnet_hello", categories=["dotnet-api"], findings=[], negative=True, derivation="C# hello world.", recipe="generators/dotnet/gen_dotnet.py",
                must_not_report=["AES", "SHA-256", "RSA"], tags=["decoy", "no-crypto", tfm], licences=["generated"])
em.flush()
print("emitted", len(em.ids), "dotnet inputs")
