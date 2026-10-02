package demo;
import javax.crypto.*; import javax.crypto.spec.*; import java.security.*; import java.security.spec.*;
public class Crypto {
  static final String ALG = "AES";
  public static void literal() throws Exception { Cipher.getInstance("AES/GCM/NoPadding"); }
  public static void concatConst(String mode) throws Exception { Cipher.getInstance("DES" + "ede/CBC/PKCS5Padding"); }
  public static void concatVar() throws Exception { String a = "RSA"; Cipher.getInstance(a + "/ECB/PKCS1Padding"); }
  public static void sbExplicit() throws Exception { StringBuilder sb = new StringBuilder("Blowfish"); sb.append("/CBC/NoPadding"); Cipher.getInstance(sb.toString()); }
  public static void sbChain() throws Exception { Cipher.getInstance(new StringBuilder().append("RC4").toString()); }
  public static void valueOf() throws Exception { Object o = "SHA-1"; MessageDigest.getInstance(String.valueOf(o)); }
  public static void md5() throws Exception { MessageDigest.getInstance("MD5"); }
  public static void ecKpg() throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance("EC"); k.initialize(new ECGenParameterSpec("secp256r1")); }
  public static void rsaKpg() throws Exception { KeyPairGenerator k = KeyPairGenerator.getInstance("RSA"); k.initialize(1024); }
  public static void sig() throws Exception { Signature.getInstance("SHA256withECDSA"); }
  public static void mac() throws Exception { Mac.getInstance("HmacSHA1"); }
  public static void kdf() throws Exception { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); }
  public static void ka() throws Exception { KeyAgreement.getInstance("DH"); }
  public static void rng() throws Exception { SecureRandom.getInstance("SHA1PRNG"); }
  public static void keyspec() { new SecretKeySpec(new byte[16], "AES"); }
  public static void staticField() throws Exception { Cipher.getInstance(ALG); }
}
