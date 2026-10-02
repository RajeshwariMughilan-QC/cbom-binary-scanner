import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Fixture for the parameter-carrying calls the resolver reads: the security level of
 * a key is in `initialize`/`init`, not in `getInstance`. Compiled with
 * `javac --release 21` (KEM is Java 21; JDK 9+ lowers string concatenation to
 * invokedynamic). Every method is one case; the test names the methods.
 */
public class ParamUsage {
    public static KeyPair rsa1024() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        return g.generateKeyPair();
    }

    public static KeyPair rsa4096() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(4096, new SecureRandom());
        return g.generateKeyPair();
    }

    public static KeyPair rsaFromLocal() throws Exception {
        int bits = 3072;
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits);
        return g.generateKeyPair();
    }

    public static KeyPair rsaViaSpec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        return g.generateKeyPair();
    }

    // A conditional expression builds its value on the operand stack across a branch.
    public static KeyPair ternarySize(boolean strong) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(strong ? 3072 : 2048);
        return g.generateKeyPair();
    }

    public static Cipher ternaryAlgorithm(boolean gcm) throws Exception {
        return Cipher.getInstance(gcm ? "AES/GCM/NoPadding" : "AES/CBC/PKCS5Padding");
    }

    public static KeyPair ecP256() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    public static KeyPair xdh() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("XDH");
        g.initialize(new NamedParameterSpec("X25519"));
        return g.generateKeyPair();
    }

    public static SecretKey aes256() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        return kg.generateKey();
    }

    public static Cipher gcmWithGeneratedKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        SecretKey k = kg.generateKey();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c;
    }

    public static Cipher keySpecLength() throws Exception {
        SecretKeySpec spec = new SecretKeySpec(new byte[24], "DESede");
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, spec);
        return c;
    }

    public static SecretKey pbkdf2(char[] password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, 10000, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec);
    }

    public static Signature signWithGeneratedPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        return s;
    }

    public static SecureRandom defaultRandom() {
        return new SecureRandom();
    }

    public static SecureRandom namedRandom() throws Exception {
        return SecureRandom.getInstance("SHA1PRNG");
    }

    public static KeyStore pkcs12() throws Exception {
        return KeyStore.getInstance("PKCS12");
    }

    public static KeyStore jks() throws Exception {
        return KeyStore.getInstance("JKS");
    }

    public static TrustManagerFactory trust() throws Exception {
        return TrustManagerFactory.getInstance("PKIX");
    }

    public static KeyManagerFactory keys() throws Exception {
        return KeyManagerFactory.getInstance("SunX509");
    }

    public static KEM kem() throws Exception {
        return KEM.getInstance("DHKEM");
    }

    public static MessageDigest digestNamedByInt() throws Exception {
        int n = 256;
        return MessageDigest.getInstance("SHA-" + n);
    }

    public static Cipher transformationFromConstants(String mode) throws Exception {
        String padding = "NoPadding";
        String algorithm = "AES";
        return Cipher.getInstance(algorithm + "/GCM/" + padding);
    }
}
