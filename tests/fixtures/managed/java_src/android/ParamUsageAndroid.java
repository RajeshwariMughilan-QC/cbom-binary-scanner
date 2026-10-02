import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Android counterpart of ParamUsage.java: built with `javac --release 8 -cp android-34/
 * android.jar` then `d8 --min-api 21` (build-tools 35.0.0), so the parameter-carrying calls reach the
 * DEX resolver as real Dalvik register code (with d8's register reuse).
 */
public class ParamUsageAndroid {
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

    // Two generators in one method reuse registers under d8: each must keep its own size.
    public static void twoGenerators() throws Exception {
        KeyPairGenerator a = KeyPairGenerator.getInstance("RSA");
        a.initialize(1024);
        KeyPairGenerator b = KeyPairGenerator.getInstance("RSA");
        b.initialize(3072);
    }

    // The size is chosen by a branch: both arms must be reported.
    public static KeyPair ternarySize(boolean strong) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        int bits;
        if (strong) {
            bits = 3072;
        } else {
            bits = 2048;
        }
        g.initialize(bits);
        return g.generateKeyPair();
    }

    // The Android Keystore way: the size and curve ride in a KeyGenParameterSpec.
    public static SecretKey androidKeystoreAes() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        kg.init(
                new KeyGenParameterSpec.Builder("alias", KeyProperties.PURPOSE_ENCRYPT)
                        .setKeySize(256)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .build());
        return kg.generateKey();
    }

    public static KeyPair androidKeystoreEc() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
        g.initialize(
                new KeyGenParameterSpec.Builder("alias", KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .build());
        return g.generateKeyPair();
    }

    public static KeyPair rsaViaSpec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4));
        return g.generateKeyPair();
    }

    public static KeyPair ecP256() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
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

    public static TrustManagerFactory trust() throws Exception {
        return TrustManagerFactory.getInstance("PKIX");
    }

    public static KeyManagerFactory keys() throws Exception {
        return KeyManagerFactory.getInstance("SunX509");
    }
}
