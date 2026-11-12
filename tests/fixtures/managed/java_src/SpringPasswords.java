import java.security.SecureRandom;

import javax.crypto.SecretKey;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.encrypt.AesBytesEncryptor;
import org.springframework.security.crypto.encrypt.Encryptors;
import org.springframework.security.crypto.keygen.KeyGenerators;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;

/**
 * Spring Security password encoders (dossier 0033 part B): each constructor the rules read and
 * each `defaultsForSpringSecurity_*` preset. Built with
 * `javac --release 17 -cp spring-security-crypto-6.5.11.jar SpringPasswords.java` (the jar is
 * only needed to compile; the class file references it by name). Expected values are in
 * tests/_internal/params/test_jvm_library_rules.py.
 */
public class SpringPasswords {
    static final int MEMORY_KIB = 1 << 16; // a constant, folded by javac

    static Object argon2() {
        return new Argon2PasswordEncoder(16, 32, 4, MEMORY_KIB, 3);
    }

    static Object argon2Preset() {
        return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }

    static Object scrypt() {
        int cpuCost = 1 << 15; // a local, as code often writes it
        return new SCryptPasswordEncoder(cpuCost, 8, 2, 32, 16);
    }

    static Object scryptPreset() {
        return SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1();
    }

    static Object bcrypt() {
        return new BCryptPasswordEncoder(12);
    }

    static Object bcryptVersioned() {
        return new BCryptPasswordEncoder(BCryptPasswordEncoder.BCryptVersion.$2B, 14);
    }

    static Object bcryptRandom() {
        return new BCryptPasswordEncoder(11, new SecureRandom());
    }

    static Object pbkdf2() {
        return new Pbkdf2PasswordEncoder(
                "pepper", 24, 600000,
                Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA512);
    }

    static Object pbkdf2Preset() {
        return Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }

    // Encryptors: AES with a key PBKDF2-derived from the password (256 bits), CBC or GCM.
    static Object aesStronger() {
        return Encryptors.stronger("password", "5c0744940b5c369b");
    }

    static Object aesText() {
        return Encryptors.text("password", "5c0744940b5c369b");
    }

    static Object aesGcm() {
        return new AesBytesEncryptor("password", "5c0744940b5c369b",
                KeyGenerators.secureRandom(16), AesBytesEncryptor.CipherAlgorithm.GCM);
    }

    static Object aesWithKey(SecretKey key) {
        // the key brings its own size: only the mode / padding are the call's
        return new AesBytesEncryptor(key, KeyGenerators.secureRandom(16),
                AesBytesEncryptor.CipherAlgorithm.CBC);
    }
}
