import org.jasypt.digest.StandardStringDigester;
import org.jasypt.encryption.pbe.PooledPBEStringEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.jasypt.util.digest.Digester;
import org.jasypt.util.password.BasicPasswordEncryptor;
import org.jasypt.util.password.ConfigurablePasswordEncryptor;
import org.jasypt.util.password.StrongPasswordEncryptor;
import org.jasypt.util.text.AES256TextEncryptor;
import org.jasypt.util.text.BasicTextEncryptor;
import org.jasypt.util.text.StrongTextEncryptor;

/**
 * Jasypt (dossier 0033 part B): the util classes, whose constructors configure a core object,
 * and the core objects configured by setters. Built with
 * `javac --release 8 -cp jasypt-1.9.3.jar JasyptUsage.java` (the jar only to compile). Expected
 * values are in tests/_internal/params/test_jvm_library_rules.py.
 */
public class JasyptUsage {
    static Object basicText() {
        return new BasicTextEncryptor();
    }

    static Object strongText() {
        return new StrongTextEncryptor();
    }

    static Object aes256Text() {
        return new AES256TextEncryptor();
    }

    static Object configuredPbe() {
        StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
        e.setAlgorithm("PBEWithHMACSHA256AndAES_128");
        e.setKeyObtentionIterations(5000);
        e.setPassword("secret");
        return e;
    }

    static Object pooledPbe() {
        PooledPBEStringEncryptor p = new PooledPBEStringEncryptor();
        p.setPoolSize(4);
        p.setAlgorithm("PBEWithSHA1AndDESede");
        return p;
    }

    static Object unconfiguredPbe() {
        // configured elsewhere, or by setConfig: no default is claimed
        StandardPBEStringEncryptor e = new StandardPBEStringEncryptor();
        e.setPassword("secret");
        return e;
    }

    static Object digester() {
        StandardStringDigester d = new StandardStringDigester();
        d.setAlgorithm("SHA-512");
        d.setIterations(50000);
        d.setSaltSizeBytes(32);
        return d;
    }

    static Object basicPassword() {
        return new BasicPasswordEncryptor();
    }

    static Object strongPassword() {
        return new StrongPasswordEncryptor();
    }

    static Object configurablePassword() {
        ConfigurablePasswordEncryptor c = new ConfigurablePasswordEncryptor();
        c.setAlgorithm("SHA-1");
        return c;
    }

    static Object utilDigesterNamed() {
        return new Digester("SHA-384");
    }

    static Object utilDigesterSet() {
        Digester d = new Digester();
        d.setAlgorithm("SHA-256");
        return d;
    }
}
