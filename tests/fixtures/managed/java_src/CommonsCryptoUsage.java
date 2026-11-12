import java.util.Properties;

import org.apache.commons.crypto.cipher.CryptoCipherFactory;
import org.apache.commons.crypto.utils.Utils;

/**
 * Apache Commons Crypto (dossier 0033 part B): the cipher factories' transformation argument.
 * Built with `javac --release 8 -cp commons-crypto-1.2.0.jar CommonsCryptoUsage.java`.
 */
public class CommonsCryptoUsage {
    static Object ctr() throws Exception {
        return CryptoCipherFactory.getCryptoCipher("AES/CTR/NoPadding", new Properties());
    }

    static Object cbc() throws Exception {
        return Utils.getCipherInstance("AES/CBC/PKCS5Padding", new Properties());
    }
}
