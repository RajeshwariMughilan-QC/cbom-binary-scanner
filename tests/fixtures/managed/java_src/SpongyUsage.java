import org.spongycastle.crypto.digests.SHA256Digest;
import org.spongycastle.crypto.engines.AESEngine;
import org.spongycastle.crypto.macs.HMac;
import org.spongycastle.crypto.modes.GCMBlockCipher;

/**
 * Spongy Castle (BouncyCastle repackaged as org.spongycastle for old Android; dossier 0033):
 * the lightweight API, read by the BouncyCastle tables. Built with
 * `javac --release 8 -cp core-1.58.0.0.jar SpongyUsage.java` (com.madgag.spongycastle:core).
 */
public class SpongyUsage {
    static Object gcm() {
        return new GCMBlockCipher(new AESEngine());
    }

    static Object hmac() {
        return new HMac(new SHA256Digest());
    }
}
