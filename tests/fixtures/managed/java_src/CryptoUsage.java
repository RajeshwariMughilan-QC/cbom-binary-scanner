import javax.crypto.Cipher;

/**
 * Fixture exercising real patterns confirmed against BouncyCastle
 * bcprov-jdk18on:1.78.1 (docs/decisions/0004-managed-code-resolver-evidence.md):
 * direct literal adjacency, static-final-field indirection, a divergent
 * if/else feeding the same call, a chained getter, a native-delegation
 * method, reflection, and an algorithm-named nested class.
 */
public class CryptoUsage {
    private static final String ALGO_CONST = "DES/ECB/NoPadding";

    // Direct literal call-site — ldc immediately followed by invokestatic.
    public Cipher directCall() throws Exception {
        return Cipher.getInstance("AES/CBC/PKCS5Padding");
    }

    // static final field, one hop away (javac emits a ConstantValue attribute
    // for this field since the initializer is a compile-time constant).
    public Cipher fieldIndirection() throws Exception {
        return Cipher.getInstance(ALGO_CONST);
    }

    // Divergent branch: two different literals assigned to the same local
    // slot on mutually exclusive paths, read once at the join point — the
    // real shape confirmed in BouncyCastle's PBEPBKDF2$BasePBKDF2.
    public Cipher divergentBranch(boolean useGcm) throws Exception {
        String transformation;
        if (useGcm) {
            transformation = "AES/GCM/NoPadding";
        } else {
            transformation = "AES/CBC/PKCS5Padding";
        }
        return Cipher.getInstance(transformation);
    }

    // Chained getter — the argument is itself a same-class zero-arg method
    // call, requiring one level of recursive resolution.
    public Cipher chainedGetter() throws Exception {
        return Cipher.getInstance(getAlgorithmName());
    }

    private String getAlgorithmName() {
        return "RC4";
    }

    // Negative control: unrelated type instantiation, no crypto.
    public Object plainObject() {
        return new Object();
    }

    // Reflective lookup — not resolvable to a specific algorithm statically.
    public Class<?> reflectiveLookup(String name) throws Exception {
        return Class.forName(name);
    }

    // Native delegation — a task for the native pipeline.
    public native byte[] nativeEncrypt(byte[] data, byte[] key);

    static {
        System.loadLibrary("nativecrypto");
    }

    // Algorithm-named nested class (BouncyCastle Mappings-style signal).
    static class AESMappings {
        void register() {
            String value = "AES";
            System.out.println(value);
        }
    }
}
