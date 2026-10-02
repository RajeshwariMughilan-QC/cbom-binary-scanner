import java.security.MessageDigest;
import javax.crypto.Cipher;

/**
 * Compiled with `javac --release 11`, where every string concatenation and
 * every lambda is an invokedynamic. Each crypto call sits *after* one, which
 * is the shape that used to end analysis of the method.
 */
public class IndyCrypto {
    public static void afterConcat(String user) throws Exception {
        System.out.println("hello " + user);
        Cipher.getInstance("AES/CBC/PKCS5Padding");
    }

    public static void afterLambda() throws Exception {
        Runnable r = () -> System.out.println("tick");
        r.run();
        MessageDigest.getInstance("MD5");
    }

    public static void concatIsTheArgument(String mode) throws Exception {
        Cipher.getInstance("AES/" + mode + "/NoPadding");
    }
}
