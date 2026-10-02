package demo;
import javax.crypto.*;
public class V {
  public static void deep() throws Exception { Object o = "/GCM/NoPadding"; Cipher.getInstance("AES".concat(String.valueOf(o))); }
  public static void intCap() throws Exception { StringBuilder sb = new StringBuilder(64); sb.append("ChaCha20"); Cipher.getInstance(sb.toString()); }
  public static void branch(boolean b) throws Exception { String m = b ? "AES" : "DES"; Cipher.getInstance(m + "/CBC/PKCS5Padding"); }
}
