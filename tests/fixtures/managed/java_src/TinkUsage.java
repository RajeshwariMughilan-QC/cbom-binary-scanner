import com.google.crypto.tink.KeyTemplates;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.signature.PredefinedSignatureParameters;

/**
 * Tink (dossier 0033 part B): template names and Predefined*Parameters constants, whose values
 * are read from Tink's key managers and parameter builders. Built with
 * `javac --release 8 -cp tink-1.24.0.jar TinkUsage.java`.
 */
public class TinkUsage {
    static Object byName() throws Exception {
        return KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM"));
    }

    static Object entryByName() throws Exception {
        return KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.generateEntryFromParametersName("ECDSA_P384").withRandomId()
                        .makePrimary())
                .build();
    }

    static Object byConstant() throws Exception {
        return KeysetHandle.generateNew(PredefinedAeadParameters.CHACHA20_POLY1305);
    }

    static Object signatureConstant() throws Exception {
        return KeysetHandle.generateNew(PredefinedSignatureParameters.RSA_SSA_PSS_3072_SHA256_SHA256_32_F4);
    }
}
