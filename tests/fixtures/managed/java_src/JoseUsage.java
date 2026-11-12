import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;

import org.jose4j.jwe.ContentEncryptionAlgorithmIdentifiers;
import org.jose4j.jwe.JsonWebEncryption;
import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;

/**
 * JOSE libraries (dossier 0033 part B): Nimbus JOSE+JWT header constructors (algorithm
 * constants) and jose4j header setters (inlined string constants). Built with
 * `javac --release 8 -cp nimbus-jose-jwt-10.10.jar;jose4j-0.9.6.jar JoseUsage.java`.
 */
public class JoseUsage {
    static Object nimbusRs256() {
        return new JWSHeader(JWSAlgorithm.RS256);
    }

    static Object nimbusBuilderEs256() {
        return new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("k1").build();
    }

    static Object nimbusJwe() {
        // content encryption (enc) is not read: no field beside alg at one call
        return new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);
    }

    static Object jose4jPs256() {
        JsonWebSignature jws = new JsonWebSignature();
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_PSS_USING_SHA256);
        return jws;
    }

    static Object jose4jJwe() {
        JsonWebEncryption jwe = new JsonWebEncryption();
        jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.A256KW);
        jwe.setEncryptionMethodHeaderParameter(
                ContentEncryptionAlgorithmIdentifiers.AES_128_CBC_HMAC_SHA_256);
        return jwe;
    }
}
