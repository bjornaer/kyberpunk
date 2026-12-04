import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import java.security.spec.ECGenParameterSpec;
import org.bouncycastle.crypto.signers.Ed25519Signer;

class Crypto {
    void run() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Signature s = Signature.getInstance("SHA256withECDSA", "BC");
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        Ed25519Signer signer = new Ed25519Signer();
        // Not vulnerable:
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM-768");
        Signature dsa = Signature.getInstance("ML-DSA-65");
        String doc = "Signature.getInstance(\"SHA256withRSA\")";
        java.security.KeyFactory kf = java.security.KeyFactory.getInstance(Algs.DSA);
        Signature dyn = Signature.getInstance(algorithm);
    }
}
