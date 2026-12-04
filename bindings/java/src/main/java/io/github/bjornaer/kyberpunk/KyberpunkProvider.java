package io.github.bjornaer.kyberpunk;

import java.security.Provider;

/**
 * JCA provider "Kyberpunk". PRE-AUDIT. Kyberpunk finds RSA and elliptic-curve
 * cryptography in your code and infrastructure and replaces it with hybrid
 * post-quantum crypto (ML-KEM, ML-DSA). All primitives come from AWS-LC.
 *
 * <ul>
 *   <li>{@value #KEM}: KeyPairGenerator, KeyFactory, Cipher (hybrid X25519 +
 *       ML-KEM-768 encryption with ChaCha20-Poly1305; replaces RSA-OAEP, ECIES).
 *   <li>{@value #SIG}: KeyPairGenerator, KeyFactory, Signature (ML-DSA-65 +
 *       Ed25519 composite; replaces SHA256withRSA, SHA256withECDSA, Ed25519).
 * </ul>
 */
public final class KyberpunkProvider extends Provider {
    private static final long serialVersionUID = 1L;
    public static final String NAME = "Kyberpunk";
    public static final String KEM = "X25519MLKEM768";
    public static final String SIG = "MLDSA65-Ed25519";

    public KyberpunkProvider() {
        super(NAME, "0.1.0", "Kyberpunk hybrid post-quantum provider (pre-audit)");
        String pkg = getClass().getPackageName() + ".";
        put("KeyPairGenerator." + KEM, pkg + "KeyPairGenerators$Kem");
        put("KeyFactory." + KEM, pkg + "KeyFactories$Kem");
        put("Cipher." + KEM, pkg + "HybridCipher");
        put("Cipher." + KEM + " SupportedKeyClasses", pkg + "KpPublicKey|" + pkg + "KpPrivateKey");
        put("KeyPairGenerator." + SIG, pkg + "KeyPairGenerators$Sig");
        put("KeyFactory." + SIG, pkg + "KeyFactories$Sig");
        put("Signature." + SIG, pkg + "CompositeSignature");
        put("Signature." + SIG + " SupportedKeyClasses", pkg + "KpPublicKey|" + pkg + "KpPrivateKey");
    }
}
