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
 *   <li>{@value #KEM_CNSA} and {@value #SIG_CNSA}: the same services with the
 *       CNSA 2.0 parameter sets, ML-KEM-1024 with AES-256-GCM, and plain ML-DSA-87.
 * </ul>
 */
public final class KyberpunkProvider extends Provider {
    private static final long serialVersionUID = 1L;
    public static final String NAME = "Kyberpunk";
    public static final String KEM = "X25519MLKEM768";
    public static final String SIG = "MLDSA65-Ed25519";
    public static final String KEM_CNSA = "MLKEM1024";
    public static final String SIG_CNSA = "MLDSA87";

    public KyberpunkProvider() {
        super(NAME, "0.2.0", "Kyberpunk hybrid post-quantum provider (pre-audit)");
        String pkg = getClass().getPackageName() + ".";
        put("KeyPairGenerator." + KEM, pkg + "KeyPairGenerators$Kem");
        put("KeyFactory." + KEM, pkg + "KeyFactories$Kem");
        put("Cipher." + KEM, pkg + "HybridCipher");
        put("Cipher." + KEM + " SupportedKeyClasses", pkg + "KpPublicKey|" + pkg + "KpPrivateKey");
        put("KeyPairGenerator." + SIG, pkg + "KeyPairGenerators$Sig");
        put("KeyFactory." + SIG, pkg + "KeyFactories$Sig");
        put("Signature." + SIG, pkg + "CompositeSignature");
        put("Signature." + SIG + " SupportedKeyClasses", pkg + "KpPublicKey|" + pkg + "KpPrivateKey");
        put("KeyPairGenerator." + KEM_CNSA, pkg + "KeyPairGenerators$Kem1024");
        put("KeyFactory." + KEM_CNSA, pkg + "KeyFactories$Kem1024");
        put("Cipher." + KEM_CNSA, pkg + "HybridCipher$MlKem1024");
        put("Cipher." + KEM_CNSA + " SupportedKeyClasses", pkg + "KpPublicKey|" + pkg + "KpPrivateKey");
        put("KeyPairGenerator." + SIG_CNSA, pkg + "KeyPairGenerators$Sig87");
        put("KeyFactory." + SIG_CNSA, pkg + "KeyFactories$Sig87");
        put("Signature." + SIG_CNSA, pkg + "CompositeSignature$MlDsa87");
        put("Signature." + SIG_CNSA + " SupportedKeyClasses", pkg + "KpPublicKey|" + pkg + "KpPrivateKey");
    }
}
