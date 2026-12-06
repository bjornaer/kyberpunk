package io.github.bjornaer.kyberpunk;

import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;

/** Uses only the standard JCA API. Run by bindings/java/build.sh; exits non-zero on failure. */
public final class ProviderTest {
    static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    interface Action { void run() throws Exception; }

    static void throwsA(Class<? extends Exception> type, Action a, String what) {
        try {
            a.run();
        } catch (Exception e) {
            check(type.isInstance(e), what + ": got " + e);
            return;
        }
        throw new AssertionError(what + ": no exception");
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new KyberpunkProvider());
        byte[] msg = "card 4111".getBytes(), aad = "orders-v1".getBytes();

        KeyPair kp = KeyPairGenerator.getInstance("X25519MLKEM768", "Kyberpunk").generateKeyPair();
        Cipher enc = Cipher.getInstance("X25519MLKEM768", "Kyberpunk");
        enc.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        enc.updateAAD(aad);
        byte[] ct = enc.doFinal(msg);
        check(ct.length == msg.length + 1140, "ciphertext length");

        Cipher dec = Cipher.getInstance("X25519MLKEM768/NONE/NoPadding", "Kyberpunk");
        dec.init(Cipher.DECRYPT_MODE, kp.getPrivate());
        dec.updateAAD(aad);
        check(Arrays.equals(dec.doFinal(ct), msg), "round trip");

        dec.init(Cipher.DECRYPT_MODE, kp.getPrivate());
        dec.updateAAD("orders-v2".getBytes());
        throwsA(AEADBadTagException.class, () -> dec.doFinal(ct), "wrong aad");
        ct[ct.length - 1] ^= 1;
        dec.init(Cipher.DECRYPT_MODE, kp.getPrivate());
        dec.updateAAD(aad);
        throwsA(AEADBadTagException.class, () -> dec.doFinal(ct), "tampered");
        throwsA(InvalidKeyException.class, () -> enc.init(Cipher.ENCRYPT_MODE, kp.getPrivate()), "encrypt with private key");

        KeyFactory kf = KeyFactory.getInstance("X25519MLKEM768", "Kyberpunk");
        var pk2 = kf.generatePublic(new KyberpunkKeySpec(kp.getPublic().getEncoded()));
        var sk2 = kf.generatePrivate(new KyberpunkKeySpec(kp.getPrivate().getEncoded()));
        enc.init(Cipher.ENCRYPT_MODE, pk2);
        dec.init(Cipher.DECRYPT_MODE, sk2);
        check(Arrays.equals(dec.doFinal(enc.doFinal(msg)), msg), "key factory round trip");

        KeyPair sp = KeyPairGenerator.getInstance("MLDSA65-Ed25519", "Kyberpunk").generateKeyPair();
        Signature signer = Signature.getInstance("MLDSA65-Ed25519", "Kyberpunk");
        signer.initSign(sp.getPrivate());
        signer.update(msg);
        byte[] s = signer.sign();
        check(s.length == 3377, "signature length");
        Signature verifier = Signature.getInstance("MLDSA65-Ed25519", "Kyberpunk");
        verifier.initVerify(sp.getPublic());
        verifier.update(msg);
        check(verifier.verify(s), "valid signature");
        verifier.initVerify(sp.getPublic());
        verifier.update(aad);
        check(!verifier.verify(s), "wrong message");
        throwsA(InvalidKeyException.class, () -> signer.initSign(kp.getPrivate()), "KEM key used to sign");

        // CNSA 2.0 suites: same API, other algorithm names, no mixing.
        KeyPair kp2 = KeyPairGenerator.getInstance("MLKEM1024", "Kyberpunk").generateKeyPair();
        Cipher enc2 = Cipher.getInstance("MLKEM1024", "Kyberpunk");
        enc2.init(Cipher.ENCRYPT_MODE, kp2.getPublic());
        byte[] ct2 = enc2.doFinal(msg);
        check(ct2.length == msg.length + 1600, "ML-KEM-1024 ciphertext length");
        Cipher dec2 = Cipher.getInstance("MLKEM1024", "Kyberpunk");
        dec2.init(Cipher.DECRYPT_MODE, kp2.getPrivate());
        check(Arrays.equals(dec2.doFinal(ct2), msg), "ML-KEM-1024 round trip");
        throwsA(InvalidKeyException.class, () -> enc2.init(Cipher.ENCRYPT_MODE, kp.getPublic()), "768 key in 1024 cipher");
        KeyFactory kf2 = KeyFactory.getInstance("MLKEM1024", "Kyberpunk");
        kf2.generatePrivate(new KyberpunkKeySpec(kp2.getPrivate().getEncoded()));
        throwsA(java.security.spec.InvalidKeySpecException.class,
            () -> kf.generatePrivate(new KyberpunkKeySpec(kp2.getPrivate().getEncoded())), "1024 key in 768 factory");

        KeyPair sp2 = KeyPairGenerator.getInstance("MLDSA87", "Kyberpunk").generateKeyPair();
        Signature signer2 = Signature.getInstance("MLDSA87", "Kyberpunk");
        signer2.initSign(sp2.getPrivate());
        signer2.update(msg);
        byte[] s2 = signer2.sign();
        check(s2.length == 4631, "ML-DSA-87 signature length");
        Signature verifier2 = Signature.getInstance("MLDSA87", "Kyberpunk");
        verifier2.initVerify(sp2.getPublic());
        verifier2.update(msg);
        check(verifier2.verify(s2), "ML-DSA-87 valid signature");
        throwsA(InvalidKeyException.class, () -> verifier2.initVerify(sp.getPublic()), "65 key in 87 verifier");

        ((KpPrivateKey) kp.getPrivate()).destroy();
        check(kp.getPrivate().isDestroyed(), "destroy");
        System.out.println("jca provider ok");
    }
}
