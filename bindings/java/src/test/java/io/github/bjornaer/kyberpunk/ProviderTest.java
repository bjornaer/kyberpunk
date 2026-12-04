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

        ((KpPrivateKey) kp.getPrivate()).destroy();
        check(kp.getPrivate().isDestroyed(), "destroy");
        System.out.println("jca provider ok");
    }
}
