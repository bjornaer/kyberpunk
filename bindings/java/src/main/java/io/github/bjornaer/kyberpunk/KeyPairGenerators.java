package io.github.bjornaer.kyberpunk;

import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.ProviderException;
import java.security.SecureRandom;

/** Key pair generators. Randomness comes from AWS-LC; a SecureRandom passed in is ignored. */
final class KeyPairGenerators {
    private KeyPairGenerators() {}

    public static final class Kem extends KeyPairGeneratorSpi {
        @Override public void initialize(int keysize, SecureRandom random) {}

        @Override public KeyPair generateKeyPair() {
            byte[] sk = check(Native.kemGenerate());
            byte[] pk = check(Native.kemPublicKey(sk));
            return new KeyPair(new KpPublicKey(KyberpunkProvider.KEM, pk), new KpPrivateKey(KyberpunkProvider.KEM, sk));
        }
    }

    public static final class Sig extends KeyPairGeneratorSpi {
        @Override public void initialize(int keysize, SecureRandom random) {}

        @Override public KeyPair generateKeyPair() {
            byte[] sk = check(Native.sigGenerate());
            byte[] vk = check(Native.sigVerifyingKey(sk));
            return new KeyPair(new KpPublicKey(KyberpunkProvider.SIG, vk), new KpPrivateKey(KyberpunkProvider.SIG, sk));
        }
    }

    static byte[] check(byte[] b) {
        if (b == null) throw new ProviderException("kyberpunk: key generation failed");
        return b;
    }
}
