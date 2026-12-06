package io.github.bjornaer.kyberpunk;

import java.security.KeyPair;
import java.security.KeyPairGeneratorSpi;
import java.security.ProviderException;
import java.security.SecureRandom;

/** Key pair generators. Randomness comes from AWS-LC; a SecureRandom passed in is ignored. */
final class KeyPairGenerators {
    private KeyPairGenerators() {}

    private abstract static class Base extends KeyPairGeneratorSpi {
        private final String alg;
        private final int suite;
        private final boolean kem;

        Base(String alg, int suite, boolean kem) {
            this.alg = alg;
            this.suite = suite;
            this.kem = kem;
        }

        @Override public void initialize(int keysize, SecureRandom random) {}

        @Override public KeyPair generateKeyPair() {
            byte[] sk = check(kem ? Native.kemGenerate(suite) : Native.sigGenerate(suite));
            byte[] pk = check(kem ? Native.kemPublicKey(sk) : Native.sigVerifyingKey(sk));
            return new KeyPair(new KpPublicKey(alg, pk), new KpPrivateKey(alg, sk));
        }
    }

    public static final class Kem extends Base {
        public Kem() { super(KyberpunkProvider.KEM, 0, true); }
    }

    public static final class Kem1024 extends Base {
        public Kem1024() { super(KyberpunkProvider.KEM_CNSA, 1, true); }
    }

    public static final class Sig extends Base {
        public Sig() { super(KyberpunkProvider.SIG, 0, false); }
    }

    public static final class Sig87 extends Base {
        public Sig87() { super(KyberpunkProvider.SIG_CNSA, 1, false); }
    }

    static byte[] check(byte[] b) {
        if (b == null) throw new ProviderException("kyberpunk: key generation failed");
        return b;
    }
}
