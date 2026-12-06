package io.github.bjornaer.kyberpunk;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactorySpi;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;

/** Decode keys from {@link KyberpunkKeySpec}; private keys are validated by the library. */
final class KeyFactories {
    private KeyFactories() {}

    private static byte[] encoded(KeySpec spec) throws InvalidKeySpecException {
        if (spec instanceof KyberpunkKeySpec s) return s.getEncoded();
        throw new InvalidKeySpecException("use KyberpunkKeySpec");
    }

    private abstract static class Base extends KeyFactorySpi {
        private final String alg;
        private final byte id;
        private final int publicLen;

        Base(String alg, byte id, int publicLen) {
            this.alg = alg;
            this.id = id;
            this.publicLen = publicLen;
        }

        abstract byte[] publicOf(byte[] privateKey);

        @Override protected PublicKey engineGeneratePublic(KeySpec spec) throws InvalidKeySpecException {
            byte[] b = encoded(spec);
            // Header "KP" || version 1 || object id; full validation happens on use.
            if (b.length != publicLen || b[0] != 'K' || b[1] != 'P' || b[2] != 1 || b[3] != id) {
                throw new InvalidKeySpecException("not a " + alg + " public key");
            }
            return new KpPublicKey(alg, b);
        }

        @Override protected PrivateKey engineGeneratePrivate(KeySpec spec) throws InvalidKeySpecException {
            byte[] b = encoded(spec);
            // Private-key id is the public-key id + 1 (docs/FORMAT.md).
            if (b.length < 4 || b[3] != id + 1 || publicOf(b) == null) throw new InvalidKeySpecException("not a " + alg + " private key");
            return new KpPrivateKey(alg, b);
        }

        @Override protected <T extends KeySpec> T engineGetKeySpec(Key key, Class<T> type) throws InvalidKeySpecException {
            if (type.isAssignableFrom(KyberpunkKeySpec.class) && alg.equals(key.getAlgorithm())) {
                return type.cast(new KyberpunkKeySpec(key.getEncoded()));
            }
            throw new InvalidKeySpecException("only KyberpunkKeySpec");
        }

        @Override protected Key engineTranslateKey(Key key) throws InvalidKeyException {
            if ((key instanceof KpPublicKey || key instanceof KpPrivateKey) && alg.equals(key.getAlgorithm())) return key;
            throw new InvalidKeyException("not a Kyberpunk " + alg + " key");
        }
    }

    public static final class Kem extends Base {
        public Kem() { super(KyberpunkProvider.KEM, (byte) 0x01, 1220); }
        @Override byte[] publicOf(byte[] sk) { return Native.kemPublicKey(sk); }
    }

    public static final class Kem1024 extends Base {
        public Kem1024() { super(KyberpunkProvider.KEM_CNSA, (byte) 0x04, 1572); }
        @Override byte[] publicOf(byte[] sk) { return Native.kemPublicKey(sk); }
    }

    public static final class Sig extends Base {
        public Sig() { super(KyberpunkProvider.SIG, (byte) 0x11, 1988); }
        @Override byte[] publicOf(byte[] sk) { return Native.sigVerifyingKey(sk); }
    }

    public static final class Sig87 extends Base {
        public Sig87() { super(KyberpunkProvider.SIG_CNSA, (byte) 0x14, 2596); }
        @Override byte[] publicOf(byte[] sk) { return Native.sigVerifyingKey(sk); }
    }
}
