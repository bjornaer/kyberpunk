package io.github.bjornaer.kyberpunk;

import java.security.PublicKey;
import java.util.Arrays;

/** Public key in Kyberpunk's versioned format ("KYBERPUNK-V1"). */
public final class KpPublicKey implements PublicKey {
    private static final long serialVersionUID = 1L;
    private final String algorithm;
    private final byte[] encoded;

    KpPublicKey(String algorithm, byte[] encoded) {
        this.algorithm = algorithm;
        this.encoded = encoded.clone();
    }

    @Override public String getAlgorithm() { return algorithm; }
    @Override public String getFormat() { return KyberpunkKeySpec.FORMAT; }
    @Override public byte[] getEncoded() { return encoded.clone(); }

    byte[] raw() { return encoded; }

    @Override public boolean equals(Object o) {
        return o instanceof KpPublicKey k && k.algorithm.equals(algorithm) && Arrays.equals(k.encoded, encoded);
    }

    @Override public int hashCode() { return Arrays.hashCode(encoded); }
}
