package io.github.bjornaer.kyberpunk;

import java.security.PrivateKey;
import java.util.Arrays;

/** Private key in Kyberpunk's versioned format. {@link #destroy()} wipes it. */
public final class KpPrivateKey implements PrivateKey {
    private static final long serialVersionUID = 1L;
    private final String algorithm;
    private final byte[] encoded;
    private volatile boolean destroyed;

    KpPrivateKey(String algorithm, byte[] encoded) {
        this.algorithm = algorithm;
        this.encoded = encoded.clone();
    }

    @Override public String getAlgorithm() { return algorithm; }
    @Override public String getFormat() { return KyberpunkKeySpec.FORMAT; }

    @Override public byte[] getEncoded() {
        if (destroyed) throw new IllegalStateException("key destroyed");
        return encoded.clone();
    }

    byte[] raw() {
        if (destroyed) throw new IllegalStateException("key destroyed");
        return encoded;
    }

    @Override public void destroy() {
        Arrays.fill(encoded, (byte) 0);
        destroyed = true;
    }

    @Override public boolean isDestroyed() { return destroyed; }
}
