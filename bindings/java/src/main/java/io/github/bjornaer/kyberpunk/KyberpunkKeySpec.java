package io.github.bjornaer.kyberpunk;

import java.security.spec.EncodedKeySpec;

/** Encoded key in Kyberpunk's versioned format, for {@code KeyFactory}. */
public final class KyberpunkKeySpec extends EncodedKeySpec {
    public static final String FORMAT = "KYBERPUNK-V1";

    public KyberpunkKeySpec(byte[] encoded) { super(encoded); }

    @Override public String getFormat() { return FORMAT; }
}
