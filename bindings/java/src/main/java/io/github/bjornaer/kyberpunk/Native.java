package io.github.bjornaer.kyberpunk;

/** JNI entry points (crates/kyberpunk-jni). Crypto failures return null / false. */
final class Native {
    static {
        String path = System.getProperty("kyberpunk.library");
        if (path != null) {
            System.load(path);
        } else {
            System.loadLibrary("kyberpunk_jni");
        }
    }

    private Native() {}

    static native byte[] kemGenerate();

    static native byte[] kemPublicKey(byte[] secretKey);

    static native byte[] kemSeal(byte[] publicKey, byte[] plaintext, byte[] aad);

    static native byte[] kemOpen(byte[] secretKey, byte[] ciphertext, byte[] aad);

    static native byte[] sigGenerate();

    static native byte[] sigVerifyingKey(byte[] signingKey);

    static native byte[] sigSign(byte[] signingKey, byte[] message);

    static native boolean sigVerify(byte[] verifyingKey, byte[] message, byte[] signature);
}
