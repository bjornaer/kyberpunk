package io.github.bjornaer.kyberpunk;

import java.io.ByteArrayOutputStream;
import java.security.AlgorithmParameters;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.ShortBufferException;

/**
 * Cipher "X25519MLKEM768" (and "MLKEM1024", the CNSA 2.0 suite, via
 * {@link MlKem1024}): ENCRYPT_MODE with the public key, DECRYPT_MODE with
 * the private key; {@code updateAAD} binds context. One message per
 * doFinal; each encryption uses fresh encapsulations, so there is no IV or nonce.
 */
public class HybridCipher extends CipherSpi {
    /** ML-KEM-1024 + AES-256-GCM. */
    public static final class MlKem1024 extends HybridCipher {
        public MlKem1024() { super(KyberpunkProvider.KEM_CNSA, 1600); }
    }

    private final String alg;
    private final int overhead;

    public HybridCipher() { this(KyberpunkProvider.KEM, 1140); }

    HybridCipher(String alg, int overhead) {
        this.alg = alg;
        this.overhead = overhead;
    }

    private int mode;
    private byte[] key;
    private final ByteArrayOutputStream data = new ByteArrayOutputStream();
    private final ByteArrayOutputStream aad = new ByteArrayOutputStream();

    @Override protected void engineSetMode(String m) throws NoSuchAlgorithmException {
        if (!m.equalsIgnoreCase("NONE")) throw new NoSuchAlgorithmException("only mode NONE");
    }

    @Override protected void engineSetPadding(String p) throws NoSuchPaddingException {
        if (!p.equalsIgnoreCase("NoPadding")) throw new NoSuchPaddingException("only NoPadding");
    }

    @Override protected int engineGetBlockSize() { return 0; }
    @Override protected byte[] engineGetIV() { return null; }
    @Override protected AlgorithmParameters engineGetParameters() { return null; }

    @Override protected int engineGetOutputSize(int inputLen) {
        int n = data.size() + inputLen;
        return mode == Cipher.ENCRYPT_MODE ? n + overhead : Math.max(0, n - overhead);
    }

    @Override protected void engineInit(int opmode, Key k, SecureRandom random) throws InvalidKeyException {
        if (!alg.equals(k.getAlgorithm())) throw new InvalidKeyException("need an " + alg + " key");
        if (opmode == Cipher.ENCRYPT_MODE && k instanceof KpPublicKey p) {
            key = p.raw();
        } else if (opmode == Cipher.DECRYPT_MODE && k instanceof KpPrivateKey s) {
            key = s.raw();
        } else {
            throw new InvalidKeyException("ENCRYPT_MODE takes the public key, DECRYPT_MODE the private key");
        }
        mode = opmode;
        data.reset();
        aad.reset();
    }

    @Override protected void engineInit(int opmode, Key k, AlgorithmParameterSpec params, SecureRandom random)
            throws InvalidKeyException {
        if (params != null) throw new InvalidKeyException("no parameters");
        engineInit(opmode, k, random);
    }

    @Override protected void engineInit(int opmode, Key k, AlgorithmParameters params, SecureRandom random)
            throws InvalidKeyException {
        if (params != null) throw new InvalidKeyException("no parameters");
        engineInit(opmode, k, random);
    }

    @Override protected void engineUpdateAAD(byte[] src, int offset, int len) { aad.write(src, offset, len); }

    @Override protected byte[] engineUpdate(byte[] input, int offset, int len) {
        data.write(input, offset, len);
        return new byte[0];
    }

    @Override protected int engineUpdate(byte[] input, int offset, int len, byte[] output, int outOffset) {
        data.write(input, offset, len);
        return 0;
    }

    @Override protected byte[] engineDoFinal(byte[] input, int offset, int len)
            throws IllegalBlockSizeException, BadPaddingException {
        if (input != null) data.write(input, offset, len);
        if (key == null) throw new IllegalStateException("cipher not initialized");
        byte[] in = data.toByteArray(), ad = aad.toByteArray();
        data.reset();
        aad.reset();
        if (mode == Cipher.ENCRYPT_MODE) {
            byte[] ct = Native.kemSeal(key, in, ad);
            if (ct == null) throw new ProviderException("kyberpunk: encryption failed (invalid public key?)");
            return ct;
        }
        byte[] pt = Native.kemOpen(key, in, ad);
        if (pt == null) throw new AEADBadTagException("kyberpunk: decryption failed");
        return pt;
    }

    @Override protected int engineDoFinal(byte[] input, int offset, int len, byte[] output, int outOffset)
            throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
        byte[] r = engineDoFinal(input, offset, len);
        if (output.length - outOffset < r.length) throw new ShortBufferException("need " + r.length + " bytes");
        System.arraycopy(r, 0, output, outOffset, r.length);
        return r.length;
    }
}
