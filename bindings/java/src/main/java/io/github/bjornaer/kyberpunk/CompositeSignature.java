package io.github.bjornaer.kyberpunk;

import java.io.ByteArrayOutputStream;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.SignatureSpi;

/** Signature "MLDSA65-Ed25519": both component signatures must verify. */
public final class CompositeSignature extends SignatureSpi {
    private byte[] signingKey;
    private byte[] verifyingKey;
    private final ByteArrayOutputStream message = new ByteArrayOutputStream();

    @Override protected void engineInitSign(PrivateKey k) throws InvalidKeyException {
        if (!(k instanceof KpPrivateKey s) || !KyberpunkProvider.SIG.equals(k.getAlgorithm())) {
            throw new InvalidKeyException("need a Kyberpunk " + KyberpunkProvider.SIG + " private key");
        }
        signingKey = s.raw();
        verifyingKey = null;
        message.reset();
    }

    @Override protected void engineInitVerify(PublicKey k) throws InvalidKeyException {
        if (!(k instanceof KpPublicKey p) || !KyberpunkProvider.SIG.equals(k.getAlgorithm())) {
            throw new InvalidKeyException("need a Kyberpunk " + KyberpunkProvider.SIG + " public key");
        }
        verifyingKey = p.raw();
        signingKey = null;
        message.reset();
    }

    @Override protected void engineUpdate(byte b) { message.write(b); }
    @Override protected void engineUpdate(byte[] b, int off, int len) { message.write(b, off, len); }

    @Override protected byte[] engineSign() throws SignatureException {
        if (signingKey == null) throw new SignatureException("not initialized for signing");
        byte[] s = Native.sigSign(signingKey, message.toByteArray());
        message.reset();
        if (s == null) throw new SignatureException("kyberpunk: signing failed");
        return s;
    }

    @Override protected boolean engineVerify(byte[] sig) throws SignatureException {
        if (verifyingKey == null) throw new SignatureException("not initialized for verification");
        boolean ok = Native.sigVerify(verifyingKey, message.toByteArray(), sig);
        message.reset();
        return ok;
    }

    @Override @Deprecated protected void engineSetParameter(String p, Object v) {
        throw new InvalidParameterException("no parameters");
    }

    @Override @Deprecated protected Object engineGetParameter(String p) {
        throw new InvalidParameterException("no parameters");
    }
}
