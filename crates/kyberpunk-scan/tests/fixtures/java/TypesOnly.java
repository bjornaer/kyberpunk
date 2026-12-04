import java.security.interfaces.RSAPublicKey;

class TypesOnly {
    boolean isRsa(Object k) { return k instanceof RSAPublicKey; }
}
