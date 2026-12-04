use rand::rngs::OsRng;
use ring::{agreement, signature};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use p256::ecdsa::SigningKey as P256Key;
use x25519_dalek::EphemeralSecret;
use sha2::Sha256;

fn run(pk: &RsaPublicKey, ctx: &mut openssl::ssl::SslContextBuilder) {
    let sk = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let ct = pk.encrypt(&mut OsRng, Oaep::new::<Sha256>(), b"x");
    let k = P256Key::random(&mut OsRng);
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let alg = &signature::RSA_PKCS1_SHA256;
    let x = &agreement::X25519;
    let ec = openssl::ec::EcKey::generate(&group);
    ctx.set_groups_list("X25519:P-256").unwrap();
    // Not vulnerable:
    let h = Sha256::digest(b"x");
    let kem = &aws_lc_rs::kem::ML_KEM_768;
    ctx.set_groups_list("X25519MLKEM768:X25519").unwrap();
    let s = "rsa::RsaPrivateKey::new";
}

mod ecdsa {
    pub struct Es256Signer;
    impl Es256Signer { pub fn new() -> Self { Es256Signer } }
}

fn ed25519() {}

fn local_names() {
    let s = ecdsa::Es256Signer::new();
    ed25519();
}
