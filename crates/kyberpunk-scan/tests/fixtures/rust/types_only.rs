use ed25519_dalek::VerifyingKey;

pub struct Peer {
    pub key: VerifyingKey,
}
