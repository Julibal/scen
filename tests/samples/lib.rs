use rsa::{RsaPrivateKey, RsaPublicKey};
use ed25519_dalek::SigningKey;
fn main() { let k = RsaPrivateKey::new(&mut rng, 2048); }
