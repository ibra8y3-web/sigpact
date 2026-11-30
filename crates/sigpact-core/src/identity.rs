use crate::error::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::HashMap;

#[derive(Clone)]
pub struct Keypair {
    pub id: String,
    sk: SigningKey,
}
impl Keypair {
    pub fn generate(id: &str) -> Self {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).expect("rng");
        Keypair { id: id.into(), sk: SigningKey::from_bytes(&seed) }
    }
    pub fn from_seed(id: &str, seed: [u8; 32]) -> Self {
        Keypair { id: id.into(), sk: SigningKey::from_bytes(&seed) }
    }
    pub fn seed(&self) -> [u8; 32] {
        self.sk.to_bytes()
    }
    pub fn public(&self) -> Vec<u8> {
        self.sk.verifying_key().to_bytes().to_vec()
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sk.sign(msg).to_bytes().to_vec()
    }
}
pub fn verify_sig(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let pk: [u8; 32] = public.try_into().map_err(|_| SigpactError::new(E_BAD_SIGNATURE, "bad key length"))?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| SigpactError::new(E_BAD_SIGNATURE, "bad key"))?;
    let s: [u8; 64] = sig.try_into().map_err(|_| SigpactError::new(E_BAD_SIGNATURE, "bad signature length"))?;
    vk.verify(msg, &Signature::from_bytes(&s)).map_err(|_| SigpactError::new(E_BAD_SIGNATURE, "signature mismatch"))
}
/// Maps participant_id -> public key. Discovery does not imply authorization:
/// a keyring only authenticates, roles and contracts authorize.
#[derive(Clone, Default, Debug)]
pub struct Keyring(pub HashMap<String, Vec<u8>>);
impl Keyring {
    pub fn add(&mut self, id: &str, public: Vec<u8>) {
        self.0.insert(id.into(), public);
    }
    pub fn get(&self, id: &str) -> Option<&Vec<u8>> {
        self.0.get(id)
    }
}
