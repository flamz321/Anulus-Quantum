//! Derive the default post-quantum key set from a wallet seed and commit to it.
//!
//! The seed is the first 32 bytes of a Solana keypair. Public keys never leave
//! this crate except as the bytes that go into the key file. Secret keys and
//! the update preimage stay in memory for the self-check and the transaction.

use anulus_pq_registry_interface::{
    commitment_root, default_key_set, lock_commitment, FN_DSA_R3_512, KEY_FILE_FORMAT, ML_DSA_44,
    SLH_DSA_SHA2_128S,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const MASTER: &str = "pq-key-registry/v1/master";
const KEYGEN: &str = "keygen";
const UNLOCK: &str = "unlock";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Message(&'static str),
    #[error("self-check failed for {0}")]
    SelfCheck(&'static str),
    #[error("key file does not rebuild the stored root")]
    RootMismatch,
}

#[derive(Clone, Debug)]
pub struct DerivedKey {
    pub scheme_id: u16,
    pub scheme: &'static str,
    pub key_index: u16,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Commitment {
    pub key_set: Vec<u8>,
    pub root: [u8; 32],
    pub keys: Vec<DerivedKey>,
}

#[derive(Clone, Debug)]
pub struct UpdateLock {
    pub nonce: [u8; 16],
    pub unlock: [u8; 32],
    pub lock: [u8; 32],
}

pub fn derive_default(seed: &[u8; 32], wallet: &[u8; 32]) -> Result<Commitment, Error> {
    let key_set = default_key_set();
    let keys = vec![
        derive_one(seed, ML_DSA_44, 0)?,
        derive_one(seed, FN_DSA_R3_512, 0)?,
        derive_one(seed, SLH_DSA_SHA2_128S, 0)?,
    ];
    let public_keys: Vec<&[u8]> = keys.iter().map(|key| key.public_key.as_slice()).collect();
    let root = commitment_root(wallet, &key_set, &public_keys).map_err(Error::Message)?;
    if root == [0; 32] {
        return Err(Error::Message("root was all zeros"));
    }
    Ok(Commitment {
        key_set,
        root,
        keys,
    })
}

pub fn fresh_lock(seed: &[u8; 32], nonce: &[u8; 16]) -> UpdateLock {
    let unlock = expand_unlock(seed, nonce);
    let lock = lock_commitment(&unlock);
    UpdateLock {
        nonce: *nonce,
        unlock,
        lock,
    }
}

pub fn unlock_for(seed: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    expand_unlock(seed, nonce)
}

fn derive_one(seed: &[u8; 32], scheme_id: u16, key_index: u16) -> Result<DerivedKey, Error> {
    let material = keygen_seed(seed, scheme_id, key_index);
    let (scheme, public_key) = match scheme_id {
        ML_DSA_44 => ("ML-DSA-44", schemes::ml_dsa_44(&material)?),
        FN_DSA_R3_512 => ("FN-DSA-512", schemes::fn_dsa_512(&material)?),
        SLH_DSA_SHA2_128S => ("SLH-DSA-SHA2-128s", schemes::slh_dsa_128s(&material)?),
        _ => return Err(Error::Message("unsupported scheme")),
    };
    Ok(DerivedKey {
        scheme_id,
        scheme,
        key_index,
        public_key,
    })
}

fn keygen_seed(seed: &[u8; 32], scheme_id: u16, key_index: u16) -> Vec<u8> {
    let length = match scheme_id {
        ML_DSA_44 => 32,
        FN_DSA_R3_512 | SLH_DSA_SHA2_128S => 48,
        _ => 32,
    };
    let mut info = tag(KEYGEN);
    info.extend_from_slice(&scheme_id.to_le_bytes());
    info.extend_from_slice(&key_index.to_le_bytes());
    expand(seed, &info, length)
}

fn expand_unlock(seed: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut info = tag(UNLOCK);
    info.extend_from_slice(nonce);
    let bytes = expand(seed, &info, 32);
    bytes.try_into().expect("unlock is 32 bytes")
}

fn expand(seed: &[u8; 32], info: &[u8], length: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::new(Some(&tag(MASTER)), seed);
    let mut out = vec![0u8; length];
    hk.expand(info, &mut out)
        .expect("hkdf length is within the limit");
    out
}

fn tag(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + name.len());
    out.push(u8::try_from(name.len()).expect("tag name fits in one byte"));
    out.extend_from_slice(name.as_bytes());
    out
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub format: String,
    pub wallet: String,
    #[serde(rename = "keySet")]
    pub key_set: String,
    pub root: String,
    pub keys: Vec<KeyFileEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFileEntry {
    #[serde(rename = "schemeId")]
    pub scheme_id: String,
    pub scheme: String,
    #[serde(rename = "keyIndex")]
    pub key_index: u16,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

impl Commitment {
    pub fn to_key_file(&self, wallet_base58: &str) -> KeyFile {
        KeyFile {
            format: KEY_FILE_FORMAT.to_string(),
            wallet: wallet_base58.to_string(),
            key_set: "0x0101=1,0x0201=1,0x0301=1".to_string(),
            root: STANDARD.encode(self.root),
            keys: self
                .keys
                .iter()
                .map(|key| KeyFileEntry {
                    scheme_id: format!("0x{:04x}", key.scheme_id),
                    scheme: key.scheme.to_string(),
                    key_index: key.key_index,
                    public_key: STANDARD.encode(&key.public_key),
                })
                .collect(),
        }
    }
}

impl KeyFile {
    pub fn rebuild_root(&self, wallet: &[u8; 32]) -> Result<[u8; 32], Error> {
        if self.format != KEY_FILE_FORMAT {
            return Err(Error::Message("unexpected key file format"));
        }
        if self.key_set != "0x0101=1,0x0201=1,0x0301=1" {
            return Err(Error::Message("only the default key set is rebuilt here"));
        }
        let mut public_keys = Vec::with_capacity(self.keys.len());
        for (index, key) in self.keys.iter().enumerate() {
            let bytes = STANDARD
                .decode(key.public_key.trim())
                .map_err(|_| Error::Message("public key is not base64"))?;
            if key.key_index != 0 || index > 2 {
                return Err(Error::Message("unexpected key index"));
            }
            public_keys.push(bytes);
        }
        let refs: Vec<&[u8]> = public_keys.iter().map(Vec::as_slice).collect();
        commitment_root(wallet, &default_key_set(), &refs).map_err(Error::Message)
    }
}

mod schemes {
    use super::Error;
    use anulus_pq_registry_interface::SELF_CHECK_MESSAGE;
    use fn_dsa::{CryptoRng, RngCore, SHAKE256};

    pub fn ml_dsa_44(seed: &[u8]) -> Result<Vec<u8>, Error> {
        use ml_dsa::{Keypair, MlDsa44, Seed, Signer, SigningKey, Verifier};

        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| Error::Message("ML-DSA seed must be 32 bytes"))?;
        let signing = SigningKey::<MlDsa44>::from_seed(&Seed::from(seed));
        let verifying = signing.verifying_key();
        let encoded = verifying.encode();
        let public_key = encoded.as_slice().to_vec();
        if public_key.len() != 1312 {
            return Err(Error::Message("ML-DSA-44 public key must be 1312 bytes"));
        }
        let signature = signing
            .try_sign(SELF_CHECK_MESSAGE)
            .map_err(|_| Error::SelfCheck("ML-DSA-44"))?;
        verifying
            .verify(SELF_CHECK_MESSAGE, &signature)
            .map_err(|_| Error::SelfCheck("ML-DSA-44"))?;
        Ok(public_key)
    }

    pub fn slh_dsa_128s(seed: &[u8]) -> Result<Vec<u8>, Error> {
        let owned = seed.to_vec();
        std::thread::Builder::new()
            .name("slh-dsa".to_string())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || slh_dsa_128s_inner(&owned))
            .map_err(|_| Error::Message("could not start the SLH-DSA self-check"))?
            .join()
            .unwrap_or(Err(Error::SelfCheck("SLH-DSA-SHA2-128s")))
    }

    fn slh_dsa_128s_inner(seed: &[u8]) -> Result<Vec<u8>, Error> {
        use slh_dsa::signature::{Keypair, Signer, Verifier};
        use slh_dsa::{Sha2_128s, SigningKey};

        if seed.len() != 48 {
            return Err(Error::Message("SLH-DSA seed must be 48 bytes"));
        }
        let signing =
            SigningKey::<Sha2_128s>::slh_keygen_internal(&seed[..16], &seed[16..32], &seed[32..48]);
        let verifying = signing.verifying_key();
        let public_key = verifying.to_bytes().as_slice().to_vec();
        if public_key.len() != 32 {
            return Err(Error::Message(
                "SLH-DSA-SHA2-128s public key must be 32 bytes",
            ));
        }
        let signature = signing
            .try_sign(SELF_CHECK_MESSAGE)
            .map_err(|_| Error::SelfCheck("SLH-DSA-SHA2-128s"))?;
        verifying
            .verify(SELF_CHECK_MESSAGE, &signature)
            .map_err(|_| Error::SelfCheck("SLH-DSA-SHA2-128s"))?;
        Ok(public_key)
    }

    pub fn fn_dsa_512(seed: &[u8]) -> Result<Vec<u8>, Error> {
        use fn_dsa::{
            sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGenerator512,
            SigningKey, SigningKey512, VerifyingKey, VerifyingKey512, DOMAIN_NONE, FN_DSA_LOGN_512,
            HASH_ID_RAW,
        };

        if seed.len() != 48 {
            return Err(Error::Message("FN-DSA seed must be 48 bytes"));
        }
        let mut rng = ShakeRng::new(seed);
        let mut generator = Box::new(KeyPairGenerator512::default());
        let mut secret = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        generator.keygen(FN_DSA_LOGN_512, &mut rng, &mut secret, &mut public_key);
        if public_key.len() != 897 {
            return Err(Error::Message("FN-DSA-512 public key must be 897 bytes"));
        }

        let mut signer = SigningKey512::decode(&secret)
            .ok_or(Error::Message("FN-DSA secret key did not decode"))?;
        let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_512)];
        signer
            .sign(
                &mut rng,
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                SELF_CHECK_MESSAGE,
                &mut signature,
            )
            .ok_or(Error::SelfCheck("FN-DSA-512"))?;
        let verifier = VerifyingKey512::decode(&public_key)
            .ok_or(Error::Message("FN-DSA public key did not decode"))?;
        if !verifier.verify(&signature, &DOMAIN_NONE, &HASH_ID_RAW, SELF_CHECK_MESSAGE) {
            return Err(Error::SelfCheck("FN-DSA-512"));
        }
        Ok(public_key)
    }

    struct ShakeRng(SHAKE256);

    impl ShakeRng {
        fn new(seed: &[u8]) -> Self {
            let mut shake = SHAKE256::new();
            shake.inject(seed);
            shake.flip();
            Self(shake)
        }
    }

    impl RngCore for ShakeRng {
        fn next_u32(&mut self) -> u32 {
            let mut buf = [0u8; 4];
            self.fill_bytes(&mut buf);
            u32::from_le_bytes(buf)
        }
        fn next_u64(&mut self) -> u64 {
            let mut buf = [0u8; 8];
            self.fill_bytes(&mut buf);
            u64::from_le_bytes(buf)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            self.0.extract(dest);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for ShakeRng {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_commitment_self_checks() {
        let seed = [7u8; 32];
        let wallet = [9u8; 32];
        let commitment = derive_default(&seed, &wallet).unwrap();
        assert_eq!(commitment.keys.len(), 3);
        assert_eq!(commitment.keys[0].public_key.len(), 1312);
        assert_eq!(commitment.keys[1].public_key.len(), 897);
        assert_eq!(commitment.keys[2].public_key.len(), 32);
        let again = derive_default(&seed, &wallet).unwrap();
        assert_eq!(commitment.root, again.root);
        let file = commitment.to_key_file("wallet");
        assert_eq!(file.rebuild_root(&wallet).unwrap(), commitment.root);
        let lock = fresh_lock(&seed, &[1u8; 16]);
        assert_eq!(lock.lock, lock_commitment(&lock.unlock));
        assert_ne!(fresh_lock(&seed, &[2u8; 16]).lock, lock.lock);
    }
}
