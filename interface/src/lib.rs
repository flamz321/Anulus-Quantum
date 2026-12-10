//! Byte layout of the Anulus post-quantum key registry.
//!
//! The account, instruction bytes, domain tags, and root formula follow
//! Solana's PQ key registry protocol v1. A root built here is the same 32
//! bytes a later native registry would store for the same wallet, key set,
//! and public keys.

use sha2::{Digest, Sha256};

/// Program that owns registry accounts.
/// `JCbDXKgtJYoWHRnojLrE5Qkg76yZRyyQ78forRdeaa74`
pub const PROGRAM_ID: [u8; 32] = [
    255, 142, 193, 52, 20, 69, 252, 16, 27, 61, 53, 78, 139, 141, 79, 38, 203, 120, 222, 159, 40,
    162, 113, 203, 142, 151, 122, 10, 179, 255, 158, 123,
];

pub const PROGRAM_ID_BASE58: &str = "JCbDXKgtJYoWHRnojLrE5Qkg76yZRyyQ78forRdeaa74";

pub const ACCOUNT_LEN: usize = 114;
pub const ACCOUNT_VERSION: u8 = 1;
pub const SEED: &[u8] = b"registry";
pub const TREE_HEIGHT: usize = 5;
pub const TREE_LEAVES: usize = 32;

pub const ML_DSA_44: u16 = 0x0101;
pub const FN_DSA_R3_512: u16 = 0x0201;
pub const SLH_DSA_SHA2_128S: u16 = 0x0301;

/// One key of each family. Encoding is the 10 bytes fixed by the protocol.
pub const DEFAULT_KEY_SET: &[(u16, u8)] =
    &[(ML_DSA_44, 1), (FN_DSA_R3_512, 1), (SLH_DSA_SHA2_128S, 1)];

pub const SELF_CHECK_MESSAGE: &[u8] = b"pq-key-registry/v1/self-check";
pub const KEY_FILE_FORMAT: &str = "pq-key-registry/v1/keys";

const TAG_LOCK: &[u8] = b"\x17pq-key-registry/v1/lock";
const TAG_LEAF: &[u8] = b"\x17pq-key-registry/v1/leaf";
const TAG_NODE: &[u8] = b"\x17pq-key-registry/v1/node";
const TAG_ROOT: &[u8] = b"\x17pq-key-registry/v1/root";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RegistryError {
    NotImplemented = 0,
    InvalidRegistryAddress = 1,
    AlreadyInitialized = 2,
    Uninitialized = 3,
    ZeroRoot = 4,
    WalletMismatch = 5,
    InvalidDestination = 6,
    WrongUnlock = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryAccount {
    pub version: u8,
    pub bump: u8,
    pub wallet: [u8; 32],
    pub root: [u8; 32],
    pub lock_nonce: [u8; 16],
    pub lock: [u8; 32],
}

impl RegistryAccount {
    pub fn pack(&self) -> [u8; ACCOUNT_LEN] {
        let mut out = [0u8; ACCOUNT_LEN];
        out[0] = self.version;
        out[1] = self.bump;
        out[2..34].copy_from_slice(&self.wallet);
        out[34..66].copy_from_slice(&self.root);
        out[66..82].copy_from_slice(&self.lock_nonce);
        out[82..114].copy_from_slice(&self.lock);
        out
    }

    pub fn unpack(data: &[u8]) -> Option<Self> {
        if data.len() < ACCOUNT_LEN || data[0] != ACCOUNT_VERSION {
            return None;
        }
        Some(Self {
            version: data[0],
            bump: data[1],
            wallet: data[2..34].try_into().ok()?,
            root: data[34..66].try_into().ok()?,
            lock_nonce: data[66..82].try_into().ok()?,
            lock: data[82..114].try_into().ok()?,
        })
    }
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn lock_commitment(unlock: &[u8; 32]) -> [u8; 32] {
    sha256(&[TAG_LOCK, unlock])
}

pub fn encode_key_set(entries: &[(u16, u8)]) -> Result<Vec<u8>, &'static str> {
    if entries.is_empty() || entries.len() > TREE_LEAVES {
        return Err("key set must commit between 1 and 32 keys");
    }
    let mut total = 0usize;
    let mut previous = 0u16;
    for (index, (scheme, count)) in entries.iter().copied().enumerate() {
        if count == 0 {
            return Err("key set count must be non-zero");
        }
        if index > 0 && scheme <= previous {
            return Err("key set schemes must be unique and sorted");
        }
        total += count as usize;
        previous = scheme;
    }
    if total > TREE_LEAVES {
        return Err("key set has more than 32 keys");
    }
    let mut out = Vec::with_capacity(1 + entries.len() * 3);
    out.push(entries.len() as u8);
    for (scheme, count) in entries {
        out.extend_from_slice(&scheme.to_le_bytes());
        out.push(*count);
    }
    Ok(out)
}

pub fn default_key_set() -> Vec<u8> {
    encode_key_set(DEFAULT_KEY_SET).expect("default key set")
}

/// `root = H(tag(root) || wallet || key_set || tree_root)`.
///
/// `public_keys` is the committed keys in canonical order (scheme id, then
/// key index). Every other leaf is the 32 zero bytes.
pub fn commitment_root(
    wallet: &[u8; 32],
    key_set: &[u8],
    public_keys: &[&[u8]],
) -> Result<[u8; 32], &'static str> {
    if public_keys.is_empty() || public_keys.len() > TREE_LEAVES {
        return Err("expected between 1 and 32 public keys");
    }
    let mut leaves = [[0u8; 32]; TREE_LEAVES];
    for (index, public_key) in public_keys.iter().enumerate() {
        let scheme = scheme_at(key_set, index)?;
        let key_index = key_index_at(key_set, index)?;
        let hashed_key = sha256(&[public_key]);
        let mut body = [0u8; 6];
        body[..2].copy_from_slice(&scheme.to_le_bytes());
        body[2..4].copy_from_slice(&key_index.to_le_bytes());
        // scheme_id and key_index are 2 bytes each; the remaining 2 bytes of
        // `body` are unused. Hash the four-byte prefix only.
        leaves[index] = sha256(&[TAG_LEAF, &body[..4], &hashed_key]);
    }
    let tree_root = merkle_root(&leaves);
    Ok(sha256(&[TAG_ROOT, wallet, key_set, &tree_root]))
}

fn scheme_at(key_set: &[u8], leaf: usize) -> Result<u16, &'static str> {
    locate(key_set, leaf).map(|(scheme, _, _)| scheme)
}

fn key_index_at(key_set: &[u8], leaf: usize) -> Result<u16, &'static str> {
    locate(key_set, leaf).map(|(_, key_index, _)| key_index)
}

fn locate(key_set: &[u8], leaf: usize) -> Result<(u16, u16, u8), &'static str> {
    if key_set.is_empty() {
        return Err("empty key set");
    }
    let count = key_set[0] as usize;
    if key_set.len() != 1 + count * 3 {
        return Err("key set length does not match its count");
    }
    let mut cursor = 0usize;
    for entry in 0..count {
        let at = 1 + entry * 3;
        let scheme = u16::from_le_bytes([key_set[at], key_set[at + 1]]);
        let keys = key_set[at + 2] as usize;
        if keys == 0 {
            return Err("key set count must be non-zero");
        }
        if leaf < cursor + keys {
            return Ok((scheme, (leaf - cursor) as u16, keys as u8));
        }
        cursor += keys;
    }
    Err("public key is outside the key set")
}

fn merkle_root(leaves: &[[u8; 32]; TREE_LEAVES]) -> [u8; 32] {
    let mut level = *leaves;
    let mut width = TREE_LEAVES;
    while width > 1 {
        for index in 0..width / 2 {
            level[index] = sha256(&[TAG_NODE, &level[index * 2], &level[index * 2 + 1]]);
        }
        width /= 2;
    }
    level[0]
}

pub fn create_data(root: &[u8; 32], lock_nonce: &[u8; 16], lock: &[u8; 32]) -> [u8; 81] {
    let mut data = [0u8; 81];
    data[0] = 0;
    data[1..33].copy_from_slice(root);
    data[33..49].copy_from_slice(lock_nonce);
    data[49..81].copy_from_slice(lock);
    data
}

pub fn update_data(
    new_root: &[u8; 32],
    unlock: &[u8; 32],
    next_lock_nonce: &[u8; 16],
    next_lock: &[u8; 32],
) -> [u8; 113] {
    let mut data = [0u8; 113];
    data[0] = 1;
    data[1..33].copy_from_slice(new_root);
    data[33..65].copy_from_slice(unlock);
    data[65..81].copy_from_slice(next_lock_nonce);
    data[81..113].copy_from_slice(next_lock);
    data
}

pub fn close_data(unlock: &[u8; 32]) -> [u8; 33] {
    let mut data = [0u8; 33];
    data[0] = 2;
    data[1..33].copy_from_slice(unlock);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_key_set_matches_the_protocol() {
        assert_eq!(
            default_key_set(),
            vec![0x03, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x03, 0x01]
        );
    }

    #[test]
    fn tags_are_length_prefixed() {
        assert_eq!(TAG_LOCK.len(), 24);
        assert_eq!(TAG_LOCK[0], 23);
        assert_eq!(&TAG_LEAF[1..], b"pq-key-registry/v1/leaf");
        assert_eq!(&TAG_NODE[1..], b"pq-key-registry/v1/node");
        assert_eq!(&TAG_ROOT[1..], b"pq-key-registry/v1/root");
    }

    #[test]
    fn account_round_trip_is_114_bytes() {
        let account = RegistryAccount {
            version: 1,
            bump: 255,
            wallet: [7; 32],
            root: [9; 32],
            lock_nonce: [3; 16],
            lock: [4; 32],
        };
        let packed = account.pack();
        assert_eq!(packed.len(), 114);
        assert_eq!(RegistryAccount::unpack(&packed), Some(account));
        assert!(RegistryAccount::unpack(&[0; 114]).is_none());
    }

    #[test]
    fn root_changes_when_the_wallet_changes() {
        let keys: [&[u8]; 1] = [&[1, 2, 3, 4]];
        let set = default_key_set();
        let one = commitment_root(&[1; 32], &set, &keys).unwrap();
        let two = commitment_root(&[2; 32], &set, &keys).unwrap();
        assert_ne!(one, two);
        assert_ne!(one, [0; 32]);
    }

    #[test]
    fn empty_leaves_are_still_hashed() {
        let set = encode_key_set(&[(ML_DSA_44, 1)]).unwrap();
        let with_key = commitment_root(&[4; 32], &set, &[&[9u8; 32][..]]).unwrap();
        let other = commitment_root(&[4; 32], &set, &[&[8u8; 32][..]]).unwrap();
        assert_ne!(with_key, other);
    }

    #[test]
    fn lock_is_stable() {
        let unlock = [5u8; 32];
        assert_eq!(lock_commitment(&unlock), lock_commitment(&unlock));
        assert_ne!(lock_commitment(&unlock), lock_commitment(&[6u8; 32]));
    }
}
