//! Registry program. One account per wallet, at seeds `["registry", wallet]`.
//!
//! `Create` stores a 32-byte root and an update lock. `Update` and `Close`
//! require the lock's preimage, so a forged ed25519 signature cannot replace
//! or delete a root. `Close` returns the rent.

#![cfg_attr(target_os = "solana", no_std)]

use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign};

const ACCOUNT_LEN: usize = 114;
const SEED: &[u8] = b"registry";
const TAG_LOCK: &[u8] = b"\x17pq-key-registry/v1/lock";

const NOT_IMPLEMENTED: u32 = 0;
const INVALID_REGISTRY_ADDRESS: u32 = 1;
const ALREADY_INITIALIZED: u32 = 2;
const UNINITIALIZED: u32 = 3;
const ZERO_ROOT: u32 = 4;
const WALLET_MISMATCH: u32 = 5;
const INVALID_DESTINATION: u32 = 6;
const WRONG_UNLOCK: u32 = 7;

#[cfg(target_os = "solana")]
pinocchio::program_entrypoint!(process_instruction);
#[cfg(target_os = "solana")]
pinocchio::no_allocator!();
#[cfg(target_os = "solana")]
pinocchio::nostd_panic_handler!();

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let (discriminator, rest) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match *discriminator {
        0 => create(program_id, accounts, rest),
        1 => update(program_id, accounts, rest),
        2 => close(program_id, accounts, rest),
        _ => Err(ProgramError::Custom(NOT_IMPLEMENTED)),
    }
}

fn create(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (root, lock_nonce, lock) = read_create(data)?;
    let [wallet, registry, system] = three(accounts)?;
    require_signer(wallet)?;
    require_writable(registry)?;
    if system.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if root == [0u8; 32] {
        return Err(ProgramError::Custom(ZERO_ROOT));
    }
    if registry.owned_by(program_id) && registry.data_len() >= ACCOUNT_LEN {
        let existing = registry.try_borrow()?;
        if existing[0] == 1 {
            return Err(ProgramError::Custom(ALREADY_INITIALIZED));
        }
    }

    let (expected, bump) = registry_address(wallet.address(), program_id)?;
    if registry.address() != &expected {
        return Err(ProgramError::Custom(INVALID_REGISTRY_ADDRESS));
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(SEED),
        Seed::from(wallet.address().as_ref()),
        Seed::from(bump_seed.as_slice()),
    ];
    let signers = [Signer::from(&seeds)];
    Allocate {
        account: registry,
        space: ACCOUNT_LEN as u64,
    }
    .invoke_signed(&signers)?;
    Assign {
        account: registry,
        owner: program_id,
    }
    .invoke_signed(&signers)?;

    let mut record = [0u8; ACCOUNT_LEN];
    record[0] = 1;
    record[1] = bump;
    record[2..34].copy_from_slice(wallet.address().as_ref());
    record[34..66].copy_from_slice(&root);
    record[66..82].copy_from_slice(&lock_nonce);
    record[82..114].copy_from_slice(&lock);
    registry.try_borrow_mut()?.copy_from_slice(&record);
    Ok(())
}

fn update(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (new_root, unlock, next_nonce, next_lock) = read_update(data)?;
    let [wallet, registry] = two(accounts)?;
    let bump = load_owned(program_id, wallet, registry)?;
    if new_root == [0u8; 32] {
        return Err(ProgramError::Custom(ZERO_ROOT));
    }
    let mut record = [0u8; ACCOUNT_LEN];
    record.copy_from_slice(&registry.try_borrow()?);
    if sha256(&[TAG_LOCK, &unlock]) != record[82..114] {
        return Err(ProgramError::Custom(WRONG_UNLOCK));
    }
    record[1] = bump;
    record[34..66].copy_from_slice(&new_root);
    record[66..82].copy_from_slice(&next_nonce);
    record[82..114].copy_from_slice(&next_lock);
    registry.try_borrow_mut()?.copy_from_slice(&record);
    Ok(())
}

fn close(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let unlock = read_close(data)?;
    let (wallet, rest) = split_first(accounts)?;
    let [registry, destination] = two(rest)?;
    load_owned(program_id, wallet, registry)?;
    if destination.address() == registry.address() {
        return Err(ProgramError::Custom(INVALID_DESTINATION));
    }
    require_writable(destination)?;
    {
        let record = registry.try_borrow()?;
        if sha256(&[TAG_LOCK, &unlock]) != record[82..114] {
            return Err(ProgramError::Custom(WRONG_UNLOCK));
        }
    }
    let refund = registry.lamports();
    destination.set_lamports(destination.lamports().saturating_add(refund));
    registry.set_lamports(0);
    registry.close()
}

fn load_owned(
    program_id: &Address,
    wallet: &AccountView,
    registry: &AccountView,
) -> Result<u8, ProgramError> {
    require_signer(wallet)?;
    require_writable(registry)?;
    let (expected, bump) = registry_address(wallet.address(), program_id)?;
    if registry.address() != &expected {
        return Err(ProgramError::Custom(INVALID_REGISTRY_ADDRESS));
    }
    if !registry.owned_by(program_id) || registry.data_len() < ACCOUNT_LEN {
        return Err(ProgramError::Custom(UNINITIALIZED));
    }
    let record = registry.try_borrow()?;
    if record[0] != 1 {
        return Err(ProgramError::Custom(UNINITIALIZED));
    }
    if record[2..34] != *wallet.address().as_ref() {
        return Err(ProgramError::Custom(WALLET_MISMATCH));
    }
    Ok(bump)
}

fn registry_address(wallet: &Address, program_id: &Address) -> Result<(Address, u8), ProgramError> {
    let seeds: [&[u8]; 2] = [SEED, wallet.as_ref()];
    Address::derive_program_address(&seeds, program_id)
        .ok_or(ProgramError::Custom(INVALID_REGISTRY_ADDRESS))
}

fn require_signer(account: &AccountView) -> ProgramResult {
    if account.is_signer() {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

fn require_writable(account: &AccountView) -> ProgramResult {
    if account.is_writable() {
        Ok(())
    } else {
        Err(ProgramError::InvalidAccountData)
    }
}

fn split_first(
    accounts: &mut [AccountView],
) -> Result<(&mut AccountView, &mut [AccountView]), ProgramError> {
    accounts
        .split_first_mut()
        .ok_or(ProgramError::NotEnoughAccountKeys)
}

fn two(accounts: &mut [AccountView]) -> Result<[&mut AccountView; 2], ProgramError> {
    if accounts.len() < 2 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (pair, _) = accounts.split_at_mut(2);
    let (first, second) = pair.split_at_mut(1);
    Ok([&mut first[0], &mut second[0]])
}

fn three(accounts: &mut [AccountView]) -> Result<[&mut AccountView; 3], ProgramError> {
    if accounts.len() < 3 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (head, tail) = accounts.split_at_mut(1);
    let (mid, last) = tail.split_at_mut(1);
    Ok([&mut head[0], &mut mid[0], &mut last[0]])
}

fn read_create(data: &[u8]) -> Result<([u8; 32], [u8; 16], [u8; 32]), ProgramError> {
    if data.len() != 80 {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok((
        data[..32].try_into().unwrap(),
        data[32..48].try_into().unwrap(),
        data[48..80].try_into().unwrap(),
    ))
}

fn read_update(data: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 16], [u8; 32]), ProgramError> {
    if data.len() != 112 {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok((
        data[..32].try_into().unwrap(),
        data[32..64].try_into().unwrap(),
        data[64..80].try_into().unwrap(),
        data[80..112].try_into().unwrap(),
    ))
}

fn read_close(data: &[u8]) -> Result<[u8; 32], ProgramError> {
    if data.len() != 32 {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(data.try_into().unwrap())
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    sha256_inner(parts)
}

#[cfg(target_os = "solana")]
fn sha256_inner(parts: &[&[u8]]) -> [u8; 32] {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SolBytes {
        addr: *const u8,
        len: u64,
    }
    extern "C" {
        fn sol_sha256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
    }
    let mut vals = [SolBytes {
        addr: core::ptr::null(),
        len: 0,
    }; 2];
    let count = parts.len().min(vals.len());
    for (index, part) in parts.iter().take(count).enumerate() {
        vals[index] = SolBytes {
            addr: part.as_ptr(),
            len: part.len() as u64,
        };
    }
    let mut out = [0u8; 32];
    unsafe {
        sol_sha256(vals.as_ptr() as *const u8, count as u64, out.as_mut_ptr());
    }
    out
}

#[cfg(not(target_os = "solana"))]
fn sha256_inner(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[cfg(all(test, not(target_os = "solana")))]
mod tests {
    use super::sha256;

    #[test]
    fn the_lock_hash_matches_the_host_commitment() {
        let unlock = [9u8; 32];
        let got = sha256(&[super::TAG_LOCK, &unlock]);
        assert_eq!(got, anulus_pq_registry_interface::lock_commitment(&unlock));
    }
}
