//! Register, replace, and close an Anulus post-quantum key commitment.

use std::path::Path;

use anulus_pq_registry_interface::{
    close_data, create_data, update_data, ACCOUNT_LEN, PROGRAM_ID, PROGRAM_ID_BASE58, SEED,
};
use anulus_pq_registry_keygen::{derive_default, fresh_lock, unlock_for};
use anyhow::{bail, Context};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;

fn main() -> anyhow::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || (args.iter().any(|arg| arg == "--help" || arg == "-h") && args.len() == 1)
    {
        print_help();
        return Ok(());
    }
    let command = args.remove(0);
    match command.as_str() {
        "keygen" => keygen(&args),
        "create" => create(&args),
        "replace" => replace(&args),
        "close" => close(&args),
        "show" => show(&args),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => bail!("unknown command {other}. Run with --help."),
    }
}

fn print_help() {
    println!(
        "\
anulus-pq-registry — post-quantum key commitments on Solana

  keygen  --keypair wallet.json --out keys.json
  create  --keypair wallet.json [--url URL]
  replace --keypair wallet.json [--url URL]
  close   --keypair wallet.json [--url URL] [--destination PUBKEY]
  show    --wallet PUBKEY [--url URL]

Program {id}
Default URL is Solana devnet.
",
        id = PROGRAM_ID_BASE58
    );
}

fn keygen(args: &[String]) -> anyhow::Result<()> {
    let keypair_path = flag(args, "--keypair")?;
    let out_path = flag(args, "--out")?;
    let (keypair, seed) = load_wallet(Path::new(&keypair_path))?;
    let wallet = keypair.pubkey().to_bytes();
    let commitment = derive_default(&seed, &wallet)?;
    let file = commitment.to_key_file(&keypair.pubkey().to_string());
    let rebuilt = file.rebuild_root(&wallet)?;
    if rebuilt != commitment.root {
        bail!("key file root does not match the derived root");
    }
    std::fs::write(&out_path, serde_json::to_vec_pretty(&file)?)?;
    println!("wrote {out_path}");
    println!("wallet {}", keypair.pubkey());
    println!(
        "root {}",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, commitment.root)
    );
    Ok(())
}

fn create(args: &[String]) -> anyhow::Result<()> {
    let keypair_path = flag(args, "--keypair")?;
    let url = url(args);
    let (keypair, seed) = load_wallet(Path::new(&keypair_path))?;
    let wallet = keypair.pubkey().to_bytes();
    let commitment = derive_default(&seed, &wallet)?;
    let lock = fresh_lock(&seed, &random_nonce()?);
    let program = program_id();
    let (registry, _) = Pubkey::find_program_address(&[SEED, wallet.as_ref()], &program);
    let rent = rent_exempt(&url, ACCOUNT_LEN)?;
    let have = balance(&url, &registry).unwrap_or(0);
    let mut instructions = Vec::new();
    if have < rent {
        instructions.push(transfer(&keypair.pubkey(), &registry, rent - have));
    }
    instructions.push(Instruction {
        program,
        accounts: vec![
            Account {
                pubkey: keypair.pubkey(),
                signer: true,
                writable: true,
            },
            Account {
                pubkey: registry,
                signer: false,
                writable: true,
            },
            Account {
                pubkey: system_program(),
                signer: false,
                writable: false,
            },
        ],
        data: create_data(&commitment.root, &lock.nonce, &lock.lock).to_vec(),
    });
    let signature = send(&url, &keypair, &instructions)?;
    println!("created {registry}");
    println!("signature {signature}");
    println!("rent {rent} lamports");
    Ok(())
}

fn replace(args: &[String]) -> anyhow::Result<()> {
    let keypair_path = flag(args, "--keypair")?;
    let url = url(args);
    let (keypair, seed) = load_wallet(Path::new(&keypair_path))?;
    let wallet = keypair.pubkey().to_bytes();
    let program = program_id();
    let (registry, _) = Pubkey::find_program_address(&[SEED, wallet.as_ref()], &program);
    let account = account_info(&url, &registry).context("registry account was not found")?;
    let record = anulus_pq_registry_interface::RegistryAccount::unpack(&account.data)
        .context("registry account is not version 1")?;
    let unlock = unlock_for(&seed, &record.lock_nonce);
    if anulus_pq_registry_interface::lock_commitment(&unlock) != record.lock {
        bail!("the wallet seed does not open the stored lock");
    }
    let commitment = derive_default(&seed, &wallet)?;
    let next = fresh_lock(&seed, &random_nonce()?);
    let instruction = Instruction {
        program,
        accounts: vec![
            Account {
                pubkey: keypair.pubkey(),
                signer: true,
                writable: true,
            },
            Account {
                pubkey: registry,
                signer: false,
                writable: true,
            },
        ],
        data: update_data(&commitment.root, &unlock, &next.nonce, &next.lock).to_vec(),
    };
    let signature = send(&url, &keypair, &[instruction])?;
    println!("replaced {registry}");
    println!("signature {signature}");
    Ok(())
}

fn close(args: &[String]) -> anyhow::Result<()> {
    let keypair_path = flag(args, "--keypair")?;
    let url = url(args);
    let (keypair, seed) = load_wallet(Path::new(&keypair_path))?;
    let program = program_id();
    let (registry, _) = Pubkey::find_program_address(&[SEED, keypair.pubkey().as_ref()], &program);
    let destination = match optional(args, "--destination") {
        Some(text) => parse_pubkey(&text)?,
        None => keypair.pubkey(),
    };
    let account = account_info(&url, &registry).context("registry account was not found")?;
    let record = anulus_pq_registry_interface::RegistryAccount::unpack(&account.data)
        .context("registry account is not version 1")?;
    let unlock = unlock_for(&seed, &record.lock_nonce);
    if anulus_pq_registry_interface::lock_commitment(&unlock) != record.lock {
        bail!("the wallet seed does not open the stored lock");
    }
    let instruction = Instruction {
        program,
        accounts: vec![
            Account {
                pubkey: keypair.pubkey(),
                signer: true,
                writable: true,
            },
            Account {
                pubkey: registry,
                signer: false,
                writable: true,
            },
            Account {
                pubkey: destination,
                signer: false,
                writable: true,
            },
        ],
        data: close_data(&unlock).to_vec(),
    };
    let signature = send(&url, &keypair, &[instruction])?;
    println!("closed {registry}");
    println!("signature {signature}");
    Ok(())
}

fn show(args: &[String]) -> anyhow::Result<()> {
    let wallet = parse_pubkey(&flag(args, "--wallet")?)?;
    let url = url(args);
    let program = program_id();
    let (registry, bump) = Pubkey::find_program_address(&[SEED, wallet.as_ref()], &program);
    println!("program {PROGRAM_ID_BASE58}");
    println!("registry {registry}");
    println!("bump {bump}");
    match account_info(&url, &registry) {
        Ok(account) => {
            println!("lamports {}", account.lamports);
            println!("owner {}", account.owner);
            match anulus_pq_registry_interface::RegistryAccount::unpack(&account.data) {
                Some(record) => {
                    println!("version {}", record.version);
                    println!("stored bump {}", record.bump);
                    println!(
                        "root {}",
                        base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            record.root
                        )
                    );
                }
                None => println!("account is not an initialized registry"),
            }
        }
        Err(_) => println!("no account"),
    }
    Ok(())
}

struct Account {
    pubkey: Pubkey,
    signer: bool,
    writable: bool,
}

struct Instruction {
    program: Pubkey,
    accounts: Vec<Account>,
    data: Vec<u8>,
}

struct ChainAccount {
    lamports: u64,
    owner: String,
    data: Vec<u8>,
}

fn transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = vec![2, 0, 0, 0];
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program: system_program(),
        accounts: vec![
            Account {
                pubkey: *from,
                signer: true,
                writable: true,
            },
            Account {
                pubkey: *to,
                signer: false,
                writable: true,
            },
        ],
        data,
    }
}

fn send(url: &str, keypair: &Keypair, instructions: &[Instruction]) -> anyhow::Result<String> {
    let blockhash = latest_blockhash(url)?;
    let message = compile_message(instructions, &blockhash);
    let signature = keypair.sign_message(&message);
    let mut raw = Vec::with_capacity(1 + 64 + message.len());
    write_compact(&mut raw, 1);
    raw.extend_from_slice(signature.as_ref());
    raw.extend_from_slice(&message);
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
    let sent = rpc(
        url,
        "sendTransaction",
        serde_json::json!([encoded, {"encoding": "base64", "preflightCommitment": "confirmed"}]),
    )?;
    let signature = sent
        .as_str()
        .context("sendTransaction did not return a signature")?
        .to_string();
    confirm(url, &signature)?;
    Ok(signature)
}

fn compile_message(instructions: &[Instruction], blockhash: &[u8; 32]) -> Vec<u8> {
    let mut accounts: Vec<Account> = Vec::new();
    for instruction in instructions {
        for account in &instruction.accounts {
            push_account(
                &mut accounts,
                account.pubkey,
                account.signer,
                account.writable,
            );
        }
        push_account(&mut accounts, instruction.program, false, false);
    }
    accounts.sort_by_key(|account| match (account.signer, account.writable) {
        (true, true) => 0,
        (true, false) => 1,
        (false, true) => 2,
        (false, false) => 3,
    });
    let required: u8 = accounts.iter().filter(|account| account.signer).count() as u8;
    let readonly_signed = accounts
        .iter()
        .filter(|account| account.signer && !account.writable)
        .count() as u8;
    let readonly_unsigned = accounts
        .iter()
        .filter(|account| !account.signer && !account.writable)
        .count() as u8;

    let mut message = Vec::new();
    message.push(required);
    message.push(readonly_signed);
    message.push(readonly_unsigned);
    write_compact(&mut message, accounts.len());
    for account in &accounts {
        message.extend_from_slice(account.pubkey.as_ref());
    }
    message.extend_from_slice(blockhash);
    write_compact(&mut message, instructions.len());
    for instruction in instructions {
        let program_index = position(&accounts, &instruction.program);
        message.push(program_index);
        write_compact(&mut message, instruction.accounts.len());
        for account in &instruction.accounts {
            message.push(position(&accounts, &account.pubkey));
        }
        write_compact(&mut message, instruction.data.len());
        message.extend_from_slice(&instruction.data);
    }
    message
}

fn push_account(accounts: &mut Vec<Account>, pubkey: Pubkey, signer: bool, writable: bool) {
    if let Some(existing) = accounts.iter_mut().find(|account| account.pubkey == pubkey) {
        existing.signer |= signer;
        existing.writable |= writable;
        return;
    }
    accounts.push(Account {
        pubkey,
        signer,
        writable,
    });
}

fn position(accounts: &[Account], pubkey: &Pubkey) -> u8 {
    accounts
        .iter()
        .position(|account| account.pubkey == *pubkey)
        .expect("account was compiled") as u8
}

fn write_compact(out: &mut Vec<u8>, length: usize) {
    let length = u16::try_from(length).expect("transaction field fits in a compact-u16");
    if length < 0x80 {
        out.push(length as u8);
    } else {
        out.push((length as u8) | 0x80);
        out.push((length >> 7) as u8);
    }
}

fn confirm(url: &str, signature: &str) -> anyhow::Result<()> {
    for _ in 0..40 {
        let status = rpc(
            url,
            "getSignatureStatuses",
            serde_json::json!([[signature], {"searchTransactionHistory": false}]),
        )?;
        let value = &status["value"][0];
        if !value.is_null() {
            if value.get("err").is_some_and(|err| !err.is_null()) {
                bail!("transaction {signature} failed: {}", value["err"]);
            }
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    bail!("transaction {signature} was not confirmed")
}

fn latest_blockhash(url: &str) -> anyhow::Result<[u8; 32]> {
    let value = rpc(
        url,
        "getLatestBlockhash",
        serde_json::json!([{"commitment": "confirmed"}]),
    )?;
    let text = value["value"]["blockhash"]
        .as_str()
        .context("missing blockhash")?;
    let bytes = bs58::decode(text)
        .into_vec()
        .context("blockhash encoding")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("blockhash must be 32 bytes"))
}

fn rent_exempt(url: &str, space: usize) -> anyhow::Result<u64> {
    let value = rpc(
        url,
        "getMinimumBalanceForRentExemption",
        serde_json::json!([space]),
    )?;
    value.as_u64().context("rent exemption was not a number")
}

fn balance(url: &str, account: &Pubkey) -> anyhow::Result<u64> {
    let value = rpc(
        url,
        "getBalance",
        serde_json::json!([account.to_string(), {"commitment": "confirmed"}]),
    )?;
    value["value"].as_u64().context("balance was not a number")
}

fn account_info(url: &str, account: &Pubkey) -> anyhow::Result<ChainAccount> {
    let value = rpc(
        url,
        "getAccountInfo",
        serde_json::json!([account.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
    )?;
    let Some(info) = value.get("value").filter(|item| !item.is_null()) else {
        bail!("account {account} does not exist");
    };
    let encoded = info["data"][0]
        .as_str()
        .context("account data was not base64")?;
    Ok(ChainAccount {
        lamports: info["lamports"].as_u64().context("lamports")?,
        owner: info["owner"].as_str().unwrap_or("").to_string(),
        data: base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded)?,
    })
}

fn rpc(url: &str, method: &str, params: serde_json::Value) -> anyhow::Result<serde_json::Value> {
    let response: serde_json::Value = ureq::post(url)
        .send_json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .context("rpc request failed")?
        .into_json()
        .context("rpc response was not json")?;
    if let Some(err) = response.get("error") {
        bail!("{method} failed: {err}");
    }
    Ok(response["result"].clone())
}

fn program_id() -> Pubkey {
    Pubkey::new_from_array(PROGRAM_ID)
}

fn system_program() -> Pubkey {
    Pubkey::new_from_array([0; 32])
}

fn parse_pubkey(text: &str) -> anyhow::Result<Pubkey> {
    let bytes = bs58::decode(text).into_vec().context("pubkey encoding")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("pubkey must be 32 bytes"))?;
    Ok(Pubkey::new_from_array(bytes))
}

fn load_wallet(path: &Path) -> anyhow::Result<(Keypair, [u8; 32])> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let bytes: Vec<u8> =
        serde_json::from_str(&text).context("keypair file must be a JSON byte array")?;
    if bytes.len() < 32 {
        bail!("keypair file is too short");
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes[..32]);
    let keypair = Keypair::try_from(bytes.as_slice()).context("keypair bytes were rejected")?;
    Ok((keypair, seed))
}

fn random_nonce() -> anyhow::Result<[u8; 16]> {
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|err| anyhow::anyhow!("random nonce: {err}"))?;
    Ok(nonce)
}

fn url(args: &[String]) -> String {
    optional(args, "--url").unwrap_or_else(|| "https://api.devnet.solana.com".to_string())
}

fn flag(args: &[String], name: &str) -> anyhow::Result<String> {
    optional(args, name).ok_or_else(|| anyhow::anyhow!("missing {name}"))
}

fn optional(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_create_message_puts_the_signer_first() {
        let wallet = Pubkey::new_from_array([1; 32]);
        let registry = Pubkey::new_from_array([2; 32]);
        let instruction = Instruction {
            program: program_id(),
            accounts: vec![
                Account {
                    pubkey: wallet,
                    signer: true,
                    writable: true,
                },
                Account {
                    pubkey: registry,
                    signer: false,
                    writable: true,
                },
                Account {
                    pubkey: system_program(),
                    signer: false,
                    writable: false,
                },
            ],
            data: vec![0, 9],
        };
        let message = compile_message(&[instruction], &[4; 32]);
        assert_eq!(&message[..4], &[1, 0, 2, 4]);
        assert_eq!(&message[4..36], wallet.as_ref());
        assert_eq!(&message[36..68], registry.as_ref());
    }

    #[test]
    fn a_transfer_uses_the_system_transfer_discriminator() {
        let from = Pubkey::new_from_array([3; 32]);
        let to = Pubkey::new_from_array([4; 32]);
        let instruction = transfer(&from, &to, 1_684_320);
        assert_eq!(&instruction.data[..4], &[2, 0, 0, 0]);
        assert_eq!(
            u64::from_le_bytes(instruction.data[4..12].try_into().unwrap()),
            1_684_320
        );
    }
}
