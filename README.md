# Anulus PQ key registry

One Solana account per wallet. The account holds a 32-byte SHA-256 commitment to a post-quantum key set derived from that wallet's ed25519 seed, plus the lock that authorizes replacing or closing it.

This is the registry for [anulus.network](https://anulus.network). It is a separate program from the Anulus browser.

Program id: `JCbDXKgtJYoWHRnojLrE5Qkg76yZRyyQ78forRdeaa74`

The account layout, domain tags, and root formula follow Solana's [PQ key registry protocol v1](https://github.com/solana-program/pq-key-registry/blob/main/docs/PROTOCOL.md). A root produced here is the same 32 bytes a later native registry can store for the same wallet, key set, and public keys.

## Account

The account is a program-derived address with seeds `["registry", wallet]`. It is 114 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version (`1`) |
| 1 | 1 | bump |
| 2 | 32 | wallet |
| 34 | 32 | root |
| 66 | 16 | lock nonce |
| 82 | 32 | lock |

At the current rent rate that is `(128 + 114) × 6960 = 1,684,320` lamports, about 0.0017 SOL. `Close` returns the whole balance.

## Instructions

Every instruction is signed by the wallet.

| Byte | Name | Effect |
| --- | --- | --- |
| 0 | Create | Allocate the account, assign it to this program, and store the root and lock. The client funds the rent in the same transaction. |
| 1 | Update | Replace the root and rotate the lock. The instruction carries the current lock's preimage. |
| 2 | Close | Delete the account and send its lamports to a destination account. This also requires the preimage. |

A root of all zeros is rejected. An update or close with the wrong preimage is rejected. The program does not see the post-quantum keys and does not verify post-quantum signatures. The wallet's ed25519 signature still authorizes the transaction; the lock stops someone who only has a forged signature from rotating the commitment.

## Keys

The default key set is one key from each family:

| Scheme | Id | Public key | Seed |
| --- | --- | --- | --- |
| ML-DSA-44 | `0x0101` | 1312 bytes | 32 bytes |
| FN-DSA-512 | `0x0201` | 897 bytes | 48 bytes |
| SLH-DSA-SHA2-128s | `0x0301` | 32 bytes | 48 bytes |

The seeds come from HKDF-SHA256 over the first 32 bytes of the Solana keypair. Before a root is registered, the client signs and verifies the message `pq-key-registry/v1/self-check` with each key.

ML-DSA-44 and SLH-DSA-SHA2-128s use the RustCrypto FIPS key generators. FN-DSA-512 uses `fn-dsa` 0.4, whose key generation is the ntrugen implementation. Those public keys pass the self-check in this repository. A future client that follows the NIST Falcon byte stream may produce a different FN-DSA public key from the same seed. The key file records the public keys this root commits to, and rebuilding the root from those bytes yields the same commitment.

## Build

Rust 1.89 or newer, and the Solana CLI (`cargo-build-sbf` from the 3.1 tools).

```
cargo test -p anulus-pq-registry-interface -p anulus-pq-registry-keygen -p anulus-pq-registry-program
cargo-build-sbf --manifest-path program/Cargo.toml
```

The SBF artifact is `target/deploy/anulus_pq_registry.so`.

## Command line

The tool reads a Solana keypair JSON file. It writes a key file that contains public keys and the root. It does not write the seed, the secret keys, or the update preimage.

```
cargo run -p anulus-pq-registry-cli -- keygen --keypair wallet.json --out keys.json
cargo run -p anulus-pq-registry-cli -- create --keypair wallet.json --url https://api.devnet.solana.com
cargo run -p anulus-pq-registry-cli -- replace --keypair wallet.json --url https://api.devnet.solana.com
cargo run -p anulus-pq-registry-cli -- close --keypair wallet.json --url https://api.devnet.solana.com
cargo run -p anulus-pq-registry-cli -- show --wallet <PUBKEY> --url https://api.devnet.solana.com
```

The default cluster is devnet. `create` transfers the rent and then calls the program. `replace` derives the same default key set again and rotates the lock. `close` refunds the rent to the wallet, or to `--destination`.

## Deploy

The program keypair stays on the machine that deploys it. It is not part of this repository.

```
solana program deploy target/deploy/anulus_pq_registry.so --program-id keys/anulus-pq-registry-keypair.json
```

This program has not been audited.
