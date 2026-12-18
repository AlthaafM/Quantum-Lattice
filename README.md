# Quantum-Lattice (QL)

A Layer 1 blockchain signed entirely with *ML-DSA-65* — the finalized NIST post-quantum standard (FIPS 204) — built to resist both classical and quantum attacks, including "harvest now, decrypt later" threats that already apply to ECDSA-based chains like Bitcoin and Ethereum today.

Built by [Futuristic AI](https://futuristicai.co.za), Durban, South Africa.

- 🌐 *Live Explorer:* https://quantum-lattice.futuristicai.co.za
- 👛 *Wallet:* https://qlwallet.futuristicai.co.za

## What's Here

- src/ — the node itself: consensus, P2P gossip and catch-up sync, proof-of-work mining endpoint, difficulty retargeting, RocksDB-backed ledger
- ql-miner/ — the mining client, deliberately kept as its own separate, minimal project (no RocksDB, no C toolchain needed) — see below
- ql-wallet-wasm/ — the WebAssembly signing core used by the browser wallet (pure Rust — no C toolchain required to build)
- wallet.html, public_explorer.html, admin_dashboard.html — the front-end pages served directly by the node

## Key Design Points

- *Post-quantum from genesis* — every signature, including mining rewards and vault transfers, uses ML-DSA-65. No legacy ECDSA anywhere in the signing path.
- *Non-custodial wallet* — keys are generated and signed entirely client-side (WASM in the browser); the node never sees a private key. Recovery via an encrypted keystore file or a 24-word BIP39 seed phrase.
- *Encrypted vaults at rest* — treasury keys are password-protected (AES-256-GCM + PBKDF2), unlocked once into memory at node startup, never re-read from disk in plaintext.
- *Real difficulty retargeting* — per-block adjustment toward a 5-minute target using fixed-point difficulty (Fork 2, active from block 35,600). Before that block, the original 10-block retarget applies.
- *Miners are paid directly to any wallet address you already control* — no separate mining account to manage or migrate funds out of later.
- *Continuous peer sync* — nodes automatically re-check their peers for missed blocks on an ongoing basis, not just once at startup, so a node stays current on its own even after a brief network interruption.
- *Live peer visibility* — the admin dashboard shows real, direct evidence of which peers have actually contacted a node, independent of its own configured peer list.
- *Optional email verification* (OTP) for the wallet directory layer, with rate limiting on every endpoint that sends email or accepts public input.
- *A public "Security & Transparency" page*, with real, independently reproducible cryptographic test vectors — see the live explorer.

## Consensus upgrade: Fork 2 (activates at block 35,600)

Fork 2 replaces the old difficulty rule, which only retargeted every 10 blocks
and rounded to a whole bit, with a fine-grained per-block rule.

- Difficulty is a fixed-point number (1 bit = 65,536) checked as hash < target.
- It adjusts after every block: next = previous + (300s - block gap) / 3600s.
  There is no boundary block and no dead zone.
- Block timestamps must be above the median of the previous 11 blocks and no
  more than 15 minutes ahead of a node's clock.
- Emergency easing after a stalled chain still applies for the one block it eases.
- Integer math only, so every platform agrees.

Upgrading: every node must run this build before block 35,600, or it will split
from the chain at that block. Miners need no update: the mining template still
sends difficulty_bits (rounded up). Updated miners and the pool also read
difficulty_fp for exact mining.

## Consensus upgrade: Easing 2 (activates at block 37,000)

Mining hashrate on QL arrives in bursts, and the old rule only began easing
difficulty after a full hour without a block. Easing 2 starts earlier and is
smooth.

- If the previous block is more than 10 minutes old, the difficulty the next
  block must meet falls by 1 bit for every 3 minutes beyond that (fixed-point,
  so it moves continuously), down to the same floor and 20-bit cap as before.
- The eased value applies only to that one block. It is not written into the
  stored baseline, and the normal per-block controller is unchanged.
- Average block time stays at about 5 minutes. Only the long tail of stalls
  is shortened.
- Below block 37,000 the old rule is used unchanged.
- Integer math only, so every platform agrees.

Upgrading: every node must run this build before block 37,000, or it will
split from the chain at that block. Wallets, miners and the pool need no
update: the mining template already carries the eased difficulty
(difficulty_bits, difficulty_fp).

## Building

Requires a standard Rust toolchain (rustup.rs).

bash
cargo build --release


RocksDB is compiled from source as part of the build — on Linux this typically works with no extra setup; on Windows, MSVC Build Tools (Desktop development with C++) are required.

## Mining

The mining client lives in ql-miner/, entirely separate from the node's own dependencies:

bash
cd ql-miner
cargo build --release
./target/release/miner NODE_ADDRESS:PORT YOUR_WALLET_ADDRESS_HEX


It connects over plain HTTP to a local address (127.0.0.1, a bare LAN IP, or localhost) for local testing, and over real HTTPS (via rustls, a pure-Rust TLS stack — no OpenSSL, no C toolchain needed) to any real public domain, connecting on port 443 regardless of what port is typed alongside it.

## Running

bash
cargo run --release --bin quantum-lattice_core -- node1


On first run, you'll be prompted to set passwords for the two vault keys (Master Vault A and Operational Vault B), which are generated and encrypted automatically.

## Running Your Own Full Node

A brand-new node generates its own genesis block independently — which means it won't automatically match an existing network's chain history. To join as a real peer:

1. Get a chain snapshot from an existing node operator to start from
2. Place its contents in a folder named ql_db_node1 in the project directory
3. Start the node with a known peer, so it stays in sync going forward:

bash
QL_EXTRA_PEERS=peer_address:port cargo run --release --bin quantum-lattice_core -- node1


From there, the node checks its peers for any missed blocks continuously, not just at startup, so it stays current automatically.

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).

## Security

This codebase has gone through careful, methodical internal review — consensus and transaction validation, cryptographic signing, vault encryption, network input handling, and abuse protection — with issues found and fixed before release. See the live explorer's Security & Transparency tab for details and reproducible test vectors.

