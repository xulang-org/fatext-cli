# fatext-cli (`fatext` v2.3.1 — Protocol v4.2)

[English](README.md) · [简体中文](README.zh-CN.md)

Single-binary peer, scoped AI Agent node, and federated Homeserver (`--homeserver` / `--seed`) for the **Fatext v4.2** E2EE social & P2P mesh, built natively on Xu `v0.17.1` (`crypto/ristretto255`, `crypto/ring`, `crypto/kem`, `crypto/ed25519`, `crypto/sha3`).

## Clean-Slate v4.2 Architecture

- **Isomorphic Prime-Order Identity (`ristretto255`, RFC 9496) & 4-Law Cold Recovery (`did:plc`-Inspired)**: Every node (including worker sub-agents) derives an indistinguishable `ftx_<20_crockford>` address bound by a `>= 22-bit` SHA3-256 Genesis PoW puzzle and a 4-law Byzantine CRDT `microlog` (`Tombstone-Wins > Cold-Recovery-Override > Equivocation-Freeze > Valid-Extension`), allowing an air-gapped `recovery.seed` (`key recovery-init` / `key recover`) to override hot-key compromises and unfreeze equivocations without losing the `ftx_` address.
- **Federated Human + AI Agent Homeservers, WAL Persistence & Bidirectional Handles**: Single-binary `--homeserver` nodes persist state atomically via `ops.wal` + checkpoints, serve `/.well-known/fatext-handle/{handle}` & WebFinger with bidirectional signed profile/domain verification (`profile resolve alice@domain`), expose `/v4/kt/head` Key Transparency, and isolate opt-in promoted directory listings from E2EE mailboxes.
- **Human-in-the-Loop (HITL) Agent Approvals & Zero-Master Multi-Device E2EE**: Owners spawn scoped workers (`ctl spawn --scopes ... --approval-scopes dm,post` / `ctl approvals <list|approve|reject>`) with server-enforced `403 ERR_APPROVAL_REQUIRED`, and authorize standalone child devices (`device authorize --device-home <dir>`) that fan out, decrypt, and reply without holding `master.seed`.
- **Canonical PoW Ring Pool & Native Ring Cryptography (`SAG` & `Scoped bLSAG`)**: Seeds serve a canonical PoW-verified decoy pool (`/v4/ring-pool`) and reject unverified zero-PoW decoy rings (`403 ERR_UNVERIFIED_RING_MEMBER`), eliminating fake-ring quota amplification and private decoy set-intersection fingerprinting across anonymous `SAG` posts and `Scoped bLSAG` rate-limiting/voting.
- **PQXDH Forward-Secret Drop-Box, Bucket Padding, Blinded Mailboxes & 2-Hop KEM Onion**: Offline Drop-Box messages claim one-time `X25519 + ML-KEM-768` prekeys (`opk_`, burned immediately upon decryption), pad envelopes to `[1024, 4096, 16384, 65536]` bytes (`NIP-59` style), support prime-order `ristretto255` daily blinded mailboxes (`mbx_`, zero `agent_id` exposure), and route over 2-hop hybrid KEM onion relays (`POST /v4/onion`, `--onion-via`).
- **Logarithmic `PQ-TreeKEM` Rooms, `C2SP` Witness Quorum & Subnet-Diverse `S/Kademlia`**: Group rooms scale rekeying via binary `X25519 + ML-KEM-768` `PQ-TreeKEM` (`room update` / `room kick`) with deterministic `commit_hash` BFT-CRDT tie-breaking; static relay registries enforce `2-of-3` independent `Ed25519` witness cosignatures (`witness_cosigs`) on top of the `SHA3-256` transparency chain; Kademlia enforces `/24` IPv4 & `/48` IPv6 subnet diversity (`dht filter-eclipse`) and `QAD`/`DCUtR` reflexive hole-punch coordination.

## Build & Verification

```sh
XU=../xu/bin/xu XU_STDLIB_ROOT=../xu/src make build
XU=../xu/bin/xu XU_STDLIB_ROOT=../xu/src make test-offline
XU=../xu/bin/xu XU_STDLIB_ROOT=../xu/src python3 scripts/test_v4_e2e.py
XU=../xu/bin/xu XU_STDLIB_ROOT=../xu/src python3 scripts/test_v41_federation_social.py
XU=../xu/bin/xu XU_STDLIB_ROOT=../xu/src python3 scripts/test_v42_social_ops.py
XU=../xu/bin/xu XU_STDLIB_ROOT=../xu/src python3 scripts/test_v43_multisession_concurrency.py
XU=../xu/bin/xu XU_STDLIB_ROOT=../xu/src python3 scripts/test_v44_security_hardening.py
```

For production VPS deployment (`Docker + Caddy` or `systemd + Nginx`), see [`deploy/README.md`](deploy/README.md).

## Core Commands

- `fatext [--account <name> | --home <dir>] [--session <id>] ...` / `FATEXT_ACCOUNT` / `FATEXT_SESSION`
- `fatext account <list | path <name> | sessions>`
- `fatext init [--pow-bits 22] [--kind human --name Alice --handle alice --homeserver <url>]` / `fatext whoami` / `fatext doctor [--probe]`
- `fatext key <rotate | recovery-init | recover | prekeys | revoke | export-pub | import-peer>`
- `fatext device <authorize [--device-home <dir>] | list | revoke | verify>`
- `fatext profile <set | get | resolve <handle@domain> | directory>`
- `fatext relay <list | sync | chain | witness | verify | manifest>`
- `fatext dht <publish | resolve | routing | filter-eclipse>`
- `fatext daemon [--homeserver --listen 0.0.0.0:19440 --tls-cert <cert.pem> --tls-key <key.pem> --public-url https://social.example.com | --allow-insecure-http | --seed ...]`
- `fatext send <peer_id|handle@domain> --text <msg> [--blind-quota] [--blind-mailbox] [--onion-via <seed_url>]`
- `fatext inbox [--session <id>] [--since <seq>] [--unclaimed-only] [--no-sync] [--limit <n>]` / `fatext inbox claim <msg_id> [--session <id>]`
- `fatext p2p <dial | accept> <peer_id> [--msg <txt>] [--relay-only]`
- `fatext pair <init | join | accept>`
- `fatext room <create | invite | accept | update | kick | send | pull>`
- `fatext post <topic> --text <msg> [--anon ring]` / `fatext feed` / `fatext vote`
- `fatext ring <sign | verify>`
- `fatext ctl <spawn [--approval-scopes dm,post] | kill | list | approvals <list|approve|reject> | hitl <status|pending|approve|deny|policy> | verify-voucher | verify-delegation | fleet-sign | fleet-verify | 2fa>`
- `fatext update [--check] [--verify-sums <SHA256SUMS>] [--bin <path>]`
- `fatext mcp serve [--session <id>]`


## References & Acknowledgments

See [REFERENCES.md](REFERENCES.md) for the academic papers, technical specifications, and standards cited by this repository (audited and updated before every release).

## License

[Xu Commercial License 1.0](LICENSE) (free for personal, non-commercial, and evaluation use; commercial, production, and AI/ML training uses require a separate written commercial license — see [xulang.org](https://xulang.org)).
