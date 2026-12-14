# Bazinga

**Conflict-free, proof-gated state synchronization for distributed autonomous agents.**

Think of Bazinga like a shared cryptographic ledger instead of texting files back and forth. Multiple agents on separate machines (workstation, laptop, and edge relay) never fight over mutable Git branch pointers or hand-edit proof manifests. Every promoted change must pass an in-process cryptographic proof gate (`OMRC01`) and Minimum Description Length (MDL) improvement check, failed attempts are preserved as signed refusal tuples, disjoint semantic declarations compose without text conflicts, and formal safety proofs are verified natively by a standalone zero-axiom Pure-OM-2 Evidentia `OMEV02` kernel with zero Lean or external solver dependencies.

## What This Unlocks Today

- **Native zero-axiom formal verification (`OMEV02`, zero Lean runtime):** All `44` original Bazinga protocol laws (`32` positive + `12` broken-model negative controls `neg_ctrl_01`..`neg_ctrl_12`), `33` Omega Artisan contract laws (`17` positive headline laws, `12` exported Artisan lemmas, and `4` broken-model negative controls `neg_ctrl_13`..`neg_ctrl_16`), and `10` Milestone 4 Collider-in-Zinga laws (`5` primary positive laws, `3` supporting lemmas, and `2` broken-model negative controls `neg_ctrl_17`..`neg_ctrl_18`) are proven from an empty environment with `axiom_mask=0` (`declared_axioms=NONE`) in [proofs/BazingaProtocolLaw.evp](proofs/BazingaProtocolLaw.evp) (`566` declarations compiled to [proofs/BazingaProtocolLaw.omev2](proofs/BazingaProtocolLaw.omev2)) and checked by a standalone, network-free `evidentia_kernel_v2` binary (`commit 61ed15d6327b`, pinned root `96c164bcd4b203dbe26802ccf1bf5bd68b1511e913b22150fbb74a7edcbed989`) with `external_solvers_exec=0`.
- **Native Collider-in-Zinga (`collide-seal`, `verify-capsule`, `package-zenodo`) + token-free outer publish boundary:** Core `bin/zinga` seals a verified store frontier, standalone zero-axiom `OMEV02` proof slab, and `proofs/evid.manifest` through a 10-stage Goldilocks `GF(2^64 - 2^32 + 1)` chain into an exact `672`-byte `OMSC01` `.omp` capsule (`collide-seal`), verifies capsules with exact `x0` and tamper refusal (`verify-capsule`, wire-compatible with `omega-inspector verify-capsule`), and builds deterministic self-verified Zenodo archival bundles (`package-zenodo`) while staying 100% token-free and zero-WAN-HTTPS. Optional upload lives strictly outside `bin/zinga` in [tools/zinga-publish-zenodo.sh](tools/zinga-publish-zenodo.sh) (`--dry-run` / `--live`), which re-verifies `bundle.sha256`, `bin/zinga verify-capsule`, `omega-inspector verify-capsule`, and `zenodo.metadata.json` before touching the network and fails closed (`rc=78`) when `ZENODO_TOKEN` is unset.
- **Proof-gated admission with Dual-Root authority (`OMZG01` + `OMZA01` + `OMQT01` + `OMIN01`):** A daily `HOT_ROOT` key grants agent capabilities, an offline `COLD_GUARDIAN` key can issue immediate revocations or emergency policy freezes, and every `admit` / `admit-atom` verifies Ed25519 signatures, `OMRC01` proof capsules, `OMIN01` budgets, and positive MDL gain in process. Failed admissions record cryptographically chained `REFUSAL_TUPLE` entries instead of silently vanishing.
- **Declaration-tree 3-way merger & derived `evid.manifest`:** Merges top-level `.om` and `.evp` declarations cleanly when disjoint agents edit independent definitions, refuses overlapping semantic edits (`rc=10`), refuses forbidden `axiom` / `postulate` keywords at the parser boundary (`rc=21`), removes the 64 KiB cap (tested past 100 KiB on both `.om` and `.evp`), deterministically derives and verifies `proofs/evid.manifest` (`derive-evp-manifest`), and fails closed on retired `derive-lakefile` (`rc=64`).
- **Reliable `OMZGU1` UDP + `OMZGW1` TCP transport, `OMZB01` breadcrumbs, and Git export:** Chunked stop-and-wait UDP (`1024`-byte payloads fitting inside `1200`-byte MTUs) with RFC1918/loopback reply filtering, prefix-chain anti-divergence enforcement, Ed25519-signed `OMZB01` breadcrumb sync, and signed `export-git` snapshots emitting `proofs/evid.manifest` with clean `git fsck`.
- **Verified 3-node LAN mesh baseline:** Prior live LAN receipt verified DGX Spark (`aarch64`), Raspberry Pi 5 relay (`aarch64`), and Apple Silicon MacBook (`arm64` native Mach-O) over UDP port `8850` in `0.096s` to `0.139s` with bit-identical frontier (`a8cb6f461fee6307dd11853f376d67e59518c2448507056af976134f0d2f10f5`).

## Verify It Yourself Today

Every claim in this repository is checked by self-contained code and fixtures. There are no trackers, no logins, no paywalls, and no telemetry.

1. Build `bin/zinga` (Linux `aarch64`), `bin/zinga-x86_64` (Linux `x86_64`), and `bin/zinga-macos` (Apple Silicon `arm64` Mach-O) using a pinned `omc` compiler:

```sh
sh build.sh
```

2. Run the full 268-case local verification gate (14-module `omega-inspector --strict`, Dual-Root genesis and cold-guardian revocation, `OMRC01` / `OMIN01` / `OMQT01` / `OMZA01` / `OMZB01` positive and negative controls, `.om` and `.evp` T2 merges including >100 KiB and `axiom`/`postulate` refusal, `derive-evp-manifest` + tamper refusal, retired `derive-lakefile` refusal, TCP/UDP sync with wire tamper injection, `export-git`, standalone `OMEV02` `verify-proofs` + adversarial negative controls, 87/87 correspondence manifest audit, clean-room `PATH` check with `external_solvers_exec=0`, `collide-seal` / `verify-capsule` / `omega-inspector verify-capsule` cross-arch bit-exact 672-byte `OMSC01` parity, `package-zenodo`, and opt-in `tools/zinga-publish-zenodo.sh --dry-run` + fail-closed `--live` without `ZENODO_TOKEN`):

```sh
bash tests/gate.sh
```

3. Verify the standalone `OMEV02` proof slab, canonical `proofs/evid.manifest`, and evidence checksums from repo root:

```sh
./bin/zinga verify-proofs ~/.local/bin/evidentia_kernel_v2 proofs/BazingaProtocolLaw.omev2 96c164bcd4b203dbe26802ccf1bf5bd68b1511e913b22150fbb74a7edcbed989
./bin/zinga derive-evp-manifest bazinga proofs --check proofs/evid.manifest
sha256sum -c docs/evidence/SHA256SUMS.txt
```

4. Seal a 672-byte `OMSC01` capsule, verify it with both `bin/zinga` and `omega-inspector`, package a deterministic Zenodo bundle, and run an offline publish dry-run (no network calls):

```sh
./bin/zinga collide-seal <store_dir> ~/.local/bin/evidentia_kernel_v2 proofs/BazingaProtocolLaw.omev2 96c164bcd4b203dbe26802ccf1bf5bd68b1511e913b22150fbb74a7edcbed989 proofs/evid.manifest /tmp/capsule.omp
./bin/zinga verify-capsule /tmp/capsule.omp
~/.local/bin/omega-inspector verify-capsule /tmp/capsule.omp
./bin/zinga package-zenodo <store_dir> /tmp/capsule.omp proofs/evid.manifest /tmp/zenodo_bundle "Bazinga Archival Bundle" "M. Drake Stapleton"
./tools/zinga-publish-zenodo.sh --dry-run /tmp/zenodo_bundle
```

## Status Separation (Implemented / Verified / Admitted / Hardware-Qualified)

| Stage | Scope | Current Status | Evidence |
|---|---|---|---|
| **Implemented** | Pure Seeded OM-2 `zinga` (`14` modules under `om/zinga/*.om` including `zinga_collider.om`), native `.evp` T2 merge, `derive-evp-manifest`, retired fail-closed `derive-lakefile`, standalone `verify-proofs`, `export-git`, `collide-seal`, `verify-capsule`, `package-zenodo`, separate opt-in [tools/zinga-publish-zenodo.sh](tools/zinga-publish-zenodo.sh), and `87` mapped `OMEV02` theorems (`44` Bazinga + `33` Artisan + `10` Collider) + `3` adversarial `.evp` fixtures | Complete (`14/14` `omega-inspector scan --strict` `CLEAN`, zero C/gcc/Python, zero Lean files, `0` token/API strings in `bin/zinga`) | [proofs/correspondence_manifest.tsv](proofs/correspondence_manifest.tsv), [proofs/evid.manifest](proofs/evid.manifest), [tools/zinga-publish-zenodo.sh](tools/zinga-publish-zenodo.sh) |
| **Verified** | Full 268-case local gate on native Spark `aarch64` and `qemu-x86_64`, cross-arch bit-exact 672-byte `OMSC01` capsule & 4-file Zenodo bundle parity, `omega-inspector verify-capsule` parity, `--dry-run` + fail-closed `--live` (`rc=78`), clean-room `external_solvers_exec=0`, and adversarial fail-closed negative controls | `PASS` on Linux `aarch64` (`pass=268 fail=0`) and `qemu-x86_64` (`pass=268 fail=0`); macOS `arm64` host execution of Milestone 4 gate is `NOT_RUN` (cross-compiled Mach-O built cleanly via `@ng a64 macho`); live Zenodo upload (`--live` with `ZENODO_TOKEN`) is `NOT_RUN` | [docs/evidence/bazinga_gate_spark.txt](docs/evidence/bazinga_gate_spark.txt), [docs/evidence/bazinga_gate_x86_qemu.txt](docs/evidence/bazinga_gate_x86_qemu.txt), [docs/evidence/bazinga_m4_collider_parity.txt](docs/evidence/bazinga_m4_collider_parity.txt), [docs/evidence/lean_to_evidentia_cutover_parity.txt](docs/evidence/lean_to_evidentia_cutover_parity.txt) |
| **Admitted** | Empty-environment `OMEV02` slab (`566` decls, `axiom_mask=0`, `declared_axioms=NONE`) pinned to trusted Merkle root `96c164bcd4b203dbe26802ccf1bf5bd68b1511e913b22150fbb74a7edcbed989` and `proofs/evid.manifest` (`body_sha256=8586fa1fec28562f9acac58ab4611e2ae1f057364a91bde45ed37436199feaf7`) | Admitted via standalone `evidentia_kernel_v2 --no-axioms --require-root` (`rc=0`); counterfeit Nat (`rc=75`), forbidden axiom (`rc=85`), wrong proposition (`rc=76`), 1-byte slab tamper (`rc=74`), wrong root (`rc=74`), and `18` broken-model negative controls (`neg_ctrl_01`..`neg_ctrl_18`) all verified | [proofs/BazingaProtocolLaw.omev2](proofs/BazingaProtocolLaw.omev2), [docs/evidence/bazinga_m4_collider_parity.txt](docs/evidence/bazinga_m4_collider_parity.txt) |
| **Hardware-Qualified** | Live physical 3-node LAN mesh (DGX Spark <-> Pi 5 `:8850/udp` <-> Apple Silicon MacBook) | Prior `OMZG01` / `OMZA01` / `OMQT01` LAN mesh receipts verified on physical hardware (`0.096s - 0.139s`); Milestone 4 MacBook/Pi 5 live host run and live Zenodo upload are `NOT_RUN` (CPU-only local Spark + QEMU qualification in Milestone 4) | [docs/evidence/live_3node_lan_receipt.txt](docs/evidence/live_3node_lan_receipt.txt), [docs/evidence/droid_net_lattice_receipt.txt](docs/evidence/droid_net_lattice_receipt.txt) |

## Verified Results & Receipts

| Check / Target | Scope | Outcome | Evidence |
|---|---|---|---|
| Spark `aarch64` local gate | `14` `.om` modules, `268` checks (`omega-inspector`, native `OMEV02` `verify-proofs`, `87/87` manifest, adversarial controls, clean-room `external_solvers_exec=0`, `.evp` T2 merge, `derive-evp-manifest`, `OMZB01`, `OMZA01`, `OMQT01`, `OMIN01`, `OMSC01` `collide-seal` / `verify-capsule`, `package-zenodo`, outer publish `--dry-run` + fail-closed `--live`) | `pass=268 fail=0` | [docs/evidence/bazinga_gate_spark.txt](docs/evidence/bazinga_gate_spark.txt) |
| Linux `x86_64` (`qemu-x86_64`) gate | Full 268-case suite cross-compiled via `target x86linux` | `pass=268 fail=0` (bit-exact gate parity) | [docs/evidence/bazinga_gate_x86_qemu.txt](docs/evidence/bazinga_gate_x86_qemu.txt) |
| M4 Collider parity & inspector receipt | `14/14` `omega-inspector scan --strict` `CLEAN`, `566`-decl `OMEV02` root `96c164bc...`, `87/87` manifest, bit-exact 672-byte `OMSC01` capsule (`x0=0x1afcec202763feae`) & 4-file Zenodo bundle parity across `aarch64` and `qemu-x86_64`, `omega-inspector verify-capsule` `PASS`, `0` token/API strings in `bin/zinga` | `PASS` (live Zenodo upload `NOT_RUN`) | [docs/evidence/bazinga_m4_collider_parity.txt](docs/evidence/bazinga_m4_collider_parity.txt) |
| macOS `arm64` Mach-O binary | Cross-compiled `bin/zinga-macos` via `@ng a64 macho` | Build verified; Milestone 4 macOS host execution `NOT_RUN` | `bin/BUILD.sha256` |
| Cross-engine cutover parity receipt | Pre-excision Lean 4.36.0 (`44/44`, `0 sorry`, `0 native_decide`, `axioms: [propext, Classical.choice, Quot.sound]`, `12` broken-model negative controls) vs standalone Evidentia `61ed15d6327b` (`77/77` manifest digests at M1 cutover, `axiom_mask=0`, `declared_axioms=NONE`, `16` broken-model negative controls + `5` adversarial controls) | `exit 0` parity; Lean excised | [docs/evidence/lean_to_evidentia_cutover_parity.txt](docs/evidence/lean_to_evidentia_cutover_parity.txt) |
| `OMZB01` breadcrumb milestone receipt | Ed25519-signed single-packet breadcrumb sync + hook adapters | `PASS` (`aarch64` + `qemu-x86_64`) | [docs/evidence/bazinga_omzb01_m1_receipt.md](docs/evidence/bazinga_omzb01_m1_receipt.md) |
| Live 3-node LAN mesh (baseline) | Spark <-> Pi 5 `:8850/udp` <-> MacBook (`records=6`, tamper `0xfe`) | Bit-identical frontier (`0.096s - 0.139s`) | [docs/evidence/live_3node_lan_receipt.txt](docs/evidence/live_3node_lan_receipt.txt) |

## What Is NOT Built Yet

- **Automatic conflict rebasing beyond prefix extension:** When two disconnected stores both admit records independently at the same segment length (`diverged frontier`), Bazinga fails closed (`rc=52`) rather than guessing a rebase; automatic multi-writer epoch reconciliation via T2 merge is not wired into `sync` or `sync-udp` yet.
- **Public WAN UDP transport:** `serve-udp` restricts reply addresses to RFC1918 (`10.0.0.0/8`, `192.168.0.0/16`) and `127.0.0.0/8` to block reflection attacks; WAN sync currently uses `serve` / `sync` over TCP or authenticated tunnels.
- **Native Windows PE target:** Builds and tests cover Linux `aarch64`, Linux `x86_64`, and macOS `arm64`; Windows is not supported.

## Publication & Repositories

- **Live Zenodo Preprint (Paper #587):** [`10.5281/zenodo.25127322`](https://zenodo.org/records/25127322) (Concept DOI `10.5281/zenodo.25127321`, `OMSC01 x0=0xc5586ba56a08d525`, 4-target bit-exact `672`-byte `.omp` capsule `SHA-256 81ff7a8a3b21d237155685f64f3d2ceb6c3656f8da9cea519b5d939d577b2409` across Spark `aarch64`, Pi 5 `aarch64`, Apple Silicon `a64macos`, and `qemu-x86_64` `x86linux`).
- **Canonical Interplane Git:** [interplane.io/drakestapleton/bazinga.git/info/refs](https://interplane.io/drakestapleton/bazinga.git/info/refs) (`HTTP 200`; clone with `git -c http.version=HTTP/1.1 clone` against host `interplane.io` path `/drakestapleton/bazinga.git`).
- **GitHub Mirror:** [drakestapleton/bazinga](https://github.com/drakestapleton/bazinga) (`HTTP 200`; local `x86_64` 268-case gate verified under `qemu-x86_64`).
- **Forge HTML Status:** Interplane dumb-HTTP bare Git mirror is live (`HTTP 200`); Interplane Forge HTML page provisioning (`ipl init`) awaits MacBook owner-key execution.
- **License:** [Apache-2.0 WITH LLVM-exception](LICENSE) and [NOTICE](NOTICE) (preserving the 9 reserved project marks; zero `TM` claims on descriptive terms).
