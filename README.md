# Bazinga

**Conflict-free, proof-gated state synchronization for distributed autonomous agents.**

Think of Bazinga like a shared cryptographic ledger instead of texting files back and forth. Multiple agents on separate machines (workstation, laptop, and edge relay) never fight over mutable Git branch pointers or hand-edit index manifests. Every promoted change must pass an in-process cryptographic proof gate (`OMRC01`) and Minimum Description Length (MDL) improvement check, failed attempts are preserved as signed refusal tuples, disjoint semantic declarations compose without text conflicts, and deterministic manifest files are derived from the verified tree.

## What This Unlocks Today

- **End-to-end 3-node LAN sync over UDP port `8850`:** Verified live across a DGX Spark (`aarch64`), Raspberry Pi 5 relay (`aarch64`), and Apple Silicon MacBook (`arm64` native Mach-O) in `0.096s` to `0.139s` with zero SSH tunnels and bit-identical final frontier (`a8cb6f461fee6307dd11853f376d67e59518c2448507056af976134f0d2f10f5`).
- **Proof-gated admission with Dual-Root authority (`OMZG01`):** A daily `HOT_ROOT` key grants agent capabilities, an offline `COLD_GUARDIAN` key can issue immediate revocations, and every `admit` verifies an `OMRC01` proof capsule (Ed25519 signature, zero `sorry`, full mutant kill, zero hardware faults) plus positive MDL gain in process. Failed admissions record cryptographically chained `REFUSAL_TUPLE` entries instead of silently vanishing.
- **Declaration-tree 3-way merger & derived manifests:** Merges top-level `.om` and `.lean` declarations cleanly when disjoint agents edit independent definitions, refuses overlapping semantic edits, removes the 64 KiB cap (tested past 100 KiB), and deterministically derives `lakefile.toml` from `proofs/*.lean`.
- **Reliable `OMZGU1` UDP + `OMZGW1` TCP transport + Git export:** Chunked stop-and-wait UDP (`1024`-byte payloads fitting inside `1200`-byte MTUs) with RFC1918/loopback reply filtering, prefix-chain anti-divergence enforcement, and signed `export-git` snapshots with clean `git fsck`.
- **Standalone formal safety proofs (`Lean 4.36.0`):** `26` machine-checked declarations (`20` core theorems + `6` broken-model negative controls refuted `neg_ctrl_01`..`neg_ctrl_06`, `0 sorry`, `0 native_decide`, `axioms: [propext, Classical.choice, Quot.sound]`) in [proofs/BazingaProtocolLaw.lean](proofs/BazingaProtocolLaw.lean).

## Verify It Yourself Today

Every claim in this repository is checked by self-contained code and fixtures. There are no trackers, no logins, no paywalls, and no telemetry.

1. Build `bin/zinga` (Linux `aarch64`, Linux `x86_64`, or Apple Silicon `arm64` Mach-O) using a pinned `omc` compiler:

```sh
sh build.sh
```

2. Run the full 83-case local verification gate (keygen, Dual-Root genesis and cold-guardian revocation, `OMRC01` and MDL admission plus signed refusals, 1-bit tamper checks, `.om` and `.lean` T2 merges, `derive-lakefile`, TCP and UDP sync with raw wire tamper injection, `export-git`, `omega-inspector`, and Lean 4.36.0):

```sh
bash tests/gate.sh
```

3. Verify the standalone Lean 4 proof and check the evidence manifests:

```sh
lean -DwarningAsError=true proofs/BazingaProtocolLaw.lean
sha256sum -c docs/evidence/SHA256SUMS.txt
```

## Verified Results & Receipts

| Check / Target | Scope | Outcome | Evidence |
|---|---|---|---|
| Spark `aarch64` local gate | 11 `.om` modules, `83` checks (with `omega-inspector` + Lean 4) | `pass=83 fail=0` | [docs/evidence/bazinga_gate_spark.txt](docs/evidence/bazinga_gate_spark.txt) |
| Linux `x86_64` (`qemu-x86_64`) gate | Full suite cross-compiled via `target x86linux` | `pass=83 fail=0` | [docs/evidence/bazinga_gate_x86_qemu.txt](docs/evidence/bazinga_gate_x86_qemu.txt) |
| Lean 4.36.0 formal proof | `20` theorems + `6` broken-model negative controls refuted (`axioms: [propext, Classical.choice, Quot.sound]`, `0 sorry`, `0 native_decide`, `-DwarningAsError=true`) | `exit 0` (`26/26`, `0 sorry`) | [docs/evidence/bazinga_lean_spark.txt](docs/evidence/bazinga_lean_spark.txt) |
| Live 3-node LAN mesh | Spark <-> Pi 5 `:8850/udp` <-> MacBook (`records=6`, tamper `0xfe`) | Bit-identical frontier (`0.096s - 0.139s`) | [docs/evidence/live_3node_lan_receipt.txt](docs/evidence/live_3node_lan_receipt.txt) |

## What Is NOT Built Yet

- **Automatic conflict rebasing beyond prefix extension:** When two disconnected stores both admit records independently at the same segment length (`diverged frontier`), Bazinga fails closed (`rc=52`) rather than guessing a rebase; automatic multi-writer epoch reconciliation via T2 merge is not wired into `sync` or `sync-udp` yet.
- **Public WAN UDP transport:** `serve-udp` restricts reply addresses to RFC1918 (`10.0.0.0/8`, `192.168.0.0/16`) and `127.0.0.0/8` to block reflection attacks; WAN sync currently uses `serve` / `sync` over TCP or authenticated tunnels.
- **Native Windows PE target:** Builds and tests cover Linux `aarch64`, Linux `x86_64`, and macOS `arm64`; Windows is not supported.

## Publication & Repositories

- **Live Zenodo Preprint (Paper #587):** [`10.5281/zenodo.25127322`](https://zenodo.org/records/25127322) (Concept DOI `10.5281/zenodo.25127321`, `OMSC01 x0=0xc5586ba56a08d525`, 4-target bit-exact `672`-byte `.omp` capsule `SHA-256 81ff7a8a3b21d237155685f64f3d2ceb6c3656f8da9cea519b5d939d577b2409` across Spark `aarch64`, Pi 5 `aarch64`, Apple Silicon `a64macos`, and `qemu-x86_64` `x86linux`).
- **Canonical Interplane Git:** [interplane.io/drakestapleton/bazinga.git/info/refs](https://interplane.io/drakestapleton/bazinga.git/info/refs) (`HTTP 200`; clone with `git -c http.version=HTTP/1.1 clone` against host `interplane.io` path `/drakestapleton/bazinga.git`).
- **GitHub Mirror:** [drakestapleton/bazinga](https://github.com/drakestapleton/bazinga) (`HTTP 200`; local `x86_64` 83-case gate verified under `qemu-x86_64`).
- **Forge HTML Status:** Interplane dumb-HTTP bare Git mirror is live (`HTTP 200`); Interplane Forge HTML page provisioning (`ipl init`) awaits MacBook owner-key execution.
- **License:** [Apache-2.0 WITH LLVM-exception](LICENSE) and [NOTICE](NOTICE) (preserving the 9 reserved project marks; zero `TM` claims on descriptive terms).
