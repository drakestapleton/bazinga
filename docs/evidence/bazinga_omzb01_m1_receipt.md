# Bazinga OMZB01 Signed Breadcrumb Frontier Receipt (Milestone 1)

## Summary

This milestone adds a pure seeded OM-2 signed breadcrumb capsule (`OMZB01`, 144-byte Ed25519-signed header plus up to 944 bytes of compact UTF-8 payload, fitting in one UDP datagram up to 1,088 bytes) into `bazinga` (`zinga`). It unlocks cryptographically authenticated, single-packet breadcrumb sync and offline hook resilience across Linux AArch64, Linux x86_64, and Apple Silicon arm64 Mach-O with zero C, zero Python, and zero formal proofs in the breadcrumb lane.

- Date: 2026-12-13
- Repository: `bazinga` (base HEAD `495a3e5`)
- License check: `LICENSE` SHA-256 `c4cdd93ac70fe25b664c71dff5380032ad3d6b0b4474c43ad4d0edf7c7881fb2` (`Apache-2.0 WITH LLVM-exception`)
- Formal proof policy: `proofs/BazingaProtocolLaw.lean` untouched and re-verified inside `tests/gate.sh` (`PASS lean4-bazinga-protocol-law`; sorry_count: 0; native_decide_count: 0; axioms: [propext, Classical.choice, Quot.sound]; broken-model negative controls: 6 controls neg_ctrl_01..neg_ctrl_06 refuted per `docs/evidence/bazinga_lean_spark.txt`); zero formal proofs added to the `OMZB01` breadcrumb lane.

## Scope Implemented

- Dual-OS `zp_*` primitives in `om/zinga/zinga_plat_linux.om` and `om/zinga/zinga_plat_macos.om`:
  `zp_getenv`, `zp_exists_p2`, `zp_seek`, `zp_getpid`, `zp_getppid`, and `zp_probe_loopback` (`zp_fn` raised from 40 to 64 on macOS; `getenv|access|lseek|getpid|getppid|fcntl|getpeername` added at indices 36..42).
- `OMZB01` module `om/zinga/zinga_crumb.om` and shared declarations in `om/zinga/zinga_defs.om`:
  streaming FNV-1a 64-bit hashing via `zp_read_wchunk` (zero 64 KiB cap), SHA-256 integrity over `bytes[0..48) || payload`, Ed25519 signing and verification over `"OMZB01-SIG-V1" || bytes[0..80)` using `om/crypto/ed25519.om` and `om/crypto/ed_sign.om`, and atomic writes via `zp_rename_p2_p3`.
- CLI subcommands under `zinga crumb`:
  `init`, `emit`, `verify`, `pulse` (`--raw`, `--claude-hook`, `--codex-hook`, `--agy-hook` with Turn 2 0-byte dedupe, `--pull-udp <ip> <port>` with 150 ms offline fallback), `audit`, `stamp`, `probe-port`, `sync-cortex`, `push-udp`, `pull-udp`, `push-tcp`, `pull-tcp`.
- Wire protocol ops in `om/zinga/zinga_udp.om` (`OMZGU1`) and `om/zinga/zinga_net.om` (`OMZGW1`):
  `op=10` (`GET_CRUMB` -> `138` or `255`) and `op=11` (`PUSH_CRUMB` -> `139` on valid Ed25519 + monotonic `epoch_seq >= local`, or `254` fail-closed on tamper, wrong key, or stale replay), preserving `zg_u_lan_ok` RFC1918/loopback guard and keeping ops `1..9` untouched.

## Build Verification (All 3 Targets)

Commands:

```sh
timeout 120s sh build.sh
timeout 120s sh build.sh --target x86linux
```

Artifacts (`bin/BUILD.sha256`):

| Target Binary | Format | Size | SHA-256 |
|---|---|---:|---|
| `bin/zinga` | ELF 64-bit ARM aarch64 static | 330K | `6296a6d12e8b3658e4a871d0af63656858cce44b461da8d5545ae3408ed14596` |
| `bin/zinga-macos` | Mach-O 64-bit arm64 (`@ng a64 macho`) | 337K | `1c0520f6b726115efcc2048805c70215eb9cf681df290fe7574efbf021ddbe63` |
| `bin/zinga-x86_64` | ELF 64-bit x86-64 static | 2.2M | `7dc669b570e43adc37d2b8466642ba6844b7edcd610796e12955dcaed07dc323` |

## Static Audit (`omega-inspector scan --strict --json`)

All 13 modules in `om/zinga/*.om` returned `rc=0`, `verdict="CLEAN"`, `reg_over=0`, `param_over6=0`, `decl_after_fn=0`, `nested_new=0`, `unbounded_while=0`, `zeon_retry_trap=0`:

- `om/zinga/zinga_crumb.om`: `functions=127`, `max_regs=13`, `reg_over=0`, `eager_bounds=0`, `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_defs.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_derive.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_export.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_io.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_lattice.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_main.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_merge.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_net.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_plat_linux.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_plat_macos.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_store.om`: `verdict="CLEAN"`, `rc=0`
- `om/zinga/zinga_udp.om`: `verdict="CLEAN"`, `rc=0`

## End-to-End Verification Gates (`tests/gate.sh`)

Commands:

```sh
timeout 120s bash tests/gate.sh
timeout 120s env Z=./bin/zinga-x86_64 RUNNER=qemu-x86_64 bash tests/gate.sh
```

Results:

| Architecture | Runner | Verdict | Counts |
|---|---|---|---|
| Linux `aarch64` (DGX Spark) | native `./bin/zinga` | `PASS` | `BAZINGA_GATE pass=208 fail=0` |
| Linux `x86_64` | `qemu-x86_64 ./bin/zinga-x86_64` | `PASS` | `BAZINGA_GATE pass=208 fail=0` |
| macOS `arm64` Mach-O | cross-compiled binary | `NOT_RUN` (host execution deferred to Milestone 2 MacBook deployment) | build verified |

## Section 20 Positive and Negative Controls Verified

Positive controls (all passed on both `aarch64` and `qemu-x86_64`):
- `crumb init`, `crumb emit` monotonic epoch 1 -> 2 on a >70 KiB streaming beliefs file, `crumb verify` PASS.
- `crumb pulse --raw`, `--claude-hook` (`jq` validated), `--codex-hook` (`jq` validated), `--agy-hook` Turn 1 emit + Turn 2 0-byte dedupe, missing-store safe hook JSON (`rc=0`).
- `crumb stamp`, `crumb audit` CLEAN (`rc=0`).
- `push-udp` + `pull-udp` over loopback `serve-udp` (bit-exact `crumb.omzb` match).
- `push-tcp` + `pull-tcp` over loopback `serve` (bit-exact `crumb.omzb` match).
- `crumb pulse --raw --pull-udp 127.0.0.1 19999` offline fallback returning cached verified breadcrumb cleanly (`rc=0`).

Negative controls (all 5 failed closed on both `aarch64` and `qemu-x86_64`):
1. 1-byte payload flip: `crumb verify` refused (`rc=73`); raw UDP `PUSH_CRUMB` refused (`reply=0xfe`, server `crumb.omzb` unchanged).
2. Forged `OMZB01` signed by different Ed25519 key (valid SHA-256, higher `epoch=3`): `crumb verify` refused (`rc=74`); `push-udp` refused (`rc=51`, server `crumb.omzb` unchanged).
3. Stale `epoch=1` replay (valid `HOT_ROOT` signature pushed after `epoch=2`): `push-udp` refused (`rc=51`, server kept `epoch=2`).
4. `crumb audit` drift: stale `belief_hash=0xdeadbeef00000000` -> `rc=75` (`BELIEF_AUDIT_DRIFT_HASH`); legacy retired phrase -> `rc=75` (`BELIEF_AUDIT_DRIFT_LEGACY`).
5. `crumb probe-port 19999`: `127.0.0.1:19999 DOWN` (`rc=0`).

## Live Spark Smoke Test

Tested against live `CORE_BELIEFS.md`, 9 canonical repos, 4 loopback ports, and boards in an isolated temp store:

- `OMZB01_EMIT_OK epoch=1 belief_hash=0xd6e08833610aa9fd repo_root=0xc228d654d7fcb775 bytes=988`
- `OMZB01_VERIFY_OK epoch=1 belief_hash=0xd6e08833610aa9fd repo_root=0xc228d654d7fcb775 bytes=988`
- `BELIEF_AUDIT_CLEAN` on `CORE_BELIEFS.md`
