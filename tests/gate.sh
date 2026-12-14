#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# tests/gate.sh: Self-contained end-to-end positive + negative verification gate for Bazinga (zinga).
set -u
cd "$(dirname "$0")/.." || exit 2

Z_BIN="${Z:-./bin/zinga}"
RUNNER_BIN="${RUNNER:-}"
OMRC="./tests/fixtures/sample.omrc"
PROOFS_DIR="./tests/fixtures/proofs_evp"
EVIDENTIA_KERNEL="${EVIDENTIA_KERNEL:-$(command -v evidentia_kernel_v2 2>/dev/null || ([ -x "$HOME/.local/bin/evidentia_kernel_v2" ] && echo "$HOME/.local/bin/evidentia_kernel_v2") || echo "/tmp/evid-61ed15d-build/build/evidentia_kernel_v2")}"
EVIDENTIA_STORE="${EVIDENTIA_STORE:-$(command -v evidentia_store 2>/dev/null || ([ -x "$HOME/.local/bin/evidentia_store" ] && echo "$HOME/.local/bin/evidentia_store") || echo "/tmp/evid-61ed15d-build/build/evidentia_store")}"
TRUSTED_ROOT="96c164bcd4b203dbe26802ccf1bf5bd68b1511e913b22150fbb74a7edcbed989"

[ -x "$Z_BIN" ] || { echo "FAIL: $Z_BIN not built" >&2; exit 2; }
[ -f "$OMRC" ] || { echo "FAIL: missing OMRC fixture $OMRC" >&2; exit 2; }
[ -x "$EVIDENTIA_KERNEL" ] || { echo "FAIL: missing standalone evidentia_kernel_v2 at $EVIDENTIA_KERNEL" >&2; exit 2; }
[ -x "$EVIDENTIA_STORE" ] || { echo "FAIL: missing standalone evidentia_store at $EVIDENTIA_STORE" >&2; exit 2; }

run_z() {
  if [ -n "$RUNNER_BIN" ]; then
    "$RUNNER_BIN" "$Z_BIN" "$@"
  else
    "$Z_BIN" "$@"
  fi
}

wait_listen() {
  local proto=$1 port=$2 _i=0
  if command -v ss >/dev/null 2>&1; then
    while [ "$_i" -lt 30 ]; do
      if [ "$proto" = "tcp" ]; then
        ss -lnt 2>/dev/null | grep -q ":$port " && return 0
      else
        ss -lnu 2>/dev/null | grep -q ":$port " && return 0
      fi
      sleep 0.1
      _i=$((_i + 1))
    done
  fi
  sleep 0.3
}

T=$(mktemp -d "${TMPDIR:-/tmp}/bazinga-gate.XXXXXX") || exit 2
BG_PIDS=""
run_bg() {
  if [ -n "$RUNNER_BIN" ]; then
    "$RUNNER_BIN" "$Z_BIN" "$@" > "$T/bg.out" 2> "$T/bg.err" &
  else
    "$Z_BIN" "$@" > "$T/bg.out" 2> "$T/bg.err" &
  fi
}

cleanup_gate() {
  for p in $BG_PIDS; do
    kill "$p" 2>/dev/null || true
  done
  for p in $BG_PIDS; do
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$T"
}
trap cleanup_gate EXIT
pass=0; fail=0

check() {
  local name=$1 want=$2 rc
  shift 2
  "$@" > "$T/out" 2> "$T/err"
  rc=$?
  if [ "$rc" -eq "$want" ]; then
    pass=$((pass + 1))
    echo "PASS $name (rc=$rc)"
  else
    fail=$((fail + 1))
    echo "FAIL $name: got rc=$rc want=$want | out=$(head -c 160 "$T/out") | err=$(head -c 160 "$T/err")"
  fi
}

# 0. Optional static scan via omega-inspector
INSPECTOR="${OMEGA_INSPECTOR:-$(command -v omega-inspector 2>/dev/null || echo "$HOME/.local/bin/omega-inspector")}"
if [ -x "$INSPECTOR" ]; then
  sc_fail=0
  for f in om/zinga/*.om; do
    "$INSPECTOR" scan "$f" --strict --json | grep -q '"verdict":"CLEAN"' || sc_fail=1
  done
  if [ "$sc_fail" -eq 0 ]; then
    pass=$((pass + 1)); echo "PASS inspector-strict-all-modules"
  else
    fail=$((fail + 1)); echo "FAIL inspector-strict-all-modules"
  fi
fi

# 1. Pure-OM-2 Ed25519 keygen
check keygen-hot 0 run_z keygen "$T/hot.seed" "$T/hot.pub"
check keygen-cold 0 run_z keygen "$T/cold.seed" "$T/cold.pub"
check keygen-agent 0 run_z keygen "$T/agent.seed" "$T/agent.pub"

# 2. Dual-Root Genesis (HOT_ROOT + dormant COLD_GUARDIAN)
check init-dual-root 0 run_z init "$T/store" "$T/hot.seed" "$T/cold.pub"
check verify-genesis 0 run_z verify "$T/store"
grep -q 'records=1 promotes=0 refusals=0 active_grants=0' "$T/out" && { pass=$((pass+1)); echo "PASS verify-genesis-counts"; } || { fail=$((fail+1)); echo "FAIL verify-genesis-counts: $(cat "$T/out")"; }

# 3. Negative controls: unauthorized admit & non-root grant refused
printf 'om2\nfn f to int\nret 42\nend\n' > "$T/atom1.om"
check neg-unauth-admit 31 run_z admit "$T/store" "$T/atom1.om" "$OMRC" 42000 938 128 "$T/agent.seed"
check neg-nonroot-grant 31 run_z grant "$T/store" "$T/agent.pub" "$T/agent.seed"

# 4. Hot Root grants Agent A, then Agent A admits with valid OMRC01 + MDL > 0
check grant-agent 0 run_z grant "$T/store" "$T/agent.pub" "$T/hot.seed"
check admit-valid-omrc 0 run_z admit "$T/store" "$T/atom1.om" "$OMRC" 42000 938 128 "$T/agent.seed"
check verify-after-admit 0 run_z verify "$T/store"
grep -q 'records=3 promotes=1 refusals=0 active_grants=1' "$T/out" && { pass=$((pass+1)); echo "PASS verify-admit-counts"; } || { fail=$((fail+1)); echo "FAIL verify-admit-counts: $(cat "$T/out")"; }

# 5. Negative controls: tampered OMRC01 -> rc=41 + signed RSI REFUSAL_TUPLE
cp "$OMRC" "$T/bad.omrc"
printf '\xff' | dd of="$T/bad.omrc" bs=1 seek=100 count=1 conv=notrunc 2>/dev/null
check neg-tampered-omrc 41 run_z admit "$T/store" "$T/atom1.om" "$T/bad.omrc" 42000 938 128 "$T/agent.seed"

# Also check zeroed signature OMRC01 -> rc=41
cp "$OMRC" "$T/badsig.omrc"
dd if=/dev/zero of="$T/badsig.omrc" bs=1 seek=448 count=64 conv=notrunc 2>/dev/null
check neg-badsig-omrc 41 run_z admit "$T/store" "$T/atom1.om" "$T/badsig.omrc" 42000 938 128 "$T/agent.seed"

# 6. Negative control: MDL rent == 0 -> refused (rc=42) AND logged as signed RSI REFUSAL_TUPLE
check neg-zero-mdl-rent 42 run_z admit "$T/store" "$T/atom1.om" "$OMRC" 42000 938 0 "$T/agent.seed"

# Verify all REFUSAL_TUPLE records are cryptographically chained & counted
check verify-refusals 0 run_z verify "$T/store"
grep -q 'records=6 promotes=1 refusals=3 active_grants=1' "$T/out" && { pass=$((pass+1)); echo "PASS verify-rsi-refusals"; } || { fail=$((fail+1)); echo "FAIL verify-rsi-refusals: $(cat "$T/out")"; }

# 7. Dormant COLD_GUARDIAN emergency-revokes Agent A; subsequent admit MUST fail (rc=31)
check cold-guardian-revoke 0 run_z revoke "$T/store" "$T/agent.pub" "$T/cold.seed"
check neg-revoked-admit 31 run_z admit "$T/store" "$T/atom1.om" "$OMRC" 42000 938 128 "$T/agent.seed"
check verify-after-revoke 0 run_z verify "$T/store"
grep -q 'records=7 promotes=1 refusals=3 active_grants=0' "$T/out" && { pass=$((pass+1)); echo "PASS verify-revoke-counts"; } || { fail=$((fail+1)); echo "FAIL verify-revoke-counts: $(cat "$T/out")"; }

# 8. Negative control: 1-bit tamper inside zinga.seg caught by Ed25519 verify (rc=24)
cp "$T/store/zinga.seg" "$T/zinga.seg.bak"
printf '\x01' | dd of="$T/store/zinga.seg" bs=1 seek=152 count=1 conv=notrunc 2>/dev/null
check neg-tamper-seg-1bit 24 run_z verify "$T/store"
mv "$T/zinga.seg.bak" "$T/store/zinga.seg"

# 9. Negative control: 1-byte tamper in promoted content blob caught by verify (rc=25)
BLOB=$(ls "$T/store/blobs"/* | head -n 1)
cp "$BLOB" "$T/blob.bak"
printf 'X' | dd of="$BLOB" bs=1 seek=0 count=1 conv=notrunc 2>/dev/null
check neg-tamper-blob 25 run_z verify "$T/store"
mv "$T/blob.bak" "$BLOB"
check verify-restored 0 run_z verify "$T/store"

# 10. T2 semantic merger on .om fixtures (clean=0, conflict=10, shape=20)
check merge-om-clean 0 run_z merge ./tests/fixtures/merge_clean_base.om ./tests/fixtures/merge_clean_left.om ./tests/fixtures/merge_clean_right.om
grep -q 'add x 10' "$T/out" && grep -q 'mul y 3' "$T/out" && { pass=$((pass+1)); echo "PASS merge-om-composed"; } || { fail=$((fail+1)); echo "FAIL merge-om-composed"; }
check merge-om-conflict 10 run_z merge ./tests/fixtures/merge_clean_base.om ./tests/fixtures/merge_clean_left.om ./tests/fixtures/merge_conflict_right.om
grep -q 'conflict alpha#1' "$T/out" && { pass=$((pass+1)); echo "PASS merge-om-conflict-node"; } || { fail=$((fail+1)); echo "FAIL merge-om-conflict-node"; }
check merge-om-shape 20 run_z merge ./tests/fixtures/merge_clean_base.om ./tests/fixtures/merge_clean_left.om ./tests/fixtures/merge_shape_right.om

# 11. T2 declaration merge on native OMEV02 .evp files (disjoint, >100 KiB, conflict, axiom/postulate refusal)
check merge-evp-clean 0 run_z merge ./tests/fixtures/merge_evp_base.evp ./tests/fixtures/merge_evp_left.evp ./tests/fixtures/merge_evp_right.evp
grep -q '(fun b Bit Bit.z)' "$T/out" && grep -q 'Bit.o' "$T/out" && grep -q '(fun P Prop (fun h P h))' "$T/out" && grep -q '(fun Q Prop (fun k Q k))' "$T/out" && { pass=$((pass+1)); echo "PASS merge-evp-composed"; } || { fail=$((fail+1)); echo "FAIL merge-evp-composed"; }
check merge-evp-conflict 10 run_z merge ./tests/fixtures/merge_evp_base.evp ./tests/fixtures/merge_evp_left.evp ./tests/fixtures/merge_evp_conflict_right.evp
grep -q 'conflict Alpha.id#1' "$T/out" && { pass=$((pass+1)); echo "PASS merge-evp-conflict-node"; } || { fail=$((fail+1)); echo "FAIL merge-evp-conflict-node"; }
check neg-merge-evp-axiom 21 run_z merge ./tests/fixtures/merge_evp_base.evp ./tests/fixtures/merge_evp_left.evp ./tests/fixtures/merge_evp_axiom_right.evp
check neg-merge-evp-postulate 21 run_z merge ./tests/fixtures/merge_evp_base.evp ./tests/fixtures/merge_evp_left.evp ./tests/fixtures/merge_evp_postulate_right.evp
check merge-evp-nocap-100kb 0 run_z merge ./tests/fixtures/merge_evp_large_base.evp ./tests/fixtures/merge_evp_large_left.evp ./tests/fixtures/merge_evp_large_right.evp
[ "$(wc -c < "$T/out")" -gt 102400 ] && grep -q '(fun P Prop (fun h P h))' "$T/out" && grep -q '(fun Q Prop (fun k Q k))' "$T/out" && { pass=$((pass+1)); echo "PASS merge-evp-nocap-100kb-composed"; } || { fail=$((fail+1)); echo "FAIL merge-evp-nocap-100kb-composed"; }

# 12. No-Hard-Caps proof: >100 KiB .om file merge (past 65,536 B)
{ echo "om2"; echo "fn big to int"; yes "note padding_line_for_no_caps_verification_past_65536_bytes" | head -n 2000; echo "ret 1"; echo "end"; } > "$T/big_base.om"
sed 's/ret 1/ret 2/' "$T/big_base.om" > "$T/big_left.om"
cp "$T/big_base.om" "$T/big_right.om"
check merge-nocap-100kb 0 run_z merge "$T/big_base.om" "$T/big_left.om" "$T/big_right.om"
grep -q '^ret 2$' "$T/out" && { pass=$((pass+1)); echo "PASS merge-nocap-100kb-content"; } || { fail=$((fail+1)); echo "FAIL merge-nocap-100kb-content"; }

# 13. Deterministic derived evid.manifest from proofs/*.evp + tamper check + retired derive-lakefile refusal
check derive-evp-run1 0 run_z derive-evp-manifest bazinga "$PROOFS_DIR"
cp "$T/out" "$T/evid1.manifest"
check derive-evp-run2 0 run_z derive-evp-manifest bazinga "$PROOFS_DIR"
cmp -s "$T/evid1.manifest" "$T/out" && { pass=$((pass+1)); echo "PASS derive-evp-deterministic"; } || { fail=$((fail+1)); echo "FAIL derive-evp-deterministic"; }
[ "$(grep -c '^\[\[evp_module\]\]$' "$T/evid1.manifest")" -eq 3 ] && grep -q '^evidentia_max_axioms = 0$' "$T/evid1.manifest" && ! grep -q 'README\|IgnoredSubdir' "$T/evid1.manifest" && { pass=$((pass+1)); echo "PASS derive-evp-module-count-3"; } || { fail=$((fail+1)); echo "FAIL derive-evp-module-count-3"; }
check derive-evp-check-ok 0 run_z derive-evp-manifest bazinga "$PROOFS_DIR" --check "$T/evid1.manifest"
grep -q 'ZINGA_EVP_MANIFEST_OK modules=3' "$T/out" && { pass=$((pass+1)); echo "PASS derive-evp-check-msg"; } || { fail=$((fail+1)); echo "FAIL derive-evp-check-msg: $(cat "$T/out")"; }
cp "$T/evid1.manifest" "$T/evid_tamper.manifest"
printf 'X' | dd of="$T/evid_tamper.manifest" bs=1 seek=10 count=1 conv=notrunc 2>/dev/null
check neg-derive-evp-tamper 68 run_z derive-evp-manifest bazinga "$PROOFS_DIR" --check "$T/evid_tamper.manifest"
check derive-evp-repo-canonical 0 run_z derive-evp-manifest bazinga ./proofs --check ./proofs/evid.manifest
grep -q 'ZINGA_EVP_MANIFEST_OK modules=1 body_sha256=8586fa1fec28562f9acac58ab4611e2ae1f057364a91bde45ed37436199feaf7' "$T/out" && { pass=$((pass+1)); echo "PASS derive-evp-repo-canonical-digest"; } || { fail=$((fail+1)); echo "FAIL derive-evp-repo-canonical-digest: $(cat "$T/out")"; }
check neg-derive-lakefile-retired 64 run_z derive-lakefile bazinga "$PROOFS_DIR"
[ ! -s "$T/out" ] && grep -q 'ERR_LAKEFILE_RETIRED' "$T/err" && { pass=$((pass+1)); echo "PASS neg-derive-lakefile-fail-closed"; } || { fail=$((fail+1)); echo "FAIL neg-derive-lakefile-fail-closed: out=$(cat "$T/out") err=$(cat "$T/err")"; }

# 14. Loopback TCP serve + cold-pull + uptodate + raw tamper + bidirectional push
PORT1=$((18950 + ($$ % 400)))
PORT2=$((PORT1 + 1))
PORT3=$((PORT1 + 2))
UDPPORT=$((PORT1 + 3))

check keygen-agent2 0 run_z keygen "$T/agent2.seed" "$T/agent2.pub"
check grant-agent2 0 run_z grant "$T/store" "$T/agent2.pub" "$T/hot.seed"

if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve "$T/store" "$PORT1" 2 > "$T/srv1.log" 2> "$T/srv1.err" & else "$Z_BIN" serve "$T/store" "$PORT1" 2 > "$T/srv1.log" 2> "$T/srv1.err" & fi
SRV1_PID=$!
BG_PIDS="$BG_PIDS $SRV1_PID"
wait_listen tcp "$PORT1"

check sync-cold-pull 0 run_z sync "$T/store_pull" 127.0.0.1 "$PORT1"
grep -q 'ZINGA_SYNC_PULLED records=8' "$T/out" && { pass=$((pass+1)); echo "PASS sync-cold-pull-records"; } || { fail=$((fail+1)); echo "FAIL sync-cold-pull-records: $(cat "$T/out")"; }
cmp -s "$T/store/frontier.sha256" "$T/store_pull/frontier.sha256" && { pass=$((pass+1)); echo "PASS sync-cold-pull-frontier-match"; } || { fail=$((fail+1)); echo "FAIL sync-cold-pull-frontier-match"; }
check verify-pulled-store 0 run_z verify "$T/store_pull"

check sync-uptodate 0 run_z sync "$T/store_pull" 127.0.0.1 "$PORT1"
grep -q 'ZINGA_SYNC_UPTODATE records=8' "$T/out" && { pass=$((pass+1)); echo "PASS sync-uptodate-msg"; } || { fail=$((fail+1)); echo "FAIL sync-uptodate-msg: $(cat "$T/out")"; }
wait "$SRV1_PID" 2>/dev/null || true

printf 'om2\nfn g to int\nret 99\nend\n' > "$T/atom2.om"
check admit-on-pull 0 run_z admit "$T/store_pull" "$T/atom2.om" "$OMRC" 31000 710 256 "$T/agent2.seed"

if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve "$T/store" "$PORT2" 3 > "$T/srv2.log" 2> "$T/srv2.err" & else "$Z_BIN" serve "$T/store" "$PORT2" 3 > "$T/srv2.log" 2> "$T/srv2.err" & fi
SRV2_PID=$!
BG_PIDS="$BG_PIDS $SRV2_PID"
wait_listen tcp "$PORT2"

printf 'OMZGW1\x04' > "$T/bad_blob_req"
dd if=/dev/zero bs=1 count=32 2>/dev/null >> "$T/bad_blob_req"
printf '\x04\x00\x00\x00\x00\x00\x00\x00EVIL' >> "$T/bad_blob_req"
BAD_BLOB_RC=$(timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT2; cat '$T/bad_blob_req' >&3; head -c 1 <&3 | od -An -tx1 | tr -d ' \n'")
[ "$BAD_BLOB_RC" = "fe" ] && { pass=$((pass+1)); echo "PASS neg-wire-push-blob-bad-sha (reply=0xfe)"; } || { fail=$((fail+1)); echo "FAIL neg-wire-push-blob-bad-sha: '$BAD_BLOB_RC'"; }

cp "$T/store_pull/zinga.seg" "$T/tamper_full.seg"
TAIL_SZ=$(( $(stat -c%s "$T/tamper_full.seg") - $(stat -c%s "$T/store/zinga.seg") ))
dd if="$T/tamper_full.seg" bs=1 skip="$(stat -c%s "$T/store/zinga.seg")" count="$TAIL_SZ" of="$T/tail.seg" 2>/dev/null
printf '\x5a' | dd of="$T/tail.seg" bs=1 seek=160 count=1 conv=notrunc 2>/dev/null
BASE_OFF=$(stat -c%s "$T/store/zinga.seg")
printf 'OMZGW1\x05' > "$T/bad_seg_req"
awk -v a="$BASE_OFF" -v b="$TAIL_SZ" 'BEGIN {
  for (i=0; i<8; i++) { printf "%c", a % 256; a = int(a / 256) }
  for (i=0; i<8; i++) { printf "%c", b % 256; b = int(b / 256) }
}' >> "$T/bad_seg_req"
cat "$T/tail.seg" >> "$T/bad_seg_req"
BAD_SEG_RC=$(timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT2; cat '$T/bad_seg_req' >&3; head -c 1 <&3 | od -An -tx1 | tr -d ' \n'")
[ "$BAD_SEG_RC" = "fe" ] && { pass=$((pass+1)); echo "PASS neg-wire-push-seg-1bit-tamper (reply=0xfe)"; } || { fail=$((fail+1)); echo "FAIL neg-wire-push-seg-1bit-tamper: '$BAD_SEG_RC'"; }

check sync-push 0 run_z sync "$T/store_pull" 127.0.0.1 "$PORT2"
grep -q 'ZINGA_SYNC_PUSHED records=9' "$T/out" && { pass=$((pass+1)); echo "PASS sync-push-records"; } || { fail=$((fail+1)); echo "FAIL sync-push-records: $(cat "$T/out")"; }
wait "$SRV2_PID" 2>/dev/null || true

check verify-pushed-srv 0 run_z verify "$T/store"
grep -q 'records=9 promotes=2 refusals=3 active_grants=1' "$T/out" && { pass=$((pass+1)); echo "PASS verify-pushed-srv-counts"; } || { fail=$((fail+1)); echo "FAIL verify-pushed-srv-counts: $(cat "$T/out")"; }
cmp -s "$T/store/frontier.sha256" "$T/store_pull/frontier.sha256" && { pass=$((pass+1)); echo "PASS sync-push-frontier-match"; } || { fail=$((fail+1)); echo "FAIL sync-push-frontier-match"; }

# 15. Negative control: diverged frontier refused (rc=52)
check init-div-store 0 run_z init "$T/store_div" "$T/cold.seed" "$T/hot.pub"
if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve "$T/store_div" "$PORT3" 1 > "$T/srv3.log" 2> "$T/srv3.err" & else "$Z_BIN" serve "$T/store_div" "$PORT3" 1 > "$T/srv3.log" 2> "$T/srv3.err" & fi
SRV3_PID=$!
BG_PIDS="$BG_PIDS $SRV3_PID"
wait_listen tcp "$PORT3"
check init-div-peer 0 run_z init "$T/store_div2" "$T/hot.seed" "$T/cold.pub"
check neg-sync-diverged 52 run_z sync "$T/store_div2" 127.0.0.1 "$PORT3"
wait "$SRV3_PID" 2>/dev/null || true

# 16. UDP 96-byte Telepathy wakeup + OMZGU1 reliable UDP serve-udp/sync-udp
check wake-udp-96 0 run_z wake 127.0.0.1 "$UDPPORT" "$T/store"
grep -q 'ZINGA_WAKE_SENT bytes=96' "$T/out" && { pass=$((pass+1)); echo "PASS wake-udp-96-msg"; } || { fail=$((fail+1)); echo "FAIL wake-udp-96-msg"; }

UDP1=$((PORT1 + 10))
UDP2=$((PORT1 + 11))
if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve-udp "$T/store" "$UDP1" 0 > "$T/usrv1.log" 2> "$T/usrv1.err" & else "$Z_BIN" serve-udp "$T/store" "$UDP1" 0 > "$T/usrv1.log" 2> "$T/usrv1.err" & fi
USRV1_PID=$!
BG_PIDS="$BG_PIDS $USRV1_PID"
wait_listen udp "$UDP1"

check sync-udp-cold-pull 0 run_z sync-udp "$T/store_upull" 127.0.0.1 "$UDP1"
grep -q 'ZINGA_SYNC_PULLED records=9' "$T/out" && { pass=$((pass+1)); echo "PASS sync-udp-cold-pull-records"; } || { fail=$((fail+1)); echo "FAIL sync-udp-cold-pull-records: $(cat "$T/out")"; }
cmp -s "$T/store/frontier.sha256" "$T/store_upull/frontier.sha256" && { pass=$((pass+1)); echo "PASS sync-udp-cold-pull-frontier-match"; } || { fail=$((fail+1)); echo "FAIL sync-udp-cold-pull-frontier-match"; }
check verify-udp-pulled 0 run_z verify "$T/store_upull"
check sync-udp-uptodate 0 run_z sync-udp "$T/store_upull" 127.0.0.1 "$UDP1"
grep -q 'ZINGA_SYNC_UPTODATE records=9' "$T/out" && { pass=$((pass+1)); echo "PASS sync-udp-uptodate-msg"; } || { fail=$((fail+1)); echo "FAIL sync-udp-uptodate-msg"; }

printf 'om2\nfn h to int\nret 123\nend\n' > "$T/atom3.om"
check admit-on-upull 0 run_z admit "$T/store_upull" "$T/atom3.om" "$OMRC" 29000 600 512 "$T/agent2.seed"

UDP_BAD_BLOB=$(python3 - "$UDP1" <<'PY'
import socket, struct, sys
p = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 0)); s.settimeout(2.0); lp = s.getsockname()[1]
hdr = b'OMZGU1' + bytes([4, 0]) + struct.pack('<I', 77) + socket.inet_aton('127.0.0.1') + struct.pack('>H', lp) + b'\x00\x00'
s.sendto(hdr + b'\x00'*32 + struct.pack('<QQI', 4, 0, 4) + b'EVIL', ('127.0.0.1', p))
rep, _ = s.recvfrom(128)
print(f"{rep[6]:02x}")
PY
)
[ "$UDP_BAD_BLOB" = "fe" ] && { pass=$((pass+1)); echo "PASS neg-udp-push-blob-bad-sha (reply=0xfe)"; } || { fail=$((fail+1)); echo "FAIL neg-udp-push-blob-bad-sha: '$UDP_BAD_BLOB'"; }

UBASE_OFF=$(stat -c%s "$T/store/zinga.seg")
UTAIL_SZ=$(( $(stat -c%s "$T/store_upull/zinga.seg") - UBASE_OFF ))
dd if="$T/store_upull/zinga.seg" bs=1 skip="$UBASE_OFF" count="$UTAIL_SZ" of="$T/utail.seg" 2>/dev/null
printf '\x5a' | dd of="$T/utail.seg" bs=1 seek=160 count=1 conv=notrunc 2>/dev/null
UDP_BAD_SEG=$(python3 - "$UDP1" "$UBASE_OFF" "$T/utail.seg" <<'PY'
import socket, struct, sys
p = int(sys.argv[1]); base = int(sys.argv[2]); seg = open(sys.argv[3],'rb').read()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 0)); s.settimeout(2.0); lp = s.getsockname()[1]
tot = len(seg); off = 0; rid = 100
while off < tot:
    ch = seg[off:off+1024]
    hdr = b'OMZGU1' + bytes([5, 0]) + struct.pack('<I', rid) + socket.inet_aton('127.0.0.1') + struct.pack('>H', lp) + b'\x00\x00'
    s.sendto(hdr + struct.pack('<QQQI', base, tot, off, len(ch)) + ch, ('127.0.0.1', p))
    rep, _ = s.recvfrom(128)
    assert rep[6] == 0x85
    off += len(ch); rid += 1
hdr = b'OMZGU1' + bytes([6, 0]) + struct.pack('<I', rid) + socket.inet_aton('127.0.0.1') + struct.pack('>H', lp) + b'\x00\x00'
s.sendto(hdr + struct.pack('<QQ', base, tot), ('127.0.0.1', p))
rep, _ = s.recvfrom(128)
print(f"{rep[6]:02x}")
PY
)
[ "$UDP_BAD_SEG" = "fe" ] && { pass=$((pass+1)); echo "PASS neg-udp-push-seg-1bit-tamper (reply=0xfe)"; } || { fail=$((fail+1)); echo "FAIL neg-udp-push-seg-1bit-tamper: '$UDP_BAD_SEG'"; }

check sync-udp-push 0 run_z sync-udp "$T/store_upull" 127.0.0.1 "$UDP1"
grep -q 'ZINGA_SYNC_PUSHED records=10' "$T/out" && { pass=$((pass+1)); echo "PASS sync-udp-push-records"; } || { fail=$((fail+1)); echo "FAIL sync-udp-push-records: $(cat "$T/out")"; }
kill "$USRV1_PID" 2>/dev/null || true
wait "$USRV1_PID" 2>/dev/null || true

check verify-udp-pushed-srv 0 run_z verify "$T/store"
grep -q 'records=10 promotes=3 refusals=3 active_grants=1' "$T/out" && { pass=$((pass+1)); echo "PASS verify-udp-pushed-srv-counts"; } || { fail=$((fail+1)); echo "FAIL verify-udp-pushed-srv-counts: $(cat "$T/out")"; }
cmp -s "$T/store/frontier.sha256" "$T/store_upull/frontier.sha256" && { pass=$((pass+1)); echo "PASS sync-udp-push-frontier-match"; } || { fail=$((fail+1)); echo "FAIL sync-udp-push-frontier-match"; }

if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve-udp "$T/store_div" "$UDP2" 1 > "$T/usrv2.log" 2> "$T/usrv2.err" & else "$Z_BIN" serve-udp "$T/store_div" "$UDP2" 1 > "$T/usrv2.log" 2> "$T/usrv2.err" & fi
USRV2_PID=$!
BG_PIDS="$BG_PIDS $USRV2_PID"
wait_listen udp "$UDP2"
check neg-sync-udp-diverged 52 run_z sync-udp "$T/store_div2" 127.0.0.1 "$UDP2"
kill "$USRV2_PID" 2>/dev/null || true
wait "$USRV2_PID" 2>/dev/null || true

# 17. Deterministic Git edge export on a standalone scratch repo + negative control
git init -q -b main "$T/edge_repo"
git -C "$T/edge_repo" config user.name "Bazinga Gate"
git -C "$T/edge_repo" config user.email "gate@example.invalid"
mkdir -p "$T/edge_repo/proofs"
cp "$PROOFS_DIR"/*.evp "$T/edge_repo/proofs/"
git -C "$T/edge_repo" add -A && git -C "$T/edge_repo" commit -q -m "seed edge"
check export-git 0 run_z export-git "$T/store" "$T/edge_repo"
grep -q 'ZINGA_EXPORT_GIT_OK frontier=' "$T/out" && { pass=$((pass+1)); echo "PASS export-git-msg"; } || { fail=$((fail+1)); echo "FAIL export-git-msg: $(cat "$T/out")"; }
[ -f "$T/edge_repo/zinga.frontier" ] && grep -q 'promotes=3' "$T/edge_repo/zinga.frontier" && { pass=$((pass+1)); echo "PASS export-git-frontier-file"; } || { fail=$((fail+1)); echo "FAIL export-git-frontier-file"; }
[ -f "$T/edge_repo/proofs/evid.manifest" ] && [ ! -e "$T/edge_repo/lakefile.toml" ] && [ "$(grep -c '^\[\[evp_module\]\]$' "$T/edge_repo/proofs/evid.manifest")" -eq 3 ] && { pass=$((pass+1)); echo "PASS export-git-derived-evid-manifest-no-lakefile"; } || { fail=$((fail+1)); echo "FAIL export-git-derived-evid-manifest-no-lakefile"; }
check export-git-manifest-check 0 run_z derive-evp-manifest bazinga "$T/edge_repo/proofs" --check "$T/edge_repo/proofs/evid.manifest"
git -C "$T/edge_repo" fsck --connectivity-only >/dev/null 2>&1 && { pass=$((pass+1)); echo "PASS export-git-fsck-clean"; } || { fail=$((fail+1)); echo "FAIL export-git-fsck-clean"; }

printf '\x01' | dd of="$T/store/zinga.seg" bs=1 seek=152 count=1 conv=notrunc 2>/dev/null
check neg-export-tampered-store 24 run_z export-git "$T/store" "$T/edge_repo"

# 18. Native OMEV02 .evp Verification, Adversarial Negative Controls, Manifest Audit & Clean-Room Check
check verify-proofs-omev02 0 run_z verify-proofs "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 "$TRUSTED_ROOT"
grep -q "OMEV02_KERNEL_V2_PASS profile=1 decls=566 slab_merkle_root=$TRUSTED_ROOT" "$T/out" && grep -q 'axiom_mask=0 declared_axioms=NONE' "$T/out" && { pass=$((pass+1)); echo "PASS verify-proofs-omev02-zero-axioms"; } || { fail=$((fail+1)); echo "FAIL verify-proofs-omev02-zero-axioms: $(cat "$T/out")"; }

timeout 60 "$EVIDENTIA_STORE" goals ./proofs/BazingaProtocolLaw.omev2 > "$T/goals.txt" 2>"$T/goals.err"
MANIFEST_RES=$(awk 'NR==FNR { if ($1=="goal") g[$2]=$3; next } FNR==1 { next } { split($0, f, "\t"); if (g[f[4]] == f[6] && f[6] != "") ok++; else bad++ } END { printf "ok=%d bad=%d", ok+0, bad+0 }' "$T/goals.txt" ./proofs/correspondence_manifest.tsv)
[ "$MANIFEST_RES" = "ok=87 bad=0" ] && { pass=$((pass+1)); echo "PASS correspondence-manifest-87-of-87"; } || { fail=$((fail+1)); echo "FAIL correspondence-manifest-87-of-87: $MANIFEST_RES"; }

# Adversarial negative controls (all fail-closed)
check adv-author-spoof-nat 0 timeout 60 "$EVIDENTIA_STORE" author ./proofs/adversarial/spoof_nat.evp "$T/spoof_nat.omev2"
check neg-adv-spoof-nat-kernel 75 timeout 60 "$EVIDENTIA_KERNEL" --verify-v2 "$T/spoof_nat.omev2" --no-axioms
check neg-adv-inject-axiom-store 85 timeout 60 "$EVIDENTIA_STORE" author ./proofs/adversarial/inject_axiom.evp "$T/inject_axiom.omev2"
check adv-author-wrong-prop 0 timeout 60 "$EVIDENTIA_STORE" author ./proofs/adversarial/wrong_prop.evp "$T/wrong_prop.omev2"
check neg-adv-wrong-prop-kernel 76 timeout 60 "$EVIDENTIA_KERNEL" --verify-v2 "$T/wrong_prop.omev2" --no-axioms

cp ./proofs/BazingaProtocolLaw.omev2 "$T/tamper_slab.omev2"
printf '\xff' | dd of="$T/tamper_slab.omev2" bs=1 seek=200 count=1 conv=notrunc 2>/dev/null
check neg-verify-proofs-tamper-1byte 74 run_z verify-proofs "$EVIDENTIA_KERNEL" "$T/tamper_slab.omev2" "$TRUSTED_ROOT"
check neg-verify-proofs-wrong-root 74 run_z verify-proofs "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 0000000000000000000000000000000000000000000000000000000000000000
check neg-verify-proofs-bad-hex 69 run_z verify-proofs "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 not_a_valid_64_char_hex_root

# Clean-room PATH check: no lean/lake/elan on PATH, external_solvers_exec=0
if env -i PATH=/usr/bin:/bin sh -c 'command -v lean >/dev/null 2>&1 || command -v lake >/dev/null 2>&1 || command -v elan >/dev/null 2>&1'; then
  fail=$((fail+1)); echo "FAIL clean-room-no-lean-on-path"
else
  pass=$((pass+1)); echo "PASS clean-room-no-lean-on-path (external_solvers_exec=0)"
fi
check clean-room-verify-proofs 0 env -i PATH=/usr/bin:/bin sh -c 'if [ -n "$1" ]; then "$1" "$2" verify-proofs "$3" "$4" "$5"; else "$2" verify-proofs "$3" "$4" "$5"; fi' _ "$RUNNER_BIN" "$Z_BIN" "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 "$TRUSTED_ROOT"
check clean-room-derive-manifest 0 env -i PATH=/usr/bin:/bin sh -c 'if [ -n "$1" ]; then "$1" "$2" derive-evp-manifest bazinga ./proofs --check ./proofs/evid.manifest; else "$2" derive-evp-manifest bazinga ./proofs --check ./proofs/evid.manifest; fi' _ "$RUNNER_BIN" "$Z_BIN"

# 19. Confluent Proof Lattice (OMZA01), Constitutional Policy Membrane, Quarantine, Sync & Freeze
check keygen-anon1 0 run_z keygen "$T/anon1.seed" "$T/anon1.pub"
check keygen-anon2 0 run_z keygen "$T/anon2.seed" "$T/anon2.pub"
CANARY_HEX=$(printf 'c0de0000c0de0000%.0s' 1 2 3 4)
ZERO_HEX="zero"
printf 'fn kernel_a to int\nret 1\nend\n' > "$T/ka1.om"
printf 'fn kernel_a to int\nret 2\nend\n' > "$T/ka2.om"
printf 'fn kernel_b to int\nret 3\nend\n' > "$T/kb.om"
printf 'wx_gene_bytes_v1' > "$T/gene1.bin"
printf 'sp2_strand_v1' > "$T/strand1.sp2"

# Init two independent stores sharing identical Dual-Root genesis
check lat-init-a 0 run_z init "$T/lat_a" "$T/hot.seed" "$T/cold.pub"
check lat-init-b 0 run_z init "$T/lat_b" "$T/hot.seed" "$T/cold.pub"
# Constitutional Policy: flags=7 (permissionless=1 + auto_gene=2 + auto_strand=4), min_mdl=64
check neg-nonroot-policy 31 run_z policy "$T/lat_a" 7 64 0 0 "$CANARY_HEX" "$ZERO_HEX" "$T/agent.seed"
check policy-init-a 0 run_z policy "$T/lat_a" 7 64 0 0 "$CANARY_HEX" "$ZERO_HEX" "$T/hot.seed"
check policy-init-b 0 run_z policy "$T/lat_b" 7 64 0 0 "$CANARY_HEX" "$ZERO_HEX" "$T/hot.seed"

# Offline permissionless admit-atom on A and B concurrently with fresh non-granted keys!
check admit-atom-a-code 0 run_z admit-atom "$T/lat_a" code "code:kernel_a.om" "$T/ka1.om" "$OMRC" 1000 100 128 4 "$ZERO_HEX" "$T/anon1.seed"
check admit-atom-a-gene 0 run_z admit-atom "$T/lat_a" gene "gene:wx_add42" "$T/gene1.bin" "$OMRC" 500 50 256 4 "$ZERO_HEX" "$T/anon1.seed"
check admit-atom-a-strand 0 run_z admit-atom "$T/lat_a" strand "strand:repair.sp2" "$T/strand1.sp2" "$OMRC" 800 80 512 4 "$CANARY_HEX" "$T/anon1.seed"

# Refusal capture on bad OMRC, below-min MDL, wrong strand canary
printf 'CORRUPT_OMRC' > "$T/bad.omrc"
check neg-atom-bad-omrc 41 run_z admit-atom "$T/lat_a" code "code:bad.om" "$T/ka1.om" "$T/bad.omrc" 100 10 128 4 "$ZERO_HEX" "$T/anon1.seed"
check neg-atom-low-mdl 42 run_z admit-atom "$T/lat_a" code "code:lowmdl.om" "$T/ka1.om" "$OMRC" 100 10 32 4 "$ZERO_HEX" "$T/anon1.seed"
WRONG_CAN=$(printf 'dead0000dead0000%.0s' 1 2 3 4)
check neg-atom-bad-canary 43 run_z admit-atom "$T/lat_a" strand "strand:bad.sp2" "$T/strand1.sp2" "$OMRC" 100 10 128 4 "$WRONG_CAN" "$T/anon1.seed"

# Store B independently admits kernel_b + a HIGHER-MDL optimization of kernel_a (640 > 128)
check admit-atom-b-codeb 0 run_z admit-atom "$T/lat_b" code "code:kernel_b.om" "$T/kb.om" "$OMRC" 900 90 200 4 "$ZERO_HEX" "$T/anon2.seed"
check admit-atom-b-ka-win 0 run_z admit-atom "$T/lat_b" code "code:kernel_a.om" "$T/ka2.om" "$OMRC" 700 70 640 4 "$ZERO_HEX" "$T/anon2.seed"

# Commutative lattice-union (A U B = B U A) and higher-MDL winner verification
check lunion-ab 0 run_z lattice-union "$T/lat_a" "$T/lat_b" "$T/lat_u1"
check lunion-ba 0 run_z lattice-union "$T/lat_b" "$T/lat_a" "$T/lat_u2"
cmp -s "$T/lat_u1/lattice.root" "$T/lat_u2/lattice.root" && { pass=$((pass+1)); echo "PASS lattice-union-commutative-root"; } || { fail=$((fail+1)); echo "FAIL lattice-union-commutative-root"; }
check project-u1-out 0 run_z project "$T/lat_u1" "$T/lat_u1_out"
grep -q 'winners=4 code=2 gene=1 strand=1 refusals=3 filtered=0 frozen=0' "$T/out" && { pass=$((pass+1)); echo "PASS project-counts-and-refusals"; } || { fail=$((fail+1)); echo "FAIL project-counts-and-refusals: $(cat "$T/out")"; }
cmp -s "$T/lat_u1_out/code/code:kernel_a.om" "$T/ka2.om" && { pass=$((pass+1)); echo "PASS project-mdl640-winner-materialized"; } || { fail=$((fail+1)); echo "FAIL project-mdl640-winner-materialized"; }

# has-gene positive check + quarantine check
GENE1_SHA=$(sha256sum "$T/gene1.bin" | awk '{print $1}')
check has-gene-active 0 run_z has-gene "$T/lat_u1" "$GENE1_SHA"

# Bidirectional lattice-sync-udp across diverged stores + wire tamper negative control
LUDP=$((34000 + ($$ % 4000)))
if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve-udp "$T/lat_a" "$LUDP" 0 > "$T/lusrv.log" 2> "$T/lusrv.err" & else "$Z_BIN" serve-udp "$T/lat_a" "$LUDP" 0 > "$T/lusrv.log" 2> "$T/lusrv.err" & fi
LUSRV_PID=$!
BG_PIDS="$BG_PIDS $LUSRV_PID"
wait_listen udp "$LUDP"
check lattice-sync-udp-ab 0 run_z lattice-sync-udp "$T/lat_b" 127.0.0.1 "$LUDP"
BAD_PUSH_ATOM=$(python3 - "$LUDP" <<'PY'
import socket, struct, sys
p = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('127.0.0.1', 0)); s.settimeout(2.0); lp = s.getsockname()[1]
hdr = b'OMZGU1' + bytes([9, 0]) + struct.pack('<I', 88) + socket.inet_aton('127.0.0.1') + struct.pack('>H', lp) + b'\x00\x00'
s.sendto(hdr + b'BADATOM' + b'\x00'*825, ('127.0.0.1', p))
rep, _ = s.recvfrom(128)
print(f"{rep[6]:02x}")
PY
)
[ "$BAD_PUSH_ATOM" = "fe" ] && { pass=$((pass+1)); echo "PASS neg-udp-push-atom-tamper (reply=0xfe)"; } || { fail=$((fail+1)); echo "FAIL neg-udp-push-atom-tamper: '$BAD_PUSH_ATOM'"; }
kill "$LUSRV_PID" 2>/dev/null || true
wait "$LUSRV_PID" 2>/dev/null || true
check project-lat-a-post-udp 0 run_z project "$T/lat_a"
cmp -s "$T/lat_a/lattice.root" "$T/lat_b/lattice.root" && { pass=$((pass+1)); echo "PASS lattice-sync-udp-confluent"; } || { fail=$((fail+1)); echo "FAIL lattice-sync-udp-confluent"; }
cmp -s "$T/lat_a/lattice.root" "$T/lat_u1/lattice.root" && { pass=$((pass+1)); echo "PASS lattice-sync-udp-matches-union"; } || { fail=$((fail+1)); echo "FAIL lattice-sync-udp-matches-union"; }

# Bidirectional lattice-sync TCP check into a fresh init+policy store
LTCP=$((38000 + ($$ % 4000)))
check lat-init-c 0 run_z init "$T/lat_c" "$T/hot.seed" "$T/cold.pub"
if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve "$T/lat_a" "$LTCP" 1 > "$T/ltsrv.log" 2> "$T/ltsrv.err" & else "$Z_BIN" serve "$T/lat_a" "$LTCP" 1 > "$T/ltsrv.log" 2> "$T/ltsrv.err" & fi
LTSRV_PID=$!
BG_PIDS="$BG_PIDS $LTSRV_PID"
wait_listen tcp "$LTCP"
check lattice-sync-tcp-ca 0 run_z lattice-sync "$T/lat_c" 127.0.0.1 "$LTCP"
wait "$LTSRV_PID" 2>/dev/null || true
cmp -s "$T/lat_c/lattice.root" "$T/lat_a/lattice.root" && { pass=$((pass+1)); echo "PASS lattice-sync-tcp-confluent"; } || { fail=$((fail+1)); echo "FAIL lattice-sync-tcp-confluent"; }

# OMQT01 quarantine: refuse unsigned fake, wrong trailer, tampered sig, wrong target, and "none" on flag=1;
# accept signed Bridge & Funnel ("10TQMO") OMQT01 and exclude quarantined actor from frontier
printf 'OMQT01' > "$T/fake.omqt"
printf '\x00%.0s' $(seq 1 170) >> "$T/fake.omqt"
check neg-unsigned-omqt01-refused 61 run_z quarantine "$T/lat_c" "$T/anon2.pub" "$T/fake.omqt" 1 "$T/hot.seed"
check neg-none-omqt-qfl1-refused 61 run_z quarantine "$T/lat_c" "$T/anon2.pub" none 1 "$T/hot.seed"

check craft-omqt-bridge 0 run_z craft-omqt "$T/anon2.pub" 1 "$T/hot.seed" "$T/real_bridge.omqt"
check craft-omqt-funnel 0 run_z craft-omqt-funnel 7 1 "$T/hot.seed" "$T/real_funnel.omqt"

cp "$T/real_bridge.omqt" "$T/bad_sig_bridge.omqt"
printf '\xff' | dd of="$T/bad_sig_bridge.omqt" bs=1 seek=120 count=1 conv=notrunc 2>/dev/null
check neg-tamper-omqt-bridge-sig 61 run_z quarantine "$T/lat_c" "$T/anon2.pub" "$T/bad_sig_bridge.omqt" 1 "$T/hot.seed"
check neg-wrong-target-omqt-bridge 61 run_z quarantine "$T/lat_c" "$T/anon1.pub" "$T/real_bridge.omqt" 1 "$T/hot.seed"
check neg-wrong-signer-omqt-bridge 61 run_z quarantine "$T/lat_c" "$T/anon2.pub" "$T/real_bridge.omqt" 1 "$T/cold.seed"

cp "$T/real_funnel.omqt" "$T/bad_trailer_funnel.omqt"
printf 'XXXXXX' | dd of="$T/bad_trailer_funnel.omqt" bs=1 seek=168 count=6 conv=notrunc 2>/dev/null
check neg-bad-omqt-funnel-trailer 61 run_z quarantine "$T/lat_c" "$T/anon2.pub" "$T/bad_trailer_funnel.omqt" 1 "$T/hot.seed"

cp "$T/real_funnel.omqt" "$T/bad_sig_funnel.omqt"
printf '\xff' | dd of="$T/bad_sig_funnel.omqt" bs=1 seek=110 count=1 conv=notrunc 2>/dev/null
check neg-tamper-omqt-funnel-sig 61 run_z quarantine "$T/lat_c" "$T/anon2.pub" "$T/bad_sig_funnel.omqt" 1 "$T/hot.seed"

check quarantine-anon2 0 run_z quarantine "$T/lat_c" "$T/anon2.pub" "$T/real_bridge.omqt" 1 "$T/hot.seed"
check neg-quarantined-admit 32 run_z admit-atom "$T/lat_c" code "code:blocked.om" "$T/kb.om" "$OMRC" 100 10 900 4 "$ZERO_HEX" "$T/anon2.seed"
check project-post-quarantine 0 run_z project "$T/lat_c"
grep -q 'winners=3' "$T/out" && { pass=$((pass+1)); echo "PASS quarantine-excludes-actor-from-frontier"; } || { fail=$((fail+1)); echo "FAIL quarantine-excludes-actor-from-frontier: $(cat "$T/out")"; }

# Also verify Funnel ("10TQMO") signed OMQT01 acceptance & root unquarantine on dedicated store
check lat-init-fun 0 run_z init "$T/lat_fun" "$T/hot.seed" "$T/cold.pub"
check quarantine-funnel-accept 0 run_z quarantine "$T/lat_fun" "$T/anon2.pub" "$T/real_funnel.omqt" 1 "$T/hot.seed"
check verify-lat-fun 0 run_z verify "$T/lat_fun"
check unquarantine-cold-none 0 run_z quarantine "$T/lat_fun" "$T/anon2.pub" none 0 "$T/cold.seed"

# OMIN01 intent + budget verification inside admit-atom
OMIN_OK="./tests/fixtures/sample_bound.omin"
OMRC_OK="./tests/fixtures/sample_bound.omrc"
OMRC_XID="./tests/fixtures/sample_breach_xid.omrc"
OMRC_P99="./tests/fixtures/sample_breach_p99.omrc"
check lat-init-omin 0 run_z init "$T/lat_omin" "$T/hot.seed" "$T/cold.pub"
check policy-init-omin 0 run_z policy "$T/lat_omin" 7 64 0 0 "$ZERO_HEX" "$ZERO_HEX" "$T/hot.seed"
check admit-atom-omin-pass 0 run_z admit-atom "$T/lat_omin" code "code:omin_ok.om" "$T/ka1.om" "$OMRC_OK" 100 1000 128 4 "$ZERO_HEX" "$T/anon1.seed" "$OMIN_OK"
check neg-admit-missing-omin 44 run_z admit-atom "$T/lat_omin" code "code:omin_miss.om" "$T/ka1.om" "$OMRC_OK" 100 1000 128 4 "$ZERO_HEX" "$T/anon1.seed"
cp "$OMIN_OK" "$T/tamper.omin"
printf '\xff' | dd of="$T/tamper.omin" bs=1 seek=144 count=1 conv=notrunc 2>/dev/null
check neg-admit-tamper-omin 44 run_z admit-atom "$T/lat_omin" code "code:omin_tamp.om" "$T/ka1.om" "$OMRC_OK" 100 1000 128 4 "$ZERO_HEX" "$T/anon1.seed" "$T/tamper.omin"
check neg-admit-xid-breach 44 run_z admit-atom "$T/lat_omin" code "code:omin_xid.om" "$T/ka1.om" "$OMRC_XID" 100 1000 128 4 "$ZERO_HEX" "$T/anon1.seed" "$OMIN_OK"
check neg-admit-p99-breach 44 run_z admit-atom "$T/lat_omin" code "code:omin_p99.om" "$T/ka1.om" "$OMRC_P99" 100 1000 128 4 "$ZERO_HEX" "$T/anon1.seed" "$OMIN_OK"
check neg-admit-cli-lat-breach 44 run_z admit-atom "$T/lat_omin" code "code:omin_clat.om" "$T/ka1.om" "$OMRC_OK" 100 6000 128 4 "$ZERO_HEX" "$T/anon1.seed" "$OMIN_OK"
check omin-rsi-stats 0 run_z rsi-stats "$T/lat_omin"
grep -q 'proven=1 refusals=5' "$T/out" && { pass=$((pass+1)); echo "PASS omin-refusal-tuples-logged"; } || { fail=$((fail+1)); echo "FAIL omin-refusal-tuples-logged: $(cat "$T/out")"; }

# COLD_GUARDIAN emergency FROZEN policy blocks all effects (has-gene rc=64, frozen=1)
check cold-freeze 0 run_z policy "$T/lat_c" 8 64 0 0 "$CANARY_HEX" "$ZERO_HEX" "$T/cold.seed"
check neg-has-gene-frozen 64 run_z has-gene "$T/lat_c" "$GENE1_SHA"
check project-frozen-check 0 run_z project "$T/lat_c"
grep -q 'frozen=1' "$T/out" && { pass=$((pass+1)); echo "PASS cold-guardian-freeze-membrane"; } || { fail=$((fail+1)); echo "FAIL cold-guardian-freeze-membrane: $(cat "$T/out")"; }

# RSI stats + TSV export
check rsi-stats 0 run_z rsi-stats "$T/lat_c"
grep -q 'proven=5 refusals=3' "$T/out" && { pass=$((pass+1)); echo "PASS rsi-stats-counts"; } || { fail=$((fail+1)); echo "FAIL rsi-stats-counts: $(cat "$T/out")"; }
check rsi-export 0 run_z rsi-export "$T/lat_c" "$T/rsi.tsv"
[ "$(wc -l < "$T/rsi.tsv")" -eq 8 ] && { pass=$((pass+1)); echo "PASS rsi-export-rows-8"; } || { fail=$((fail+1)); echo "FAIL rsi-export-rows-8: $(wc -l < "$T/rsi.tsv")"; }

# 20. OMZB01 Ed25519-Signed Breadcrumb Frontier Lane (positive + 5 negative controls)
check crumb-init 0 run_z crumb init "$T/crumb_store" "$T/hot.pub"
grep -q 'OMZB01_INIT_OK pub=' "$T/out" && { pass=$((pass+1)); echo "PASS crumb-init-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-init-msg: $(cat "$T/out")"; }

# Create a >70 KiB temp beliefs file to verify streaming FNV-1a 64-bit (zero 64 KiB cap)
{ echo "# CORE_BELIEFS streaming test"; yes "Pure seeded OM-2 deterministic streaming belief payload line for >64KiB verification" | head -n 900; } > "$T/big_beliefs.md"
printf '2026-12-13T15:00:00Z test-board: omzb01 milestone 1 gate\n' > "$T/test_board.md"
printf '| 2026-12-13 | NEW | DISC-20261213-999 | bazinga | sha | cmd | OMZB01 Signed Breadcrumb Gate |\n' > "$T/test_disc.md"

check crumb-emit-ep1 0 env OMEGA_PULSE_BELIEFS="$T/big_beliefs.md" OMEGA_PULSE_BOARD="$T/test_board.md" OMEGA_PULSE_DISCOVERY="$T/test_disc.md" \
  sh -c 'if [ -n "$1" ]; then "$1" "$2" crumb emit "$3" "$4"; else "$2" crumb emit "$3" "$4"; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/crumb_store" "$T/hot.seed"
grep -q 'OMZB01_EMIT_OK epoch=1 belief_hash=0x' "$T/out" && { pass=$((pass+1)); echo "PASS crumb-emit-ep1-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-emit-ep1-msg: $(cat "$T/out")"; }
cp "$T/crumb_store/crumb.omzb" "$T/ep1.omzb"
BH_EP1=$(sed -n 's/.*belief_hash=0x\([0-9a-f]\{16\}\).*/\1/p' "$T/out")

# Emit epoch 2 (monotonic increment)
check crumb-emit-ep2 0 env OMEGA_PULSE_BELIEFS="$T/big_beliefs.md" OMEGA_PULSE_BOARD="$T/test_board.md" OMEGA_PULSE_DISCOVERY="$T/test_disc.md" \
  sh -c 'if [ -n "$1" ]; then "$1" "$2" crumb emit "$3" "$4"; else "$2" crumb emit "$3" "$4"; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/crumb_store" "$T/hot.seed"
grep -q 'OMZB01_EMIT_OK epoch=2 belief_hash=0x' "$T/out" && { pass=$((pass+1)); echo "PASS crumb-emit-ep2-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-emit-ep2-msg: $(cat "$T/out")"; }
BH_EP2=$(sed -n 's/.*belief_hash=0x\([0-9a-f]\{16\}\).*/\1/p' "$T/out")
[ -n "$BH_EP1" ] && [ "$BH_EP1" = "$BH_EP2" ] && { pass=$((pass+1)); echo "PASS crumb-streaming-belief-hash-stable ($BH_EP2)"; } || { fail=$((fail+1)); echo "FAIL crumb-streaming-belief-hash-stable: ep1=$BH_EP1 ep2=$BH_EP2"; }

# Verify valid OMZB01 capsule
check crumb-verify-ok 0 run_z crumb verify "$T/crumb_store"
grep -q "OMZB01_VERIFY_OK epoch=2 belief_hash=0x$BH_EP2" "$T/out" && { pass=$((pass+1)); echo "PASS crumb-verify-ok-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-verify-ok-msg: $(cat "$T/out")"; }

# Pulse modes: --raw, --claude-hook, --codex-hook, --agy-hook (Turn 1 emit + Turn 2 0 B dedupe), missing-store safe hook
check crumb-pulse-raw 0 run_z crumb pulse "$T/crumb_store" --raw
grep -q '^\[OMEGA BREADCRUMBS\]$' "$T/out" && grep -q "BELIEFS: belief_hash=0x$BH_EP2" "$T/out" && { pass=$((pass+1)); echo "PASS crumb-pulse-raw-content"; } || { fail=$((fail+1)); echo "FAIL crumb-pulse-raw-content: $(cat "$T/out")"; }

check crumb-pulse-claude 0 sh -c 'printf "{}" | if [ -n "$1" ]; then "$1" "$2" crumb pulse "$3" --claude-hook; else "$2" crumb pulse "$3" --claude-hook; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/crumb_store"
jq -e '.hookSpecificOutput.hookEventName == "SessionStart" and (.hookSpecificOutput.additionalContext | contains("[OMEGA BREADCRUMBS]"))' "$T/out" >/dev/null 2>&1 && { pass=$((pass+1)); echo "PASS crumb-pulse-claude-jq"; } || { fail=$((fail+1)); echo "FAIL crumb-pulse-claude-jq: $(cat "$T/out")"; }

check crumb-pulse-codex 0 sh -c 'printf "{}" | if [ -n "$1" ]; then "$1" "$2" crumb pulse "$3" --codex-hook; else "$2" crumb pulse "$3" --codex-hook; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/crumb_store"
jq -e '.hookSpecificOutput.hookEventName == "SessionStart" and (.hookSpecificOutput.additionalContext | contains("[OMEGA BREADCRUMBS]"))' "$T/out" >/dev/null 2>&1 && { pass=$((pass+1)); echo "PASS crumb-pulse-codex-jq"; } || { fail=$((fail+1)); echo "FAIL crumb-pulse-codex-jq: $(cat "$T/out")"; }

check crumb-pulse-agy-t1 0 env OMEGA_PULSE_STATE_DIR="$T/agy_state" sh -c 'printf "{\"conversationId\":\"conv-omzb-1\"}" | if [ -n "$1" ]; then "$1" "$2" crumb pulse "$3" --agy-hook; else "$2" crumb pulse "$3" --agy-hook; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/crumb_store"
jq -e '.injectSteps[0].systemMessage.systemMessage | contains("[OMEGA BREADCRUMBS]")' "$T/out" >/dev/null 2>&1 && { pass=$((pass+1)); echo "PASS crumb-pulse-agy-turn1-jq"; } || { fail=$((fail+1)); echo "FAIL crumb-pulse-agy-turn1-jq: $(cat "$T/out")"; }

check crumb-pulse-agy-t2 0 env OMEGA_PULSE_STATE_DIR="$T/agy_state" sh -c 'printf "{\"conversationId\":\"conv-omzb-1\"}" | if [ -n "$1" ]; then "$1" "$2" crumb pulse "$3" --agy-hook; else "$2" crumb pulse "$3" --agy-hook; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/crumb_store"
[ ! -s "$T/out" ] && { pass=$((pass+1)); echo "PASS crumb-pulse-agy-turn2-0B-dedupe"; } || { fail=$((fail+1)); echo "FAIL crumb-pulse-agy-turn2-0B-dedupe: $(wc -c < "$T/out") bytes"; }

check crumb-pulse-missing-hook 0 sh -c 'printf "{}" | if [ -n "$1" ]; then "$1" "$2" crumb pulse "$3" --claude-hook; else "$2" crumb pulse "$3" --claude-hook; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/no_such_crumb_store"
jq -e '.hookSpecificOutput.additionalContext | contains("UNAVAILABLE")' "$T/out" >/dev/null 2>&1 && { pass=$((pass+1)); echo "PASS crumb-pulse-missing-hook-safe"; } || { fail=$((fail+1)); echo "FAIL crumb-pulse-missing-hook-safe: $(cat "$T/out")"; }

# Stamp & Audit (clean + drift hash + drift legacy)
check crumb-stamp 0 run_z crumb stamp "$T/crumb_store"
grep -q "^\[BREADCRUMB belief_hash=0x$BH_EP2 " "$T/out" && { pass=$((pass+1)); echo "PASS crumb-stamp-format"; } || { fail=$((fail+1)); echo "FAIL crumb-stamp-format: $(cat "$T/out")"; }

cp "$T/out" "$T/clean_doc.md"
check crumb-audit-clean 0 run_z crumb audit "$T/crumb_store" "$T/clean_doc.md"
grep -q "BELIEF_AUDIT_CLEAN .*belief_hash=0x$BH_EP2" "$T/out" && { pass=$((pass+1)); echo "PASS crumb-audit-clean-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-audit-clean-msg: $(cat "$T/out")"; }

printf '[BREADCRUMB belief_hash=0xdeadbeef00000000 path=x]\n' > "$T/drift_hash.md"
check neg-crumb-audit-drift-hash 75 run_z crumb audit "$T/crumb_store" "$T/drift_hash.md"
grep -q "BELIEF_AUDIT_DRIFT_HASH .*expected=0x$BH_EP2 found=0xdeadbeef00000000" "$T/out" && { pass=$((pass+1)); echo "PASS neg-crumb-audit-drift-hash-msg"; } || { fail=$((fail+1)); echo "FAIL neg-crumb-audit-drift-hash-msg: $(cat "$T/out")"; }

printf 'Old policy note: Radicle is canonical for everything.\n' > "$T/drift_legacy.md"
check neg-crumb-audit-drift-legacy 75 run_z crumb audit "$T/crumb_store" "$T/drift_legacy.md"
grep -q 'BELIEF_AUDIT_DRIFT_LEGACY .*hits=1' "$T/out" && { pass=$((pass+1)); echo "PASS neg-crumb-audit-drift-legacy-msg"; } || { fail=$((fail+1)); echo "FAIL neg-crumb-audit-drift-legacy-msg: $(cat "$T/out")"; }

# Probe closed port -> DOWN
check neg-crumb-probe-closed 0 run_z crumb probe-port 19999
grep -q '^127\.0\.0\.1:19999 DOWN$' "$T/out" && { pass=$((pass+1)); echo "PASS neg-crumb-probe-port-19999-down"; } || { fail=$((fail+1)); echo "FAIL neg-crumb-probe-port-19999-down: $(cat "$T/out")"; }

# UDP push-udp + pull-udp + offline fallback + 3 cryptographic/replay UDP negative controls
CUDP=$((42000 + ($$ % 4000)))
CREP=$((CUDP + 1))
CTCP=$((CUDP + 2))
check crumb-init-srv-udp 0 run_z crumb init "$T/crumb_srv_udp" "$T/hot.pub"
check crumb-init-pull-udp 0 run_z crumb init "$T/crumb_pull_udp" "$T/hot.pub"

if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve-udp "$T/crumb_srv_udp" "$CUDP" 0 > "$T/cusrv.log" 2> "$T/cusrv.err" & else "$Z_BIN" serve-udp "$T/crumb_srv_udp" "$CUDP" 0 > "$T/cusrv.log" 2> "$T/cusrv.err" & fi
CUSRV_PID=$!
BG_PIDS="$BG_PIDS $CUSRV_PID"
wait_listen udp "$CUDP"

check crumb-push-udp 0 run_z crumb push-udp "$T/crumb_store" 127.0.0.1 "$CUDP"
grep -q 'OMZB01_PUSH_UDP_OK epoch=2' "$T/out" && { pass=$((pass+1)); echo "PASS crumb-push-udp-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-push-udp-msg: $(cat "$T/out")"; }
cmp -s "$T/crumb_store/crumb.omzb" "$T/crumb_srv_udp/crumb.omzb" && { pass=$((pass+1)); echo "PASS crumb-push-udp-bit-exact"; } || { fail=$((fail+1)); echo "FAIL crumb-push-udp-bit-exact"; }

check crumb-pull-udp 0 run_z crumb pull-udp "$T/crumb_pull_udp" 127.0.0.1 "$CUDP"
grep -q 'OMZB01_PULL_UDP_OK epoch=2' "$T/out" && { pass=$((pass+1)); echo "PASS crumb-pull-udp-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-pull-udp-msg: $(cat "$T/out")"; }
cmp -s "$T/crumb_store/crumb.omzb" "$T/crumb_pull_udp/crumb.omzb" && { pass=$((pass+1)); echo "PASS crumb-pull-udp-bit-exact"; } || { fail=$((fail+1)); echo "FAIL crumb-pull-udp-bit-exact"; }

# Offline fallback: --pull-udp against unreachable port 19999 returns local verified breadcrumb cleanly (rc=0)
check crumb-pulse-offline-fallback 0 run_z crumb pulse "$T/crumb_pull_udp" --raw --pull-udp 127.0.0.1 19999
grep -q "BELIEFS: belief_hash=0x$BH_EP2" "$T/out" && { pass=$((pass+1)); echo "PASS crumb-pulse-offline-fallback-cached"; } || { fail=$((fail+1)); echo "FAIL crumb-pulse-offline-fallback-cached: $(cat "$T/out")"; }

# Negative control 1: 1-byte flip in payload -> verify refuses (rc=73), raw UDP PUSH_CRUMB refuses (0xfe=254), server unchanged
cp "$T/crumb_store/crumb.omzb" "$T/tamper_pay.omzb"
printf '\xff' | dd of="$T/tamper_pay.omzb" bs=1 seek=160 count=1 conv=notrunc 2>/dev/null
check neg-crumb-tamper-1byte-verify 73 run_z crumb verify "$T/crumb_store" "$T/tamper_pay.omzb"

cp "$T/crumb_srv_udp/crumb.omzb" "$T/srv_before_neg.omzb"
P_HI=$(( (CREP / 256) % 256 ))
P_LO=$(( CREP % 256 ))
printf "OMZGU1\013\000\125\000\000\000\177\000\000\001\\$(printf '%03o' "$P_HI")\\$(printf '%03o' "$P_LO")\000\000" > "$T/raw_tamper_udp.bin"
cat "$T/tamper_pay.omzb" >> "$T/raw_tamper_udp.bin"
TAMPER_UDP_REP=$(timeout 3 socat -t 1 -T 1 - UDP4:127.0.0.1:"$CUDP",sourceport="$CREP",reuseaddr < "$T/raw_tamper_udp.bin" 2>/dev/null | dd bs=1 skip=6 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
[ "$TAMPER_UDP_REP" = "fe" ] && { pass=$((pass+1)); echo "PASS neg-crumb-udp-tamper-1byte-254 (reply=0xfe)"; } || { fail=$((fail+1)); echo "FAIL neg-crumb-udp-tamper-1byte-254: '$TAMPER_UDP_REP'"; }
cmp -s "$T/srv_before_neg.omzb" "$T/crumb_srv_udp/crumb.omzb" && { pass=$((pass+1)); echo "PASS neg-crumb-udp-tamper-srv-unchanged"; } || { fail=$((fail+1)); echo "FAIL neg-crumb-udp-tamper-srv-unchanged"; }

# Negative control 2: Forged OMZB01 signed by DIFFERENT Ed25519 key (valid SHA-256, higher epoch=3, wrong key!)
check crumb-init-evil 0 run_z crumb init "$T/evil_store" "$T/cold.pub"
for _i in 1 2 3; do
  env OMEGA_PULSE_BELIEFS="$T/big_beliefs.md" OMEGA_PULSE_BOARD="$T/test_board.md" OMEGA_PULSE_DISCOVERY="$T/test_disc.md" \
    sh -c 'if [ -n "$1" ]; then "$1" "$2" crumb emit "$3" "$4"; else "$2" crumb emit "$3" "$4"; fi' _ "$RUNNER_BIN" "$Z_BIN" "$T/evil_store" "$T/cold.seed" >/dev/null 2>&1
done
check neg-crumb-forged-key-verify 74 run_z crumb verify "$T/crumb_store" "$T/evil_store/crumb.omzb"
check neg-crumb-forged-key-push-udp 51 run_z crumb push-udp "$T/evil_store" 127.0.0.1 "$CUDP"
cmp -s "$T/srv_before_neg.omzb" "$T/crumb_srv_udp/crumb.omzb" && { pass=$((pass+1)); echo "PASS neg-crumb-forged-key-srv-unchanged"; } || { fail=$((fail+1)); echo "FAIL neg-crumb-forged-key-srv-unchanged"; }

# Negative control 3: Stale epoch_seq replay (valid HOT_ROOT sig epoch=1 pushed after epoch=2) -> refused (254), server keeps epoch=2
check crumb-init-stale 0 run_z crumb init "$T/stale_store" "$T/hot.pub"
cp "$T/ep1.omzb" "$T/stale_store/crumb.omzb"
check crumb-verify-stale-ep1 0 run_z crumb verify "$T/stale_store"
check neg-crumb-stale-replay-push-udp 51 run_z crumb push-udp "$T/stale_store" 127.0.0.1 "$CUDP"
cmp -s "$T/srv_before_neg.omzb" "$T/crumb_srv_udp/crumb.omzb" && { pass=$((pass+1)); echo "PASS neg-crumb-stale-replay-srv-keeps-ep2"; } || { fail=$((fail+1)); echo "FAIL neg-crumb-stale-replay-srv-keeps-ep2"; }

kill "$CUSRV_PID" 2>/dev/null || true
wait "$CUSRV_PID" 2>/dev/null || true

# TCP push-tcp + pull-tcp over loopback serve (bit-exact match)
check crumb-init-srv-tcp 0 run_z crumb init "$T/crumb_srv_tcp" "$T/hot.pub"
check crumb-init-pull-tcp 0 run_z crumb init "$T/crumb_pull_tcp" "$T/hot.pub"
if [ -n "$RUNNER_BIN" ]; then "$RUNNER_BIN" "$Z_BIN" serve "$T/crumb_srv_tcp" "$CTCP" 2 > "$T/ctsrv.log" 2> "$T/ctsrv.err" & else "$Z_BIN" serve "$T/crumb_srv_tcp" "$CTCP" 2 > "$T/ctsrv.log" 2> "$T/ctsrv.err" & fi
CTSRV_PID=$!
BG_PIDS="$BG_PIDS $CTSRV_PID"
wait_listen tcp "$CTCP"

check crumb-push-tcp 0 run_z crumb push-tcp "$T/crumb_store" 127.0.0.1 "$CTCP"
grep -q 'OMZB01_PUSH_TCP_OK epoch=2' "$T/out" && { pass=$((pass+1)); echo "PASS crumb-push-tcp-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-push-tcp-msg: $(cat "$T/out")"; }
check crumb-pull-tcp 0 run_z crumb pull-tcp "$T/crumb_pull_tcp" 127.0.0.1 "$CTCP"
grep -q 'OMZB01_PULL_TCP_OK epoch=2' "$T/out" && { pass=$((pass+1)); echo "PASS crumb-pull-tcp-msg"; } || { fail=$((fail+1)); echo "FAIL crumb-pull-tcp-msg: $(cat "$T/out")"; }
wait "$CTSRV_PID" 2>/dev/null || true
cmp -s "$T/crumb_store/crumb.omzb" "$T/crumb_srv_tcp/crumb.omzb" && { pass=$((pass+1)); echo "PASS crumb-push-tcp-bit-exact"; } || { fail=$((fail+1)); echo "FAIL crumb-push-tcp-bit-exact"; }
cmp -s "$T/crumb_store/crumb.omzb" "$T/crumb_pull_tcp/crumb.omzb" && { pass=$((pass+1)); echo "PASS crumb-pull-tcp-bit-exact"; } || { fail=$((fail+1)); echo "FAIL crumb-pull-tcp-bit-exact"; }

# 21. Milestone 4: Collider-in-Zinga (OMSC01 672B capsule, Zenodo archival bundle, opt-in outer publish leaf)
check collider-init-store 0 run_z init "$T/col_store" "$T/hot.seed" "$T/cold.pub"
check collider-seal-ok 0 run_z collide-seal "$T/col_store" "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 "$TRUSTED_ROOT" ./proofs/evid.manifest "$T/col.omp"
COL_X0=$(sed -n 's/.*x0=\(0x[0-9a-f]\{16\}\).*/\1/p' "$T/out" | head -n 1)
COL_SHA=$(sed -n 's/.*omp_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$T/out" | head -n 1)
grep -q 'ZINGA_COLLIDE_SEAL_OK x0=0x[0-9a-f]\{16\} omp_sha256=[0-9a-f]\{64\} frontier=[0-9a-f]\{64\} bytes=672' "$T/out" && { pass=$((pass+1)); echo "PASS collider-seal-msg"; } || { fail=$((fail+1)); echo "FAIL collider-seal-msg: $(cat "$T/out")"; }
[ -f "$T/col.omp" ] && [ "$(wc -c < "$T/col.omp")" -eq 672 ] && { pass=$((pass+1)); echo "PASS collider-seal-exact-672B"; } || { fail=$((fail+1)); echo "FAIL collider-seal-exact-672B"; }
COL_DISK_SHA=$(sha256sum "$T/col.omp" | awk '{print $1}')
[ -n "$COL_SHA" ] && [ "$COL_SHA" = "$COL_DISK_SHA" ] && { pass=$((pass+1)); echo "PASS collider-seal-sha256-match"; } || { fail=$((fail+1)); echo "FAIL collider-seal-sha256-match: out=$COL_SHA disk=$COL_DISK_SHA"; }

# verify-capsule positive (without and with expected_x0_hex) + independent omega-inspector verify-capsule
check collider-verify-capsule-no-x0 0 run_z verify-capsule "$T/col.omp"
grep -q "ZINGA_CAPSULE_OK x0=$COL_X0 omp_sha256=$COL_SHA bytes=672" "$T/out" && { pass=$((pass+1)); echo "PASS collider-verify-capsule-no-x0-msg"; } || { fail=$((fail+1)); echo "FAIL collider-verify-capsule-no-x0-msg: $(cat "$T/out")"; }
check collider-verify-capsule-with-x0 0 run_z verify-capsule "$T/col.omp" "$COL_X0"
grep -q "ZINGA_CAPSULE_OK x0=$COL_X0 omp_sha256=$COL_SHA bytes=672" "$T/out" && { pass=$((pass+1)); echo "PASS collider-verify-capsule-with-x0-msg"; } || { fail=$((fail+1)); echo "FAIL collider-verify-capsule-with-x0-msg: $(cat "$T/out")"; }

if [ -x "$INSPECTOR" ]; then
  check collider-inspector-verify-capsule 0 "$INSPECTOR" verify-capsule "$T/col.omp"
  grep -q '"verdict":"PASS"' "$T/out" && grep -q "\"omh08_x0\":\"$COL_X0\"" "$T/out" && { pass=$((pass+1)); echo "PASS collider-inspector-verify-capsule-pass-and-x0"; } || { fail=$((fail+1)); echo "FAIL collider-inspector-verify-capsule-pass-and-x0: $(cat "$T/out")"; }
else
  fail=$((fail+1)); echo "FAIL collider-inspector-missing"
fi

# Negative controls: 1-byte tamper in capsule -> BOTH zinga (rc=74) and omega-inspector refuse
cp "$T/col.omp" "$T/col_tamper_body.omp"
ORIG_B200=$(od -An -tx1 -j200 -N1 "$T/col_tamper_body.omp" | tr -d ' \n')
FLIP_B200=$(printf '%02x' $(( (0x$ORIG_B200) ^ 1 )))
printf "\\x$FLIP_B200" | dd of="$T/col_tamper_body.omp" bs=1 seek=200 count=1 conv=notrunc 2>/dev/null
check neg-collider-tamper-1byte-body-zinga 74 run_z verify-capsule "$T/col_tamper_body.omp"
if "$INSPECTOR" verify-capsule "$T/col_tamper_body.omp" > "$T/insp_bad.out" 2> "$T/insp_bad.err"; then
  fail=$((fail+1)); echo "FAIL neg-collider-tamper-1byte-body-inspector: unexpectedly passed"
else
  if grep -q '"verdict":"PASS"' "$T/insp_bad.out"; then
    fail=$((fail+1)); echo "FAIL neg-collider-tamper-1byte-body-inspector: PASS verdict on tampered capsule"
  else
    pass=$((pass+1)); echo "PASS neg-collider-tamper-1byte-body-inspector"
  fi
fi

cp "$T/col.omp" "$T/col_tamper_hdr.omp"
ORIG_B24=$(od -An -tx1 -j24 -N1 "$T/col_tamper_hdr.omp" | tr -d ' \n')
FLIP_B24=$(printf '%02x' $(( (0x$ORIG_B24) ^ 1 )))
printf "\\x$FLIP_B24" | dd of="$T/col_tamper_hdr.omp" bs=1 seek=24 count=1 conv=notrunc 2>/dev/null
check neg-collider-tamper-1byte-hdr-zinga 74 run_z verify-capsule "$T/col_tamper_hdr.omp"

# Negative control: wrong expected_x0_hex -> rc=76
WRONG_X0="0x0000000000000001"
[ "$COL_X0" = "$WRONG_X0" ] && WRONG_X0="0x0000000000000002"
check neg-collider-wrong-x0 76 run_z verify-capsule "$T/col.omp" "$WRONG_X0"

# Negative controls: collide-seal with wrong OMEV02 root or tampered store -> refused fail-closed, 0 capsule written
check neg-collider-seal-wrong-root 74 run_z collide-seal "$T/col_store" "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 0000000000000000000000000000000000000000000000000000000000000000 ./proofs/evid.manifest "$T/col_badroot.omp"
[ ! -e "$T/col_badroot.omp" ] && { pass=$((pass+1)); echo "PASS neg-collider-seal-wrong-root-no-file"; } || { fail=$((fail+1)); echo "FAIL neg-collider-seal-wrong-root-no-file"; }

cp -R "$T/col_store" "$T/col_store_bad"
printf '\x01' | dd of="$T/col_store_bad/zinga.seg" bs=1 seek=152 count=1 conv=notrunc 2>/dev/null
check neg-collider-seal-tampered-store 24 run_z collide-seal "$T/col_store_bad" "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 "$TRUSTED_ROOT" ./proofs/evid.manifest "$T/col_badstore.omp"
[ ! -e "$T/col_badstore.omp" ] && { pass=$((pass+1)); echo "PASS neg-collider-seal-tampered-store-no-file"; } || { fail=$((fail+1)); echo "FAIL neg-collider-seal-tampered-store-no-file"; }

# package-zenodo positive + integrity checks + negative control on tampered capsule
check collider-package-zenodo 0 run_z package-zenodo "$T/col_store" "$T/col.omp" ./proofs/evid.manifest "$T/zen_bundle" "Bazinga Milestone 4 Collider Verification" "M. Drake Stapleton" "10.5281/zenodo.25127321"
grep -q "ZINGA_ZENODO_BUNDLE_OK dir=$T/zen_bundle bundle_sha256=[0-9a-f]\{64\} x0=$COL_X0" "$T/out" && { pass=$((pass+1)); echo "PASS collider-package-zenodo-msg"; } || { fail=$((fail+1)); echo "FAIL collider-package-zenodo-msg: $(cat "$T/out")"; }
cmp -s "$T/col.omp" "$T/zen_bundle/capsule.omp" && cmp -s ./proofs/evid.manifest "$T/zen_bundle/evid.manifest" && { pass=$((pass+1)); echo "PASS collider-package-zenodo-files-exact"; } || { fail=$((fail+1)); echo "FAIL collider-package-zenodo-files-exact"; }
jq -e --arg x0 "$COL_X0" '.metadata.creators[0].orcid == "0009-0002-6890-7111" and .metadata.license == "Apache-2.0" and .bazinga_bundle.capsule_bytes == 672 and .bazinga_bundle.capsule_x0 == $x0' "$T/zen_bundle/zenodo.metadata.json" >/dev/null 2>&1 && { pass=$((pass+1)); echo "PASS collider-package-zenodo-metadata-jq"; } || { fail=$((fail+1)); echo "FAIL collider-package-zenodo-metadata-jq"; }
(cd "$T/zen_bundle" && sha256sum -c bundle.sha256 >/dev/null 2>&1) && { pass=$((pass+1)); echo "PASS collider-package-zenodo-bundle-sha256"; } || { fail=$((fail+1)); echo "FAIL collider-package-zenodo-bundle-sha256"; }

check neg-collider-package-tampered-omp 74 run_z package-zenodo "$T/col_store" "$T/col_tamper_body.omp" ./proofs/evid.manifest "$T/zen_bundle_bad" "Tampered Test" "M. Drake Stapleton"
[ ! -e "$T/zen_bundle_bad" ] && { pass=$((pass+1)); echo "PASS neg-collider-package-tampered-omp-no-dir"; } || { fail=$((fail+1)); echo "FAIL neg-collider-package-tampered-omp-no-dir"; }

# Outer publish leaf tools/zinga-publish-zenodo.sh: --dry-run PASS, tampered REFUSED, --live without token REFUSED (rc=78)
check collider-publish-dry-run-ok 0 env -u ZENODO_TOKEN ZINGA_BIN="$Z_BIN" RUNNER="$RUNNER_BIN" ./tools/zinga-publish-zenodo.sh --dry-run "$T/zen_bundle"
grep -q "ZINGA_ZENODO_DRY_RUN_OK x0=$COL_X0 bundle_sha256=[0-9a-f]\{64\} token=ABSENT " "$T/out" && { pass=$((pass+1)); echo "PASS collider-publish-dry-run-msg"; } || { fail=$((fail+1)); echo "FAIL collider-publish-dry-run-msg: $(cat "$T/out")"; }

cp -R "$T/zen_bundle" "$T/zen_bundle_tamper"
cp "$T/col_tamper_body.omp" "$T/zen_bundle_tamper/capsule.omp"
check neg-collider-publish-dry-run-tamper-sha 74 env -u ZENODO_TOKEN ZINGA_BIN="$Z_BIN" RUNNER="$RUNNER_BIN" ./tools/zinga-publish-zenodo.sh --dry-run "$T/zen_bundle_tamper"
(cd "$T/zen_bundle_tamper" && sha256sum capsule.omp evid.manifest zenodo.metadata.json > bundle.sha256)
check neg-collider-publish-dry-run-tamper-rehashed 74 env -u ZENODO_TOKEN ZINGA_BIN="$Z_BIN" RUNNER="$RUNNER_BIN" ./tools/zinga-publish-zenodo.sh --dry-run "$T/zen_bundle_tamper"

check neg-collider-publish-live-no-token 78 env -u ZENODO_TOKEN ZINGA_BIN="$Z_BIN" RUNNER="$RUNNER_BIN" ./tools/zinga-publish-zenodo.sh --live "$T/zen_bundle"

# Core binary hygiene: zero ZENODO_TOKEN / https://zenodo.org/api strings inside core zinga binary
if strings "$Z_BIN" | grep -iqE 'ZENODO_TOKEN|https://zenodo\.org/api'; then
  fail=$((fail+1)); echo "FAIL collider-core-binary-token-free"
else
  pass=$((pass+1)); echo "PASS collider-core-binary-token-free"
fi

# Cross-arch bit-exact 672-byte OMSC01 capsule parity (native aarch64 vs qemu-x86_64)
if [ -x ./bin/zinga ] && [ -x ./bin/zinga-x86_64 ] && command -v qemu-x86_64 >/dev/null 2>&1; then
  check collider-parity-seal-aarch64 0 ./bin/zinga collide-seal "$T/col_store" "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 "$TRUSTED_ROOT" ./proofs/evid.manifest "$T/col_parity_arm64.omp"
  check collider-parity-seal-x86_64 0 qemu-x86_64 ./bin/zinga-x86_64 collide-seal "$T/col_store" "$EVIDENTIA_KERNEL" ./proofs/BazingaProtocolLaw.omev2 "$TRUSTED_ROOT" ./proofs/evid.manifest "$T/col_parity_x86.omp"
  ARM64_SHA=$(sha256sum "$T/col_parity_arm64.omp" | awk '{print $1}')
  X86_SHA=$(sha256sum "$T/col_parity_x86.omp" | awk '{print $1}')
  if cmp -s "$T/col_parity_arm64.omp" "$T/col_parity_x86.omp" && [ "$ARM64_SHA" = "$X86_SHA" ] && [ "$(wc -c < "$T/col_parity_arm64.omp")" -eq 672 ]; then
    pass=$((pass+1)); echo "PASS collider-cross-arch-672B-bit-exact-parity"
  else
    fail=$((fail+1)); echo "FAIL collider-cross-arch-672B-bit-exact-parity: arm64=$ARM64_SHA x86=$X86_SHA"
  fi
fi

echo "BAZINGA_GATE pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
