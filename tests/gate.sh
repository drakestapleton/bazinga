#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# tests/gate.sh: Self-contained end-to-end positive + negative verification gate for Bazinga (zinga).
set -u
cd "$(dirname "$0")/.." || exit 2

Z_BIN="${Z:-./bin/zinga}"
RUNNER_BIN="${RUNNER:-}"
OMRC="./tests/fixtures/sample.omrc"
PROOFS_DIR="./tests/fixtures/proofs"

[ -x "$Z_BIN" ] || { echo "FAIL: $Z_BIN not built" >&2; exit 2; }
[ -f "$OMRC" ] || { echo "FAIL: missing OMRC fixture $OMRC" >&2; exit 2; }

run_z() {
  if [ -n "$RUNNER_BIN" ]; then
    "$RUNNER_BIN" "$Z_BIN" "$@"
  else
    "$Z_BIN" "$@"
  fi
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

# 11. T2 declaration merge on Lean 4 theorems (clean disjoint + same-theorem conflict)
cat > "$T/l_base.lean" <<'EOF'
theorem alpha : 1 + 1 = 2 := by
  omega
theorem beta : 2 + 2 = 4 := by
  omega
EOF
cat > "$T/l_left.lean" <<'EOF'
theorem alpha : 1 + 1 = 2 := by
  decide
theorem beta : 2 + 2 = 4 := by
  omega
EOF
cat > "$T/l_right.lean" <<'EOF'
theorem alpha : 1 + 1 = 2 := by
  omega
theorem beta : 2 + 2 = 4 := by
  decide
EOF
cat > "$T/l_conf.lean" <<'EOF'
theorem alpha : 1 + 1 = 2 := by
  rfl
theorem beta : 2 + 2 = 4 := by
  omega
EOF
check merge-lean-clean 0 run_z merge "$T/l_base.lean" "$T/l_left.lean" "$T/l_right.lean"
grep -q 'decide' "$T/out" && [ "$(grep -c 'decide' "$T/out")" -eq 2 ] && { pass=$((pass+1)); echo "PASS merge-lean-composed"; } || { fail=$((fail+1)); echo "FAIL merge-lean-composed"; }
check merge-lean-conflict 10 run_z merge "$T/l_base.lean" "$T/l_left.lean" "$T/l_conf.lean"
grep -q 'conflict alpha#1' "$T/out" && { pass=$((pass+1)); echo "PASS merge-lean-conflict-node"; } || { fail=$((fail+1)); echo "FAIL merge-lean-conflict-node"; }

# 12. No-Hard-Caps proof: >100 KiB .om file merge (past 65,536 B)
{ echo "om2"; echo "fn big to int"; yes "note padding_line_for_no_caps_verification_past_65536_bytes" | head -n 2000; echo "ret 1"; echo "end"; } > "$T/big_base.om"
sed 's/ret 1/ret 2/' "$T/big_base.om" > "$T/big_left.om"
cp "$T/big_base.om" "$T/big_right.om"
check merge-nocap-100kb 0 run_z merge "$T/big_base.om" "$T/big_left.om" "$T/big_right.om"
grep -q '^ret 2$' "$T/out" && { pass=$((pass+1)); echo "PASS merge-nocap-100kb-content"; } || { fail=$((fail+1)); echo "FAIL merge-nocap-100kb-content"; }

# 13. Deterministic derived lakefile.toml from proofs/*.lean
check derive-run1 0 run_z derive-lakefile bazinga "$PROOFS_DIR"
cp "$T/out" "$T/lake1.toml"
check derive-run2 0 run_z derive-lakefile bazinga "$PROOFS_DIR"
cmp -s "$T/lake1.toml" "$T/out" && { pass=$((pass+1)); echo "PASS derive-deterministic"; } || { fail=$((fail+1)); echo "FAIL derive-deterministic"; }
[ "$(grep -c '^\[\[lean_lib\]\]$' "$T/lake1.toml")" -eq 3 ] && { pass=$((pass+1)); echo "PASS derive-module-count-3"; } || { fail=$((fail+1)); echo "FAIL derive-module-count-3"; }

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
sleep 0.2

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
sleep 0.2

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
sleep 0.2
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
sleep 0.2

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
sleep 0.2
check neg-sync-udp-diverged 52 run_z sync-udp "$T/store_div2" 127.0.0.1 "$UDP2"
kill "$USRV2_PID" 2>/dev/null || true
wait "$USRV2_PID" 2>/dev/null || true

# 17. Deterministic Git edge export on a standalone scratch repo + negative control
git init -q -b main "$T/edge_repo"
git -C "$T/edge_repo" config user.name "Bazinga Gate"
git -C "$T/edge_repo" config user.email "gate@example.invalid"
mkdir -p "$T/edge_repo/proofs"
cp "$PROOFS_DIR"/*.lean "$T/edge_repo/proofs/"
printf '[package]\nname = "bazinga"\n' > "$T/edge_repo/lakefile.toml"
git -C "$T/edge_repo" add -A && git -C "$T/edge_repo" commit -q -m "seed edge"
check export-git 0 run_z export-git "$T/store" "$T/edge_repo"
grep -q 'ZINGA_EXPORT_GIT_OK frontier=' "$T/out" && { pass=$((pass+1)); echo "PASS export-git-msg"; } || { fail=$((fail+1)); echo "FAIL export-git-msg: $(cat "$T/out")"; }
[ -f "$T/edge_repo/zinga.frontier" ] && grep -q 'promotes=3' "$T/edge_repo/zinga.frontier" && { pass=$((pass+1)); echo "PASS export-git-frontier-file"; } || { fail=$((fail+1)); echo "FAIL export-git-frontier-file"; }
[ -f "$T/edge_repo/lakefile.toml" ] && [ "$(grep -c '^\[\[lean_lib\]\]$' "$T/edge_repo/lakefile.toml")" -eq 3 ] && { pass=$((pass+1)); echo "PASS export-git-derived-lakefile"; } || { fail=$((fail+1)); echo "FAIL export-git-derived-lakefile"; }
git -C "$T/edge_repo" fsck --connectivity-only >/dev/null 2>&1 && { pass=$((pass+1)); echo "PASS export-git-fsck-clean"; } || { fail=$((fail+1)); echo "FAIL export-git-fsck-clean"; }

printf '\x01' | dd of="$T/store/zinga.seg" bs=1 seek=152 count=1 conv=notrunc 2>/dev/null
check neg-export-tampered-store 24 run_z export-git "$T/store" "$T/edge_repo"

# 18. Optional Lean 4 formal proof check
LEAN_BIN="${LEAN:-$(command -v lean 2>/dev/null || echo "$HOME/.elan/bin/lean")}"
if [ -x "$LEAN_BIN" ]; then
  if timeout 120 "$LEAN_BIN" -DwarningAsError=true proofs/BazingaProtocolLaw.lean > "$T/lean.out" 2>&1 && ! grep -qE 'sorryAx|ofReduceBool' "$T/lean.out"; then
    pass=$((pass + 1)); echo "PASS lean4-bazinga-protocol-law"
  else
    fail=$((fail + 1)); echo "FAIL lean4-bazinga-protocol-law: $(cat "$T/lean.out")"
  fi
fi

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
sleep 0.2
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
sleep 0.2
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

echo "BAZINGA_GATE pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
