#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# tools/zinga-publish-zenodo.sh -- Separate opt-in outer publish leaf for verified Bazinga Zenodo bundles.
# Keeps core bin/zinga 100% token-free and zero-WAN-HTTPS.
# Usage:
#   tools/zinga-publish-zenodo.sh --dry-run <bundle_dir>
#   tools/zinga-publish-zenodo.sh --live <bundle_dir>
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ZINGA_BIN="${ZINGA_BIN:-$ROOT/bin/zinga}"
RUNNER_BIN="${RUNNER:-}"
INSPECTOR="${OMEGA_INSPECTOR:-$(command -v omega-inspector 2>/dev/null || echo "$HOME/.local/bin/omega-inspector")}"

usage() {
  echo "usage: $0 (--dry-run | --live) <bundle_dir>" >&2
  exit 60
}

[ $# -eq 2 ] || usage
MODE="$1"
BUNDLE_DIR="$2"

case "$MODE" in
  --dry-run|--live) ;;
  *) usage ;;
esac

[ -d "$BUNDLE_DIR" ] || { echo "REFUSED: bundle directory not found: $BUNDLE_DIR" >&2; exit 62; }
[ -x "$ZINGA_BIN" ] || { echo "REFUSED: zinga binary not executable: $ZINGA_BIN" >&2; exit 62; }
[ -x "$INSPECTOR" ] || { echo "REFUSED: omega-inspector binary not executable: $INSPECTOR" >&2; exit 62; }

for req in bundle.sha256 capsule.omp evid.manifest zenodo.metadata.json; do
  [ -f "$BUNDLE_DIR/$req" ] || { echo "REFUSED: missing required bundle file: $req" >&2; exit 74; }
done

run_z() {
  if [ -n "$RUNNER_BIN" ]; then
    "$RUNNER_BIN" "$ZINGA_BIN" "$@"
  else
    "$ZINGA_BIN" "$@"
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 1. Verify bundle.sha256 manifest inside <bundle_dir>
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$BUNDLE_DIR" && sha256sum -c bundle.sha256 >/dev/null 2>&1) || {
    echo "REFUSED: bundle.sha256 integrity verification failed" >&2
    exit 74
  }
else
  (cd "$BUNDLE_DIR" && shasum -a 256 -c bundle.sha256 >/dev/null 2>&1) || {
    echo "REFUSED: bundle.sha256 integrity verification failed" >&2
    exit 74
  }
fi

# 2. Verify capsule.omp via bin/zinga verify-capsule
Z_OUT="$(run_z verify-capsule "$BUNDLE_DIR/capsule.omp" 2>/dev/null)" || {
  echo "REFUSED: zinga verify-capsule failed for $BUNDLE_DIR/capsule.omp" >&2
  exit 74
}
Z_X0="$(printf '%s\n' "$Z_OUT" | sed -n 's/.*x0=\(0x[0-9a-f]\{16\}\).*/\1/p' | head -n 1)"
[ -n "$Z_X0" ] || { echo "REFUSED: could not parse verified x0 from zinga output" >&2; exit 74; }

# 3. Verify capsule.omp via independent ~/.local/bin/omega-inspector verify-capsule
INSP_OUT="$("$INSPECTOR" verify-capsule "$BUNDLE_DIR/capsule.omp" 2>/dev/null)" || {
  echo "REFUSED: omega-inspector verify-capsule failed for $BUNDLE_DIR/capsule.omp" >&2
  exit 74
}
printf '%s' "$INSP_OUT" | grep -q '"verdict":"PASS"' || {
  echo "REFUSED: omega-inspector verdict was not PASS" >&2
  exit 74
}
INSP_X0="$(printf '%s' "$INSP_OUT" | sed -n 's/.*"omh08_x0":"\(0x[0-9a-f]\{16\}\)".*/\1/p' | head -n 1)"
[ "$INSP_X0" = "$Z_X0" ] || {
  echo "REFUSED: x0 mismatch between zinga ($Z_X0) and omega-inspector ($INSP_X0)" >&2
  exit 74
}

# 4. Validate zenodo.metadata.json is non-empty, well-formed JSON, and matches verified x0
[ -s "$BUNDLE_DIR/zenodo.metadata.json" ] || {
  echo "REFUSED: zenodo.metadata.json is empty" >&2
  exit 75
}
if command -v jq >/dev/null 2>&1; then
  jq -e '
    (.metadata.title | type == "string" and length > 0) and
    (.metadata.creators | type == "array" and length >= 1) and
    (.metadata.creators[0].name | type == "string" and length > 0) and
    (.metadata.license | type == "string" and length > 0) and
    (.bazinga_bundle.capsule_bytes == 672) and
    (.bazinga_bundle.capsule_x0 | type == "string" and length == 18)
  ' "$BUNDLE_DIR/zenodo.metadata.json" >/dev/null 2>&1 || {
    echo "REFUSED: zenodo.metadata.json failed JSON schema validation" >&2
    exit 75
  }
  META_X0="$(jq -r '.bazinga_bundle.capsule_x0' "$BUNDLE_DIR/zenodo.metadata.json")"
else
  grep -q '"metadata"' "$BUNDLE_DIR/zenodo.metadata.json" && grep -q '"capsule_x0"' "$BUNDLE_DIR/zenodo.metadata.json" || {
    echo "REFUSED: zenodo.metadata.json missing required fields" >&2
    exit 75
  }
  META_X0="$(sed -n 's/.*"capsule_x0": *"\(0x[0-9a-f]\{16\}\)".*/\1/p' "$BUNDLE_DIR/zenodo.metadata.json" | head -n 1)"
fi
[ "$META_X0" = "$Z_X0" ] || {
  echo "REFUSED: zenodo.metadata.json capsule_x0 ($META_X0) != verified x0 ($Z_X0)" >&2
  exit 75
}

BUNDLE_SHA256="$(sha256_file "$BUNDLE_DIR/bundle.sha256")"
TOKEN_STATE="ABSENT"
if [ -n "${ZENODO_TOKEN:-}" ]; then
  TOKEN_STATE="SET"
fi

# Dry-run: exit 0 with zero network calls and never echoing token value
if [ "$MODE" = "--dry-run" ]; then
  printf 'ZINGA_ZENODO_DRY_RUN_OK x0=%s bundle_sha256=%s token=%s dir=%s\n' \
    "$Z_X0" "$BUNDLE_SHA256" "$TOKEN_STATE" "$BUNDLE_DIR"
  exit 0
fi

# Live mode: fail closed (rc=78) if ZENODO_TOKEN is unset
if [ -z "${ZENODO_TOKEN:-}" ]; then
  echo "REFUSED: ZENODO_TOKEN is unset; refusing --live Zenodo API upload" >&2
  exit 78
fi

command -v curl >/dev/null 2>&1 || { echo "REFUSED: curl not found for --live upload" >&2; exit 79; }
command -v jq >/dev/null 2>&1 || { echo "REFUSED: jq not found for --live upload" >&2; exit 79; }

TMP_PUB="$(mktemp -d "${TMPDIR:-/tmp}/zinga-zenodo-live.XXXXXX")"
trap 'rm -rf "$TMP_PUB"' EXIT

ZEN_EP="${ZENODO_API_URL:-https://zenodo.org/api/deposit/depositions}"
ZEN_CFG="$TMP_PUB/zen_curl.cfg"
(umask 077; printf 'header = "Authorization: Bearer %s"\n' "$ZENODO_TOKEN" > "$ZEN_CFG")

jq '{metadata: .metadata}' "$BUNDLE_DIR/zenodo.metadata.json" > "$TMP_PUB/meta_payload.json"

c_code="$(curl -sS -K "$ZEN_CFG" -o "$TMP_PUB/dep.json" -w '%{http_code}' \
  --connect-timeout 15 --max-time 60 \
  -X POST -H 'Content-Type: application/json' \
  --data-binary "@$TMP_PUB/meta_payload.json" \
  "$ZEN_EP")"
if [ "$c_code" != "200" ] && [ "$c_code" != "201" ]; then
  echo "FAIL: POST new Zenodo deposit returned HTTP $c_code" >&2
  exit 70
fi

DEP_ID="$(jq -r '.id // ""' "$TMP_PUB/dep.json")"
BUCKET="$(jq -r '.links.bucket // ""' "$TMP_PUB/dep.json")"
if [ -z "$DEP_ID" ] || [ -z "$BUCKET" ]; then
  echo "FAIL: could not parse Zenodo deposition id or bucket" >&2
  exit 70
fi

for fn in capsule.omp evid.manifest zenodo.metadata.json bundle.sha256; do
  u_code="$(curl -sS -K "$ZEN_CFG" -o "$TMP_PUB/up.json" -w '%{http_code}' \
    --connect-timeout 15 --max-time 120 \
    -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary "@$BUNDLE_DIR/$fn" \
    "$BUCKET/$fn")"
  if [ "$u_code" != "200" ] && [ "$u_code" != "201" ]; then
    echo "FAIL: upload of $fn returned HTTP $u_code" >&2
    exit 70
  fi
done

vf_code="$(curl -sS -K "$ZEN_CFG" -o "$TMP_PUB/verify_files.json" -w '%{http_code}' \
  --connect-timeout 15 --max-time 60 "$ZEN_EP/$DEP_ID/files")"
[ "$vf_code" = "200" ] || { echo "FAIL: GET draft files returned HTTP $vf_code" >&2; exit 70; }
jq -r '.[].filename // empty' "$TMP_PUB/verify_files.json" | LC_ALL=C sort > "$TMP_PUB/remote_bns.txt"
printf '%s\n' bundle.sha256 capsule.omp evid.manifest zenodo.metadata.json > "$TMP_PUB/local_bns.txt"
cmp -s "$TMP_PUB/remote_bns.txt" "$TMP_PUB/local_bns.txt" || {
  echo "FAIL: pre-publish Zenodo draft file list mismatch" >&2
  exit 72
}

p_code="$(curl -sS -K "$ZEN_CFG" -o "$TMP_PUB/pub.json" -w '%{http_code}' \
  --connect-timeout 15 --max-time 60 -X POST "$ZEN_EP/$DEP_ID/actions/publish")"
if [ "$p_code" != "200" ] && [ "$p_code" != "201" ] && [ "$p_code" != "202" ]; then
  echo "FAIL: Zenodo publish returned HTTP $p_code" >&2
  exit 70
fi

LIVE_DOI="$(jq -r '.doi // ""' "$TMP_PUB/pub.json")"
[ -n "$LIVE_DOI" ] || LIVE_DOI="10.5281/zenodo.$DEP_ID"
ZEN_URL="https://zenodo.org/records/$DEP_ID"
printf 'ZINGA_ZENODO_LIVE_OK doi=%s url=%s x0=%s bundle_sha256=%s\n' \
  "$LIVE_DOI" "$ZEN_URL" "$Z_X0" "$BUNDLE_SHA256"
