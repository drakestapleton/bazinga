#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# build.sh [OMC] [--target x86linux] [--macos]: build Pure-OM-2 bin/zinga (and optional cross targets).
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

TARGET_ARG=""
WANT_MACOS="0"
OMC_BIN="${OMC:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      TARGET_ARG="${2:?missing target}"
      shift 2
      ;;
    --macos)
      WANT_MACOS="1"
      shift
      ;;
    -h|--help)
      echo "usage: sh build.sh [OMC_PATH] [--target x86linux] [--macos]"
      exit 0
      ;;
    *)
      if [ -z "$OMC_BIN" ] && [ -x "$1" ]; then
        OMC_BIN="$1"
      else
        echo "build: unknown argument '$1'" >&2
        exit 2
      fi
      shift
      ;;
  esac
done

if [ -z "$OMC_BIN" ] || [ ! -x "$OMC_BIN" ]; then
  for cand in "$HOME/.local/bin/omc" "$HOME/omega-mv/seed/out/omc" "$HOME/canon/omega-mv/seed/out/omc" "/opt/homebrew/bin/omc" "$(command -v omc 2>/dev/null || true)"; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
      OMC_BIN="$cand"
      break
    fi
  done
fi

if [ -z "$OMC_BIN" ] || [ ! -x "$OMC_BIN" ]; then
  echo "build: omc compiler not found (pass OMC=/path/to/omc)" >&2
  exit 2
fi

mkdir -p "$ROOT/bin"
OS="$(uname -s)"
ARCH="$(uname -m)"

compile_om_host() {
  out="$1"
  if [ "$OS" = "Darwin" ]; then
    MV_DIR="${OMEGA_MV_DIR:-$HOME/omega-mv}"
    if [ -f "$MV_DIR/seed/ng/ng.units" ]; then
      NG_BIN="$ROOT/bin/.ng-host"
      if [ ! -x "$NG_BIN" ]; then
        while read -r _ p || [ -n "${p:-}" ]; do
          [ -n "${p:-}" ] && cat "$MV_DIR/$p"
        done < "$MV_DIR/seed/ng/ng.units" | { printf 'target a64macos\n'; cat; } | "$OMC_BIN" > "$NG_BIN.tmp"
        chmod +x "$NG_BIN.tmp"
        codesign -s - -f "$NG_BIN.tmp" >/dev/null 2>&1 || true
        mv -f "$NG_BIN.tmp" "$NG_BIN"
      fi
      { printf 'target macos\nom2\n'; ( cd om && xargs cat < zinga/zinga-macos.units ); } > "$ROOT/bin/.zinga-mac.src.tmp"
      { printf '@ng front-ir\n'; cat "$ROOT/bin/.zinga-mac.src.tmp"; } | "$NG_BIN" > "$ROOT/bin/.zinga-mac.ir.tmp"
      { printf '@ng opt\n'; cat "$ROOT/bin/.zinga-mac.ir.tmp"; } | "$NG_BIN" > "$ROOT/bin/.zinga-mac.opt.tmp"
      { printf '@ng a64 macho\n'; cat "$ROOT/bin/.zinga-mac.opt.tmp"; } | "$NG_BIN" > "$out.new"
      rm -f "$ROOT/bin/.zinga-mac.src.tmp" "$ROOT/bin/.zinga-mac.ir.tmp" "$ROOT/bin/.zinga-mac.opt.tmp"
      chmod +x "$out.new"
      codesign -s - -f "$out.new" >/dev/null 2>&1 || true
    else
      echo "build: macOS build requires OMEGA_MV_DIR/seed/ng/ng.units for ng Mach-O" >&2
      exit 2
    fi
  elif [ "$ARCH" = "x86_64" ] || [ "$ARCH" = "amd64" ]; then
    { printf 'target x86linux\nom2\n'; ( cd om && xargs cat < zinga/zinga.units ); } | "$OMC_BIN" > "$out.new"
    chmod +x "$out.new"
  else
    { printf 'om2\n'; ( cd om && xargs cat < zinga/zinga.units ); } | "$OMC_BIN" > "$out.new"
    chmod +x "$out.new"
  fi
  mv -f "$out.new" "$out"
}

if [ -n "$TARGET_ARG" ]; then
  case "$TARGET_ARG" in
    x86linux)
      { printf 'target x86linux\nom2\n'; ( cd om && xargs cat < zinga/zinga.units ); } | "$OMC_BIN" > "$ROOT/bin/zinga-x86_64.new"
      chmod +x "$ROOT/bin/zinga-x86_64.new"
      mv -f "$ROOT/bin/zinga-x86_64.new" "$ROOT/bin/zinga-x86_64"
      ;;
    *)
      echo "build: unsupported --target '$TARGET_ARG'" >&2
      exit 2
      ;;
  esac
else
  compile_om_host "$ROOT/bin/zinga"
  if [ "$OS" = "Linux" ]; then
    { printf 'target x86linux\nom2\n'; ( cd om && xargs cat < zinga/zinga.units ); } | "$OMC_BIN" > "$ROOT/bin/zinga-x86_64.new"
    chmod +x "$ROOT/bin/zinga-x86_64.new"
    mv -f "$ROOT/bin/zinga-x86_64.new" "$ROOT/bin/zinga-x86_64"
  fi
fi

MV_DIR="${OMEGA_MV_DIR:-$HOME/omega-mv}"
if [ "$OS" = "Linux" ] && { [ "$WANT_MACOS" = "1" ] || [ -f "$MV_DIR/seed/ng/ng.units" ]; }; then
  if [ -z "$TARGET_ARG" ] || [ "$WANT_MACOS" = "1" ]; then
    if [ ! -x "$ROOT/bin/.ng-linux" ]; then
      while read -r _ p || [ -n "${p:-}" ]; do
        [ -n "${p:-}" ] && cat "$MV_DIR/$p"
      done < "$MV_DIR/seed/ng/ng.units" | "$OMC_BIN" > "$ROOT/bin/.ng-linux.tmp"
      chmod +x "$ROOT/bin/.ng-linux.tmp"
      mv -f "$ROOT/bin/.ng-linux.tmp" "$ROOT/bin/.ng-linux"
    fi
    { printf 'target macos\nom2\n'; ( cd om && xargs cat < zinga/zinga-macos.units ); } > "$ROOT/bin/.zinga-mac.src.tmp"
    { printf '@ng front-ir\n'; cat "$ROOT/bin/.zinga-mac.src.tmp"; } | "$ROOT/bin/.ng-linux" > "$ROOT/bin/.zinga-mac.ir.tmp"
    { printf '@ng opt\n'; cat "$ROOT/bin/.zinga-mac.ir.tmp"; } | "$ROOT/bin/.ng-linux" > "$ROOT/bin/.zinga-mac.opt.tmp"
    { printf '@ng a64 macho\n'; cat "$ROOT/bin/.zinga-mac.opt.tmp"; } | "$ROOT/bin/.ng-linux" > "$ROOT/bin/zinga-macos.new"
    rm -f "$ROOT/bin/.zinga-mac.src.tmp" "$ROOT/bin/.zinga-mac.ir.tmp" "$ROOT/bin/.zinga-mac.opt.tmp"
    chmod +x "$ROOT/bin/zinga-macos.new"
    mv -f "$ROOT/bin/zinga-macos.new" "$ROOT/bin/zinga-macos"
  fi
fi

(
  cd "$ROOT/bin"
  LIST=""
  for f in zinga zinga-macos zinga-x86_64; do
    [ -f "$f" ] && LIST="$LIST $f"
  done
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum $LIST > BUILD.sha256
  else
    shasum -a 256 $LIST > BUILD.sha256
  fi
  cat BUILD.sha256
)
