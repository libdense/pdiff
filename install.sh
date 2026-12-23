#!/bin/sh
set -eu

REPO_URL="${PDIFF_REPO:-https://github.com/libdense/pdiff.git}"
INSTALL_DIR="${PDIFF_DIR:-$HOME/.local/share/pdiff}"
BIN_DIR="${PDIFF_BIN_DIR:-$HOME/.local/bin}"

mkdir -p "$(dirname "$INSTALL_DIR")" "$BIN_DIR"

if [ -d "$INSTALL_DIR/.git" ]; then
  git -C "$INSTALL_DIR" pull --ff-only origin main
else
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

if command -v cc >/dev/null 2>&1; then
  cc -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -DPDIFF_NATIVE_MAIN \
    "$INSTALL_DIR/src/pdiff_core.c" -o "$INSTALL_DIR/bin/pdiff"
  echo "[pdiff] compiled native C11 binary -> $INSTALL_DIR/bin/pdiff"
fi

chmod +x "$INSTALL_DIR/bin/pdiff.mjs"
if [ -x "$INSTALL_DIR/bin/pdiff" ] && ! command -v node >/dev/null 2>&1; then
  ln -sf "$INSTALL_DIR/bin/pdiff" "$BIN_DIR/pdiff"
else
  ln -sf "$INSTALL_DIR/bin/pdiff.mjs" "$BIN_DIR/pdiff"
fi

echo "[pdiff] installed -> $BIN_DIR/pdiff"
"$BIN_DIR/pdiff" verify
