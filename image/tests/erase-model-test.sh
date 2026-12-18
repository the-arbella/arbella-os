#!/usr/bin/env bash
# The sign-in screen's erase shortcut and confirmation (erase-model.js). Run under node.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp image/mkosi.extra/usr/share/gnome-shell/extensions/os-login@arbellalabs.com/erase-model.js "$tmp/erase-model.mjs"
ARBELLA_OS_ERASE_MODEL_MJS="$tmp/erase-model.mjs" node --test image/tests/erase-model-test.mjs
