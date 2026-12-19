#!/usr/bin/env bash
# Where the sign-in screen puts the keyboard focus (focus.js). Run under node.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp image/mkosi.extra/usr/share/gnome-shell/extensions/os-login@arbellalabs.com/focus.js "$tmp/focus.mjs"
ARBELLA_OS_FOCUS_MJS="$tmp/focus.mjs" node --test image/tests/focus-test.mjs
