#!/usr/bin/env bash
# The login screen's first run (first-run.js): when the language screen shows, closes or restarts the greeter. Run under node.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp image/mkosi.extra/usr/share/gnome-shell/extensions/os-login@arbellalabs.com/first-run.js "$tmp/first-run.mjs"
ARBELLA_OS_FIRST_RUN_MJS="$tmp/first-run.mjs" node --test image/tests/first-run-test.mjs
