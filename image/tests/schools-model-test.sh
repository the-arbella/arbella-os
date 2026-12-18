#!/usr/bin/env bash
# The sign-in screen's several-schools logic (schools-model.js, text.js). Run under node.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
ext=image/mkosi.extra/usr/share/gnome-shell/extensions/os-login@arbellalabs.com
cp "$ext/schools-model.js" "$ext/text.js" "$tmp/"
# node before 22 reads a bare .js as CommonJS: the copy is a module package.
echo '{"type":"module"}' >"$tmp/package.json"
ARBELLA_OS_SCHOOLS_MODEL_MJS="$tmp/schools-model.js" node --test image/tests/schools-model-test.mjs
