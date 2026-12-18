#!/usr/bin/env bash
# The Feedback dialog's pure logic (feedback-model.js): the request it sends, what it accepts, what it says. Run under node.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp image/mkosi.extra/usr/share/gnome-shell/extensions/os-login@arbellalabs.com/feedback-model.js "$tmp/feedback-model.mjs"
ARBELLA_OS_FEEDBACK_MODEL_MJS="$tmp/feedback-model.mjs" node --test image/tests/feedback-model-test.mjs
