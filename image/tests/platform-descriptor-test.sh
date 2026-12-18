#!/bin/bash
# image/platform-descriptor.sh: the platform descriptor the image carries (docs/protocol.md §2) from the release environment or
# from a lab file, and the refusals of the build. Public test values only; the expected text is the protocol vector's descriptor.
#   bash image/tests/platform-descriptor-test.sh
# No root, no VM; needs GNU-free tools only (cmp, find -perm), so it also runs on macOS.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
script=$here/../platform-descriptor.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0 n=0
pass() {
	n=$((n + 1))
	echo "ok   $1"
}
fail() {
	n=$((n + 1))
	fails=$((fails + 1))
	echo "FAIL $1" >&2
	[ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/    /' >&2
}

key1=iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=
key2=gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=
recipient=age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p

# The descriptor text, byte for byte (protocol-v2-vectors.json, "descriptor")
cat >"$tmp/expected" <<EOF
origin = "https://platform.example"
issuer = "https://platform.example"
client_id = "arbella-os"
settings_keys = ["$key1", "$key2"]
escrow_recipient = "$recipient"
EOF

good=(
	"ARBELLA_OS_PLATFORM_ORIGIN=https://platform.example"
	"ARBELLA_OS_PLATFORM_ISSUER=https://platform.example"
	"ARBELLA_OS_PLATFORM_CLIENT_ID=arbella-os"
	"ARBELLA_OS_PLATFORM_SETTINGS_KEYS=$key1 $key2"
	"ARBELLA_OS_PLATFORM_ESCROW_RECIPIENT=$recipient"
)

# replace <VAR> <assignment>: the good set with VAR's assignment replaced (or added)
replace() {
	local v=$1 new=$2 a
	for a in "${good[@]}"; do
		if [[ $a == "$v="* ]]; then printf '%s\n' "$new"; else printf '%s\n' "$a"; fi
	done
}

# run <name> <ok|fail> <stderr fragment or -> <assignments...>: runs the script with only those assignments in its environment
run() {
	local name=$1 want=$2 frag=$3 rc=0 err
	shift 3
	rm -f "$tmp/out"
	err=$(env -i PATH="$PATH" "$@" bash "$script" "$tmp/out" 2>&1 >/dev/null) || rc=$?
	if [ "$want" = ok ]; then
		if [ "$rc" = 0 ]; then pass "$name"; else fail "$name" "exit $rc: $err"; fi
		return
	fi
	if [ "$rc" = 0 ]; then
		fail "$name" "exit 0, want a refusal"
	elif [ -n "$err" ] && [ "$frag" != - ] && ! grep -qF -- "$frag" <<<"$err"; then
		fail "$name" "message has no '$frag': $err"
	elif [ -e "$tmp/out" ]; then
		fail "$name" "a refusal left $tmp/out behind"
	else
		pass "$name"
	fi
}

# 1. the environment gives the vector's text, mode 0644
run "env vars give the protocol vector's descriptor" ok - "${good[@]}"
if [ -e "$tmp/out" ] && cmp -s "$tmp/expected" "$tmp/out" && find "$tmp/out" -perm 0644 | grep -q .; then
	pass "descriptor text matches byte for byte, mode 0644"
else
	fail "descriptor text matches byte for byte, mode 0644" "$(cat "$tmp/out" 2>/dev/null || echo '(no file)')"
fi

# 2. one settings key is enough
mapfile -t one < <(replace ARBELLA_OS_PLATFORM_SETTINGS_KEYS "ARBELLA_OS_PLATFORM_SETTINGS_KEYS=$key1")
run "one settings key" ok - "${one[@]}"
if [ -e "$tmp/out" ] && grep -qxF "settings_keys = [\"$key1\"]" "$tmp/out"; then
	pass "one key shows as a one-element list"
else
	fail "one key shows as a one-element list"
fi

# 3. the lab file is copied as it is (loopback http is allowed there; the runtime parser checks it)
printf 'origin = "http://127.0.0.1:9477"\nissuer = "http://127.0.0.1:9478"\n' >"$tmp/lab.toml"
run "lab file is copied" ok - "ARBELLA_OS_PLATFORM_DESCRIPTOR_FILE=$tmp/lab.toml"
if [ -e "$tmp/out" ] && cmp -s "$tmp/lab.toml" "$tmp/out"; then pass "lab file copied byte for byte"; else fail "lab file copied byte for byte"; fi

# 4. each variable missing, or empty
for v in ARBELLA_OS_PLATFORM_ORIGIN ARBELLA_OS_PLATFORM_ISSUER ARBELLA_OS_PLATFORM_CLIENT_ID \
	ARBELLA_OS_PLATFORM_SETTINGS_KEYS ARBELLA_OS_PLATFORM_ESCROW_RECIPIENT; do
	mapfile -t missing < <(replace "$v" "$v=" | grep -v "^$v=" || true)
	run "$v missing" fail "$v" "${missing[@]}"
	mapfile -t empty < <(replace "$v" "$v=")
	run "$v empty" fail "$v" "${empty[@]}"
done

# 5. origin and issuer must be https (the lab file is the only way to http)
mapfile -t c < <(replace ARBELLA_OS_PLATFORM_ORIGIN "ARBELLA_OS_PLATFORM_ORIGIN=http://platform.example")
run "http origin refused" fail "https" "${c[@]}"
mapfile -t c < <(replace ARBELLA_OS_PLATFORM_ISSUER "ARBELLA_OS_PLATFORM_ISSUER=http://platform.example")
run "http issuer refused" fail "https" "${c[@]}"

# 6. one or two keys, no more
mapfile -t c < <(replace ARBELLA_OS_PLATFORM_SETTINGS_KEYS "ARBELLA_OS_PLATFORM_SETTINGS_KEYS=$key1 $key2 $key1")
run "three settings keys refused" fail "one or two" "${c[@]}"

# 7. the recipient is an age recipient
mapfile -t c < <(replace ARBELLA_OS_PLATFORM_ESCROW_RECIPIENT "ARBELLA_OS_PLATFORM_ESCROW_RECIPIENT=ssh-ed25519")
run "recipient without age1 refused" fail "age1" "${c[@]}"

# 8. exactly one source
run "both sources refused" fail "exactly one" "${good[@]}" "ARBELLA_OS_PLATFORM_DESCRIPTOR_FILE=$tmp/lab.toml"
run "no source refused" fail "exactly one"

echo "platform-descriptor-test: $((n - fails))/$n ok"
[ "$fails" = 0 ]
