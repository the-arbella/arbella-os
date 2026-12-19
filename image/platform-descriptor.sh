#!/bin/bash
# Write the platform descriptor the image carries (docs/protocol.md §2) to <path>. image/build.sh calls it before mkosi, so a
# build without a descriptor stops there. Two sources, exactly one:
#   ARBELLA_OS_PLATFORM_ORIGIN, _ISSUER, _CLIENT_ID, _ESCROW_RECIPIENT, and _SETTINGS_KEYS (one or two standard base64
#     Ed25519 public keys, separated by a space): the text is written from them; origin and issuer must be https://
#   ARBELLA_OS_PLATFORM_DESCRIPTOR_FILE: a lab file, copied as it is (lab images may use http:// to loopback)
#   platform-descriptor.sh <path>
set -euo pipefail

die() {
	echo "platform-descriptor.sh: $*" >&2
	exit 1
}

[ $# -eq 1 ] || die "usage: platform-descriptor.sh <path>"
out=$1
lab=${ARBELLA_OS_PLATFORM_DESCRIPTOR_FILE:-}
given=0
for v in ORIGIN ISSUER CLIENT_ID SETTINGS_KEYS ESCROW_RECIPIENT; do
	name=ARBELLA_OS_PLATFORM_$v
	[ -z "${!name:-}" ] || given=$((given + 1))
done
if [ -n "$lab" ] && [ "$given" -gt 0 ]; then
	die "give exactly one source: ARBELLA_OS_PLATFORM_DESCRIPTOR_FILE, or the ARBELLA_OS_PLATFORM_* variables, not both"
fi
if [ -z "$lab" ] && [ "$given" -eq 0 ]; then
	die "give exactly one source: ARBELLA_OS_PLATFORM_DESCRIPTOR_FILE, or the ARBELLA_OS_PLATFORM_* variables"
fi

if [ -n "$lab" ]; then
	install -m 0644 "$lab" "$out"
	exit 0
fi

for v in ORIGIN ISSUER CLIENT_ID SETTINGS_KEYS ESCROW_RECIPIENT; do
	name=ARBELLA_OS_PLATFORM_$v
	[ -n "${!name:-}" ] || die "$name is missing or empty"
done
[[ $ARBELLA_OS_PLATFORM_ORIGIN == https://?* ]] || die "ARBELLA_OS_PLATFORM_ORIGIN must be https:// (http is for lab files only)"
[[ $ARBELLA_OS_PLATFORM_ISSUER == https://?* ]] || die "ARBELLA_OS_PLATFORM_ISSUER must be https:// (http is for lab files only)"
read -r -a keys <<<"$ARBELLA_OS_PLATFORM_SETTINGS_KEYS"
[ "${#keys[@]}" -ge 1 ] && [ "${#keys[@]}" -le 2 ] || die "ARBELLA_OS_PLATFORM_SETTINGS_KEYS must hold one or two keys"
[[ $ARBELLA_OS_PLATFORM_ESCROW_RECIPIENT == age1* ]] || die "ARBELLA_OS_PLATFORM_ESCROW_RECIPIENT must start with age1"

{
	printf 'origin = "%s"\n' "$ARBELLA_OS_PLATFORM_ORIGIN"
	printf 'issuer = "%s"\n' "$ARBELLA_OS_PLATFORM_ISSUER"
	printf 'client_id = "%s"\n' "$ARBELLA_OS_PLATFORM_CLIENT_ID"
	sep=""
	printf 'settings_keys = ['
	for k in "${keys[@]}"; do
		printf '%s"%s"' "$sep" "$k"
		sep=", "
	done
	printf ']\n'
	printf 'escrow_recipient = "%s"\n' "$ARBELLA_OS_PLATFORM_ESCROW_RECIPIENT"
} >"$out"
chmod 0644 "$out"
