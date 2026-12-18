#!/usr/bin/env bash
# Lint every shell script of the image: the one list, run by CI (image-lint) and by .labtest.yml (image-tests), with the
# ShellCheck that shellcheck-get.sh fetches. check-tree.sh asserts that the scripts it knows are here, one path per line.
set -euo pipefail
shellcheck --version | grep -qx 'version: 0.11.0' || { echo "shellcheck.sh: needs ShellCheck 0.11.0 (image/tests/shellcheck-get.sh)" >&2; exit 1; }
cd "$(dirname "$0")/../.."
files=(
  image/*.sh
  image/lab/*.sh
  image/lab/idp/*.sh
  image/tests/*.sh
  image/ceremony/*.sh
  image/mkosi.finalize
  image/mkosi.postinst.chroot
  image/mkosi.build
  image/mkosi.extra/usr/lib/arbella-os/health-check
  image/mkosi.extra/usr/lib/arbella-os/bootloader-update
  image/mkosi.extra/usr/lib/arbella-os/golden-lib
  image/mkosi.extra/usr/lib/arbella-os/integrity
  image/mkosi.extra/usr/lib/arbella-os/golden-fetch
  image/mkosi.extra/usr/lib/arbella-os/installer-mount
  image/mkosi.extra/usr/local/lib/systemd/user-environment-generators/30-systemd-environment-d-generator
  image/mkosi.extra/usr/local/lib/systemd/user-environment-generators/60-flatpak
  image/mkosi.extra/usr/local/lib/systemd/user-environment-generators/61-os-school
  image/mkosi.extra/usr/lib/systemd/system-generators/os-seed-generator
  image/mkosi.extra/usr/lib/arbella-os/etc-migrate
  image/mkosi.extra/usr/lib/arbella-os/update-done
  image/mkosi.extra/usr/lib/arbella-os/update-run
  image/mkosi.extra/usr/lib/arbella-os/interface-denied
  image/mkosi.extra/usr/lib/arbella-os/browser-wait
  image/mkosi.extra/usr/lib/arbella-os/login-browser
  image/mkosi.extra/usr/lib/arbella-os/kiosk
  image/mkosi.extra/usr/lib/arbella-os/kiosk-exit
  image/mkosi.extra/usr/lib/arbella-os/support-host
  image/mkosi.extra/etc/security/namespace.init
  image/mkosi.profiles/lab.extra/usr/lib/arbella-os/create-lab-user
  image/mkosi.initrd.conf/mkosi.extra/usr/lib/arbella-os/tpm-probe
  image/mkosi.initrd.conf/mkosi.extra/usr/lib/arbella-os/golden-lib
  image/mkosi.initrd.conf/mkosi.extra/usr/lib/arbella-os/factory-reset-confirm
  image/mkosi.initrd.conf/mkosi.extra/usr/lib/arbella-os/luks-bootstrap-key
  image/mkosi.initrd.conf/mkosi.extra/usr/lib/arbella-os/luks-bootstrap-persist
  image/mkosi.initrd.conf/mkosi.extra/usr/lib/arbella-os/usr-repair
  image/mkosi.initrd.conf/mkosi.extra/usr/lib/arbella-os/ventoy-attach
  image/tests/fake-aws
)
exec shellcheck -x "${files[@]}"
