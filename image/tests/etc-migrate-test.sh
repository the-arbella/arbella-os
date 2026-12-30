#!/bin/bash
# os-etc-migrate 的测试（不要 root）：在临时根里摆出「旧镜像留下的 /etc」，跑 etc-migrate，核对哪些链接被删、哪些不动。
#   dir 路径（etc-dirs）：是链接就删（tmpfiles 的 d 接着建真目录）
#   copy 路径（etc-copies，4b Task 20）：只删指回 /usr/share/factory/etc 里同名文件的旧链接（旧策略的 L），
#     tmpfiles 的 C 只在目标不存在时才拷，不删它就永远是只读的链接（VM 165 从 base-4b 升上来，/etc/locale.conf 还指回 factory，
#     localed 写不进学校的语言）；指向别处的链接（timedatectl 写的 /etc/localtime → zoneinfo）、真文件都不动
#   bash image/tests/etc-migrate-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
mig=$here/mkosi.extra/usr/lib/arbella-os/etc-migrate
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
R=$tmp/root
mkdir -p "$R/usr/lib/arbella-os" "$R/usr/share/factory/etc/default" "$R/etc"
printf '/etc/default\n/etc/netplan\n' >"$R/usr/lib/arbella-os/etc-dirs"
printf '/etc/locale.conf\n/etc/localtime\n/etc/gdm3\n/etc/hostname\n/etc/vconsole.conf\n' >"$R/usr/lib/arbella-os/etc-copies"
ln -s /usr/share/factory/etc/default "$R/etc/default"
mkdir "$R/etc/netplan"
ln -s /usr/share/factory/etc/locale.conf "$R/etc/locale.conf"     # 旧策略的 L：要删
ln -s ../usr/share/zoneinfo/Asia/Bangkok "$R/etc/localtime"        # timedatectl 写的：不动
ln -s ../usr/share/factory/etc/vconsole.conf "$R/etc/vconsole.conf" # 相对写法的旧 L：也要删
mkdir "$R/etc/gdm3"                                                  # 已经是真目录：不动
echo arbella-os >"$R/etc/hostname"                                       # 真文件：不动
out=$(ARBELLA_OS_ETC_MIGRATE_ROOT=$R bash "$mig")
n=0 bad=0
t() { # t <描述> <条件…>
	n=$((n + 1))
	if "${@:2}"; then echo "ok   $1"; else
		echo "FAIL $1"
		bad=$((bad + 1))
	fi
}
t "dir 的旧链接删掉" test ! -e "$R/etc/default" -a ! -L "$R/etc/default"
t "dir 的真目录不动" test -d "$R/etc/netplan"
t "copy 指回 factory 的旧链接删掉" test ! -L "$R/etc/locale.conf"
t "copy 相对写法指回 factory 的旧链接删掉" test ! -L "$R/etc/vconsole.conf"
t "copy 指向别处的链接不动" test "$(readlink "$R/etc/localtime")" = ../usr/share/zoneinfo/Asia/Bangkok
t "copy 的真目录不动" test -d "$R/etc/gdm3"
t "copy 的真文件不动" test "$(cat "$R/etc/hostname")" = arbella-os
t "日志里写了删掉的 copy 链接" grep -q '/etc/locale.conf' <<<"$out"
# 没有 etc-copies（旧镜像生成的列表）时照旧只处理 dir
rm "$R/usr/lib/arbella-os/etc-copies"
ln -s /usr/share/factory/etc/default "$R/etc/default"
ARBELLA_OS_ETC_MIGRATE_ROOT=$R bash "$mig" >/dev/null
t "没有 etc-copies 时 dir 照常处理" test ! -L "$R/etc/default"

# refresh paths (/etc/skel): a real directory whose image part is renewed at every boot, beside what the school put there.
F=$R/usr/share/factory/etc/skel D=$R/etc/skel
run() { ARBELLA_OS_ETC_MIGRATE_ROOT=$R bash "$mig" 2>&1; }
image() { # image <version>: the image's skeleton
	rm -rf "$F"
	mkdir -p "$F/.config/app"
	echo "bashrc $1" >"$F/.bashrc"
	echo "conf $1" >"$F/.config/app/conf"
	: >"$F/.config/First Run"
	ln -s "target-$1" "$F/link"
	chmod 0750 "$F/.config/app"
	chmod 0600 "$F/.config/app/conf"
}
listing() { (cd "$1" && find . -mindepth 1 -printf '%P %y %m %l\n' -type f -exec cat {} \; | LC_ALL=C sort); }
echo /etc/skel >"$R/usr/lib/arbella-os/etc-refresh"
image 1
rm -rf "$D"
ln -s /usr/share/factory/etc/skel "$D"
run >/dev/null
t "refresh: the old link becomes a directory" test -d "$D" -a ! -L "$D"
t "refresh: with all the image has, types and modes kept" test "$(listing "$F")" = "$(listing "$D")"
mkdir "$D/Desktop"
echo rules >"$D/Desktop/rules.pdf"
echo own >"$D/.config/app/own"
ino=$(stat -c %i "$D/.bashrc")
run >/dev/null
t "refresh: what is the same is not written again" test "$(stat -c %i "$D/.bashrc")" = "$ino"
image 2
run >/dev/null
t "refresh: a new image's files take their place" test "$(cat "$D/.bashrc" "$D/.config/app/conf") $(readlink "$D/link")" = "bashrc 2
conf 2 target-2"
t "refresh: the school's files stay" test "$(cat "$D/Desktop/rules.pdf" "$D/.config/app/own")" = "rules
own"
t "refresh: nothing is left beside it" test ! -e "$D.os-new"
# Another type under the image's name: the image's wins, and nothing is written through a link.
mkdir "$tmp/away"
echo away >"$tmp/away/conf"
rm -rf "$D/.config/app" "$D/.bashrc" "$D/link"
ln -s "$tmp/away" "$D/.config/app"
mkdir -p "$D/.bashrc/x"
echo file >"$D/link"
chmod 0700 "$D"
run >/dev/null
rm -rf "$D/Desktop"
t "refresh: another type gives way to the image's" test "$(listing "$F")" = "$(listing "$D")"
t "refresh: the link's target is not touched" test "$(ls "$tmp/away") $(cat "$tmp/away/conf")" = "conf away"
t "refresh: the directory's own mode is the image's" test "$(stat -c %a "$D")" = "$(stat -c %a "$F")"
rm -rf "$D"
echo file >"$D"
run >/dev/null
t "refresh: a file in its place gives way too" test "$(listing "$F")" = "$(listing "$D")"
rm -rf "$D"
run >/dev/null
t "refresh: made where there is nothing" test "$(listing "$F")" = "$(listing "$D")"

# The power goes, or the disk is full, at every step: every file there is whole, an old or a new one, nothing else is
# there, the boot goes on, and the next one completes it.
shim=$tmp/shim
mkdir "$shim"
for c in cp mv rm mkdir sync chmod chown; do
	real=$(command -v "$c")
	cat >"$shim/$c" <<-EOF
		#!/bin/bash
		k=\$((\$(cat "$tmp/count") + 1))
		echo "\$k" >"$tmp/count"
		if [ "\$HOW" = cut ] && [ "\$k" = "\$AT" ]; then
			# half of the step is done
			case $c in cp) "$real" "\$@"; find "\${!#}" -type f -exec truncate -s 1 {} + ;; esac
			kill -9 "\$PPID"
			exit 1
		fi
		if [ "\$HOW" = full ] && [ "\$k" -ge "\$AT" ]; then
			case $c in
			cp) "$real" "\$@"; find "\${!#}" -type f -exec truncate -s 1 {} +; exit 1 ;;
			mkdir | sync) exit 1 ;;
			esac
		fi
		exec "$real" "\$@"
	EOF
	chmod +x "$shim/$c"
done
before() { # before <link|dir>: a computer with the first image, of the old kind or refreshed already
	rm -rf "$D" "$D.os-new"
	image 1
	if [ "$1" = link ]; then ln -s /usr/share/factory/etc/skel "$D"; else
		run >/dev/null
		echo own >"$D/own"
		rm "$D/link"
		mkdir "$D/link"
	fi
	image 2
}
sound() { # the skeleton can be used: still the old link, or files that are whole
	local f
	[ ! -L "$D" ] || { [ "$(readlink "$D")" = /usr/share/factory/etc/skel ] && return; }
	[ -d "$D" ] || return 1
	while IFS= read -r -d '' f; do
		case "${f#"$D"/}: $(cat "$f")" in
		'.bashrc: bashrc 1' | '.bashrc: bashrc 2' | '.config/app/conf: conf 1' | '.config/app/conf: conf 2') ;;
		'.config/First Run: ' | 'own: own') ;;
		*) return 1 ;;
		esac
	done < <(find "$D" -type f -print0)
	[ -f "$D/.bashrc" ] && [ -f "$D/.config/app/conf" ]
}
for how in cut full; do
	for from in link dir; do
		at=0 broken='' steps=0
		while at=$((at + 1)); do
			before "$from"
			echo 0 >"$tmp/count"
			rc=0
			HOW=$how AT=$at PATH=$shim:$PATH ARBELLA_OS_ETC_MIGRATE_ROOT=$R bash "$mig" >/dev/null 2>&1 || rc=$?
			[ "$(cat "$tmp/count")" -ge "$at" ] || break
			steps=$((steps + 1))
			sound || broken+=" $at:unsound"
			[ "$how" = cut ] || [ "$rc" = 0 ] || broken+=" $at:exit-$rc"
			[ "$how" = cut ] || [ ! -e "$D.os-new" ] || broken+=" $at:left-over"
			run >/dev/null
			rm -f "$D/own"
			[ "$(listing "$F")" = "$(listing "$D")" ] && [ ! -e "$D.os-new" ] || broken+=" $at:not-completed"
		done
		t "refresh: $how at each of $steps steps, from a $from${broken:+ (broken:$broken)}" test -z "$broken" -a "$steps" -gt 2
	done
done
echo "etc-migrate-test: $((n - bad))/$n 通过"
[ "$bad" = 0 ]
