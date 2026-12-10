#!/bin/sh
. /etc/os-release &&
if [ -n "${ANDROID_PATCH}" ]; then
	groupadd -g 3003 inet && usermod -a -G inet root && usermod -g inet -ou 0 daemon && usermod -g inet -ou 0 _apt
fi &&
# use qemu-user >= 8.0.0 which fixes https://gitlab.com/qemu-project/qemu/-/issues/866
echo "\
Package: *
Pin: release n=trixie
Pin-Priority: 1

Package: qemu-user
Pin: release n=trixie
Pin-Priority: 990" > /etc/apt/preferences.d/qemu &&
# MIRROR_URL / SECURITY_MIRROR_URL 留空时回落到官方源
mirror_url="${MIRROR_URL:-http://deb.debian.org/debian/}"
security_mirror_url="${SECURITY_MIRROR_URL:-http://deb.debian.org/debian-security/}" &&
echo "deb $mirror_url trixie main
deb $mirror_url $VERSION_CODENAME main
deb $security_mirror_url $VERSION_CODENAME-security main
deb $mirror_url bullseye main
" > /etc/apt/sources.list &&
rm -rf /etc/apt/sources.list.d
