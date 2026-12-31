#!/usr/bin/env bash
# GROUP: mount quick
#
# fusermount3 runs mount(8) as root to update /run/mount/utab. This test checks
# that it drops "x-mount.*" options of a normal user and keeps other "x-*" ones.

. "$TEST_LIB/common.sh"

_require_linux "/run/mount/utab"
[ -e /run/mount/utab ] || _notrun "no /run/mount/utab on this host"
_require_nonroot

fuse_mount hello -o x-fuse-a,x-mount.mkdir=0700,x-fuse-b >/dev/null

utab=$(grep -F "TARGET=$TEST_MNT " /run/mount/utab) ||
	_fail "$TEST_MNT is not in /run/mount/utab"
case $utab in
*x-mount.*) _fail "x-mount option passed to mount(8): $utab" ;;
*x-fuse-a,x-fuse-b*) ;;
*) _fail "x- options lost: $utab" ;;
esac

fuse_umount
