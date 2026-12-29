#!/usr/bin/env bash
# GROUP: mount quick
#
# This test replaces the parent directory of a mountpoint with a symlink while
# fusermount3 --sync-init waits for its caller, and checks that
# /run/mount/utab does not name the directory behind the symlink.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

_require_linux "/run/mount/utab"
if [ ! -e /run/mount/utab ]; then
	_notrun "no /run/mount/utab on this host"
fi
_require_fuse_device
_require_binary util/fusermount3
if [ "$FUSE_UID" != 0 ] && [ ! -u "$FUSE_UTIL_DIR/fusermount3" ]; then
	_notrun "$FUSE_UTIL_DIR/fusermount3 is not setuid"
fi

features=$("$FUSE_UTIL_DIR/fusermount3" --features=text)
case $features in
*FUSERMOUNT_FEATURE_SYNC_INIT*) ;;
*) _notrun "fusermount3 is built without --sync-init" ;;
esac

_check fuse_test_fusermount_sync_init_swap "$TEST_TMP"
