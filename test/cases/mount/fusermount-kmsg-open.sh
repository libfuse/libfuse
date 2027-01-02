#!/usr/bin/env bash
# GROUP: mount serial
#
# Run setuid fusermount3 as nobody after kmsg_setup refuses the user's
# /dev/kmsg open. Check for a nonzero exit and that open error on stderr.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"
. "$TEST_LIB/kmsg.sh"

_require_binary util/fusermount3

kmsg_setup

helper=$TEST_WORKDIR/fusermount3
kmsg_install_helper "$FUSE_UTIL_DIR/fusermount3" "$helper"

_check fuse_test_fusermount_kmsg_open "$helper" "$TEST_MNT" \
	"$kmsg_uid" "$kmsg_gid"
