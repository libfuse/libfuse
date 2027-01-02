#!/usr/bin/env bash
# GROUP: mount serial
#
# Run setuid fuservicemount3 as nobody after kmsg_setup refuses the user's
# /dev/kmsg open. Check for that open error on stderr.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"
. "$TEST_LIB/kmsg.sh"
. "$TEST_LIB/service.sh"

_require_binary util/fuservicemount3
_require_binary test/test_service

kmsg_setup

helper=$TEST_WORKDIR/fuservicemount3
kmsg_install_helper "$FUSE_UTIL_DIR/fuservicemount3" "$helper"

service_setup "test-kmsg-$$"

# FUSE_KERN_DEVICE goes to the helper only, not to the test_service server
service_helper=(env FUSE_KERN_DEVICE=/dev/kmsg
	"${kmsg_run_as[@]}" "$helper")

# service_mount leaves the helper's stderr on ours; the server logs to
# service_log, so this capture holds only what the helper printed
helper_log=$TEST_LOGDIR/helper-kmsg.out
service_mount "$service_subtype" "$TEST_MNT" caps 2>"$helper_log"

if ! grep -qF ': /dev/kmsg: ' "$helper_log"; then
	cat "$helper_log" >&2
	_fail "helper stderr does not name the /dev/kmsg open failure"
fi
