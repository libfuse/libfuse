#!/usr/bin/env bash
# GROUP: mount
#
# The fuservicemount3 exit status reports whether the mount persists, not the
# code the fuse server chose for its goodbye: a goodbye before any mount
# fails, code 2 keeps its fallback meaning for mount.fuse3, any other code
# becomes a plain failure, and a goodbye after a successful mount succeeds.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

_require_linux "fuservicemount3"
_require_root
_require_fuse_device
_require_binary util/fuservicemount3
_require_binary test/test_service

. "$TEST_LIB/service.sh"

service_setup "test-bye-status-$$"

service_mount "$service_subtype" "$TEST_MNT" bye 0
_assert_ne "$service_helper_rc" 0 "goodbye 0 without a mount"

service_mount "$service_subtype" "$TEST_MNT" bye 2
_assert_eq "$service_helper_rc" 2 "goodbye 2 without a mount"

service_mount "$service_subtype" "$TEST_MNT" bye 7
_assert_eq "$service_helper_rc" 1 "goodbye 7 without a mount"

service_mount "$service_subtype" "$TEST_MNT" mount dir
_assert_eq "$(service_result mount)" 0 "mount before goodbye 0"
_assert_fstype "$TEST_MNT" "fuse.$service_subtype" fuse
_assert_eq "$service_helper_rc" 0 "goodbye 0 after a successful mount"
umount "$TEST_MNT"
