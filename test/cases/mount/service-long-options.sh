#!/usr/bin/env bash
# GROUP: mount
#
# fuservicemount3 appends user_id and group_id to the mount options of the fuse
# server. It has to refuse the mount when the result is longer than a page,
# because the kernel would not see the appended values.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

_require_linux "fuservicemount3"
_require_root
_require_fuse_device
_require_binary util/fuservicemount3
_require_binary test/test_service

. "$TEST_LIB/service.sh"

service_setup "test-long-options-$$"

service_mount "$service_subtype" "$TEST_MNT" mount-long-options "$TEST_MNT"
_assert_eq "$(service_result mount)" EINVAL "mount options over one page"
