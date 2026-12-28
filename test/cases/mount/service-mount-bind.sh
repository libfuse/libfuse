#!/usr/bin/env bash
# GROUP: mount
#
# The fuse server chooses the mount flags, so fuservicemount3 has to refuse a
# bind mount, also when root runs it.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

_require_linux "fuservicemount3"
_require_root
_require_fuse_device
_require_binary util/fuservicemount3
_require_binary test/test_service

. "$TEST_LIB/service.sh"

service_setup "test-bind-$$"

service_mount "$service_subtype" "$TEST_MNT" mount-bind "$TEST_MNT"
_assert_eq "$(service_result mount)" EINVAL "bind mount as root"
