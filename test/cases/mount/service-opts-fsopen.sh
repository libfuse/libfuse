#!/usr/bin/env bash
# GROUP: mount
#
# fuservicemount3 applies the source and the mount options that the fuse
# server sent before its fsopen command when it mounts through fsopen:
# blksize=notanumber fails the mount with EINVAL, and max_read=12345 shows
# up in the superblock options of the mount.
#
# On a kernel without the new mount API the helper falls back to mount(2),
# which passes the options as mount data and rejects the invalid option too,
# so only a kernel with the new mount API exercises the fsopen path here.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

_require_linux "fuservicemount3"
_require_root
_require_fuse_device
_require_binary util/fuservicemount3
_require_binary test/test_service

. "$TEST_LIB/service.sh"

service_setup "test-opts-fsopen-$$"

# The runner would flag the expected fsconfig error as suspicious output
fuse_allow_output 'fuse: fsconfig SET_STRING blksize=notanumber failed:.*'

# blksize is a u32 in the kernel fuse parser, a non-number gives EINVAL
service_mount "$service_subtype" "$TEST_MNT" mount-options-fsopen \
	"$TEST_MNT" blksize=notanumber
_assert_eq "$(service_result mount)" EINVAL \
	"invalid option sent before fsopen"

service_mount "$service_subtype" "$TEST_MNT" mount-options-fsopen \
	"$TEST_MNT" max_read=12345
_assert_eq "$(service_result mount)" 0 "valid option sent before fsopen"
_assert_super_opt "$TEST_MNT" max_read=12345
umount "$TEST_MNT"
