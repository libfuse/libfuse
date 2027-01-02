#!/usr/bin/env bash
# GROUP: mount
#
# fuservicemount3 installed setuid and run by an unprivileged user mounts only
# on a directory that user can write, opens only files that user can open,
# refuses a bind mount and the mount options that fusermount3 refuses, refuses
# to set a block size, and never offers fuseblk.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

_require_linux "fuservicemount3"
# Root installs the setuid copy and the socket
_require_root
_require_fuse_device
_require_binary util/fuservicemount3
_require_binary test/test_service
_require_prog setpriv
_require_prog findmnt
_require_prog losetup

user=nobody
uid=$(id -u "$user") || _notrun "no user $user"
gid=$(id -g "$user")
run_as=(setpriv --reuid="$uid" --regid="$gid" --clear-groups)

helper=$TEST_WORKDIR/fuservicemount3
case ",$(findmnt -n -o OPTIONS -T "$TEST_WORKDIR")," in
*,nosuid,*) _notrun "$TEST_WORKDIR is on a nosuid mount" ;;
esac
cp "$FUSE_UTIL_DIR/fuservicemount3" "$helper"
_at_exit "rm -f '$helper'"
chmod 4755 "$helper"
"${run_as[@]}" test -x "$helper" || _notrun "$user cannot reach $helper"

. "$TEST_LIB/service.sh"

service_setup "test-nonroot-$$"
service_helper=("${run_as[@]}" "$helper")
root_dir=$TEST_WORKDIR/root-mnt
mkdir -m 0755 "$root_dir"

chown "$uid" "$TEST_MNT"
service_mount "$service_subtype" "$TEST_MNT" mount dir
_assert_eq "$(service_result mount)" 0 "mount on a directory $user owns"
umount "$TEST_MNT"

service_mount "$service_subtype" "$root_dir" mount dir
_assert_eq "$(service_result mount)" EPERM \
	"mount on a directory owned by root"

service_mount "$service_subtype" "$TEST_MNT" mount-bind "$TEST_MNT"
_assert_eq "$(service_result mount)" EINVAL "bind mount as $user"

service_mount /etc/shadow "$TEST_MNT" open /etc/shadow
_assert_eq "$(service_result request)" EACCES "open /etc/shadow as $user"

# open() of /dev/kmsg depends on a capability and not on the file mode
if [ "$(cat /proc/sys/kernel/dmesg_restrict)" = 1 ]; then
	service_mount /dev/kmsg "$TEST_MNT" open /dev/kmsg
	_assert_eq "$(service_result request)" EPERM "open /dev/kmsg as $user"
fi

# $user can open the loop device, so EPERM comes from the block size check
truncate -s 1M "$TEST_WORKDIR/loop.img"
loop_dev=$(losetup -f --show "$TEST_WORKDIR/loop.img")
_at_exit "losetup -d '$loop_dev'"

# Without the restore, the host node stays world-writable after the test
loop_mode=$(stat -c %a "$loop_dev")
_at_exit "chmod $loop_mode '$loop_dev'"
chmod 0666 "$loop_dev"
service_mount "$loop_dev" "$TEST_MNT" open-bdev-size "$loop_dev"
_assert_eq "$(service_result request)" EPERM "set block size as $user"

service_mount "$service_subtype" "$TEST_MNT" mount-options "$TEST_MNT" \
	default_permissions,max_read=4096
_assert_eq "$(service_result mount)" 0 "mount options as $user"
umount "$TEST_MNT"
for opt in context=system_u:object_r:etc_t:s0 user_id=0 allow_other=; do
	service_mount "$service_subtype" "$TEST_MNT" mount-options \
		"$TEST_MNT" "max_read=4096,$opt"
	_assert_eq "$(service_result mount)" EPERM "option $opt as $user"
done

# allow_other depends on user_allow_other in the system fuse.conf
service_mount "$service_subtype" "$TEST_MNT" caps
case $(service_result caps) in
*" fuseblk=0") ;;
*) _fail "caps as $user: $(service_result caps)" ;;
esac
