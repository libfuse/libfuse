#!/usr/bin/env bash
# GROUP: examples quick passthrough

. "$TEST_LIB/common.sh"

if [ "$FUSE_URING_ENABLE" != 1 ]; then
	_notrun "passthrough_reactor_ll needs io-uring (run-tests.py --io-uring)"
fi

# FUSE_URING_ZERO_COPY=1 requires kernel support and CAP_SYS_ADMIN.
options="source=$TEST_SRC,cache=never"
if [ "$FUSE_URING_ZERO_COPY" = 1 ]; then
	options="$options,zero_copy"
elif [ "$FUSE_URING_BUFPOOL" = 1 ]; then
	options="$options,bufpool"
fi

# Compare several requests in each direction against the backing files.
head -c 1M /dev/urandom >"$TEST_SRC/input"
fuse_mount passthrough_reactor_ll -d -o "$options" >/dev/null

mkdir "$TEST_MNT/dir"
dd if="$TEST_MNT/input" of="$TEST_MNT/dir/output" bs=128k conv=fsync status=none
_assert_file_eq "$TEST_SRC/input" "$TEST_SRC/dir/output"

mv "$TEST_MNT/dir/output" "$TEST_MNT/result"
_assert_listdir "$TEST_MNT" dir input result
_assert_file_eq "$TEST_SRC/input" "$TEST_SRC/result"
truncate -s 4096 "$TEST_MNT/result"
_assert_eq "$(stat -c %s "$TEST_SRC/result")" 4096 "backing file size after truncate"
unlink "$TEST_MNT/result"
rmdir "$TEST_MNT/dir"
_assert_listdir "$TEST_SRC" input
fuse_umount

if [ "$FUSE_URING_ZERO_COPY" = 1 ]; then
	for operation in read write; do
		if ! grep -q "zero_copy $operation index=" "$(fuse_fs_log)"; then
			_fail "passthrough_reactor_ll did not use zero_copy for $operation"
		fi
	done
fi
