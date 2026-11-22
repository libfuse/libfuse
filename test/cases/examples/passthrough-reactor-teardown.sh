#!/usr/bin/env bash
# GROUP: examples passthrough
# passthrough_reactor_ll has to exit with 0 if reads are in flight at umount
# or at SIGTERM.

. "$TEST_LIB/common.sh"

reader_pids=()

# Starts 4 readers and returns when each of them has read at least 10 MB.
start_readers()
{
	local reader pid

	reader_pids=()
	for reader in 1 2 3 4; do
		dd if="$TEST_MNT/input" of=/dev/null bs=128k 2>/dev/null &

		# $! is the PID of the dd just started
		reader_pids+=($!)
	done
	for pid in "${reader_pids[@]}"; do
		if ! _wait_for 10 "grep -Eq '^rchar: [0-9]{8,}' /proc/$pid/io"; then
			_fail "reader $pid does not get data"
		fi
	done
}

# expect_clean_exit <fs-index>
# Fails unless the daemon exits with 0. Reaps the readers.
expect_clean_exit()
{
	local idx=$1 pid status=0

	pid=$(fuse_fs_pid "$idx")
	if ! _wait_for 30 "! kill -0 $pid 2>/dev/null"; then
		fuse_dump_stacks "$pid"
		_fail "passthrough_reactor_ll still runs after 30s"
	fi
	wait "$pid" || status=$?

	# The EXIT trap must not signal a PID that is already reaped.
	FUSE_FS_PID[$idx]=
	_assert_eq "$status" 0 "exit status of passthrough_reactor_ll"

	# The readers were killed or lost their mount, any status is fine.
	wait "${reader_pids[@]}" || true
}

# Sparse, so that the readers do not reach the end of the file.
truncate -s 1T "$TEST_SRC/input"

# fusermount3 -u without -z refuses to unmount while the file is open.
fuse_mount passthrough_reactor_ll -o "source=$TEST_SRC,cache=never" >/dev/null
start_readers
"$FUSE_UTIL_DIR/fusermount3" -z -u "$TEST_MNT"
kill "${reader_pids[@]}"
expect_clean_exit 0

fuse_mount passthrough_reactor_ll -o "source=$TEST_SRC,cache=never" >/dev/null
start_readers
kill -TERM "$(fuse_fs_pid 1)"
expect_clean_exit 1
_assert_eq "$(mountinfo_field "$TEST_MNT" fstype)" "" "mount after SIGTERM"
