#!/usr/bin/env bash
# GROUP: examples passthrough
# Three processes wait in flock() for a lock that this script holds. After the
# unlock each of them has to get the lock.

. "$TEST_LIB/common.sh"

_require_prog flock
_require_cap FUSE_CAP_FLOCK_LOCKS

nr_waiters=3
waiter_pids=()

# Each waiter occupies a queue entry, the unlock needs a free one.
fuse_mount passthrough_reactor_ll -d \
	-o "source=$TEST_SRC,cache=never,flock,io_uring_q_depth=8" >/dev/null

exec 9>"$TEST_MNT/lock"
flock 9
for ((waiter = 0; waiter < nr_waiters; waiter++)); do
	flock "$TEST_MNT/lock" sh -c "echo locked >>'$TEST_TMP/locked'" &

	# $! is the PID of the flock just started
	waiter_pids+=($!)
done

# One SETLKW request of this script and one of each waiter.
nr_requests=$((nr_waiters + 1))
if ! _wait_for 10 "[ \$(grep -c 'opcode: SETLKW' '$(fuse_fs_log)') -eq $nr_requests ]"; then
	_fail "the lock requests did not reach the filesystem"
fi
if [ -e "$TEST_TMP/locked" ]; then
	_fail "a waiter got the lock before the unlock"
fi

flock -u 9
for pid in "${waiter_pids[@]}"; do
	wait "$pid"
done
_assert_eq "$(grep -c locked "$TEST_TMP/locked")" "$nr_waiters" "waiters with the lock"

exec 9>&-
fuse_umount
