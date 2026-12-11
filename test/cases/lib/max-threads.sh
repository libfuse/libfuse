# lib/max-threads.sh - body for the max-threads-* cases.
#
# Caller sets FS_NAME and FS_OPTS before sourcing:
#   FS_NAME   test/test_max_threads | test/test_max_threads_v1
#   FS_OPTS   -o option list, empty for none
#
# Both file systems keep every lookup of a name that starts with "wait" in a
# worker thread until the name "release" is looked up, and print "blocked: N"
# when the Nth of them starts to wait. The multi-threaded loop starts another
# worker for a request that finds none idle, while it has fewer than
# max_threads, so WAITERS lookups started together have to be held at the same
# time.

. "$TEST_LIB/common.sh"

# Without it the kernel sends the lookups of one directory one at a time.
_require_cap FUSE_CAP_PARALLEL_DIROPS

WAITERS=4

fuse_mount "$FS_NAME" ${FS_OPTS:+-o "$FS_OPTS"} >/dev/null
log=$(fuse_fs_log)

waiting=()
for i in $(seq 1 "$WAITERS"); do
	[ -e "$TEST_MNT/wait$i" ] &
	waiting+=($!)
done

_wait_for 10 "grep -q '^blocked: $WAITERS\$' '$log'" ||
	_fail "$FS_NAME ${FS_OPTS:-without options}: the daemon held" \
	      "$(grep -c '^blocked: ' "$log") of $WAITERS lookups at once"

# A free worker answers this one, and the held lookups return.
[ -e "$TEST_MNT/release" ] || true
for p in "${waiting[@]}"; do
	wait "$p" || true
done

fuse_umount
