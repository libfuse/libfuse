#!/usr/bin/env bash
# GROUP: examples passthrough
#
# With FUSE_OPEN_ATOMIC, open(2) of a name that the kernel has not cached
# reaches passthrough_hp as one OPEN_ATOMIC request, in place of LOOKUP
# followed by OPEN or CREATE.

. "$TEST_LIB/common.sh"

_require_linux "FUSE_OPEN_ATOMIC"
_require_prog dd

echo old >"$TEST_SRC/old"
echo x >"$TEST_SRC/exist"
echo x >"$TEST_SRC/excl"
ln -s old "$TEST_SRC/link"

fuse_mount_at "$TEST_MNT" passthrough_hp --foreground --debug --debug-fuse \
	"$TEST_SRC" >/dev/null
log=$(fuse_fs_log)

# The daemon logs each request before it replies, so the log covers every
# request of a system call once that call returns.
_requests()
{
	grep -cE -- "opcode: $1 \(" "$log" || true
}

# _expect_requests <label> <opcode>=<count>... -- <command>...
# Run <command> and check how many requests of each <opcode> it sent.
_expect_requests()
{
	local label=$1 spec op want i=0
	local specs=() before=()

	shift
	while [ "$1" != "--" ]; do
		specs+=("$1")
		shift
	done
	shift
	for spec in "${specs[@]}"; do
		before+=("$(_requests "${spec%%=*}")")
	done
	"$@"
	for spec in "${specs[@]}"; do
		op=${spec%%=*}
		want=${spec#*=}
		_assert_eq "$(($(_requests "$op") - before[i]))" "$want" \
			"$label: $op requests"
		i=$((i + 1))
	done
}

_read()
{
	cat "$1" >"$TEST_TMP/out"
}

_append()
{
	echo "$2" >>"$1"
}

# O_CREAT | O_EXCL | O_WRONLY, without O_TRUNC
_create_excl()
{
	echo "$2" | dd of="$1" conv=excl,notrunc status=none
}

lookups=$(_requests LOOKUP)
_read "$TEST_MNT/old"
[ "$(_requests OPEN_ATOMIC)" -gt 0 ] ||
	_notrun "FUSE_OPEN_ATOMIC needs a newer kernel"
_assert_eq "$(_requests LOOKUP)" "$lookups" "LOOKUP requests for old"
_assert_eq "$(cat "$TEST_TMP/out")" old "content of old"

# An uncached O_TRUNC open sends LOOKUP first, with FUSE_CAP_ATOMIC_O_TRUNC
# on by default, so these opens append.
_expect_requests "create" OPEN_ATOMIC=1 LOOKUP=0 CREATE=0 OPEN=0 -- \
	_append "$TEST_MNT/new" new
_assert_eq "$(cat "$TEST_SRC/new")" new "content of new"

_expect_requests "O_CREAT of an existing file" OPEN_ATOMIC=1 LOOKUP=0 \
	CREATE=0 OPEN=0 -- _append "$TEST_MNT/exist" y
_assert_eq "$(cat "$TEST_SRC/exist")" "$(printf 'x\ny')" "content of exist"

_expect_requests "O_EXCL create" OPEN_ATOMIC=1 LOOKUP=0 CREATE=0 OPEN=0 -- \
	_create_excl "$TEST_MNT/new-excl" new
_assert_eq "$(cat "$TEST_SRC/new-excl")" new "content of new-excl"

_expect_requests "O_EXCL of an existing file" OPEN_ATOMIC=1 LOOKUP=0 \
	CREATE=0 OPEN=0 -- \
	eval '! _create_excl "$TEST_MNT/excl" y 2>"$TEST_TMP/err"'
grep -q "File exists" "$TEST_TMP/err" ||
	_fail "O_EXCL of an existing file: $(cat "$TEST_TMP/err")"
_assert_eq "$(cat "$TEST_SRC/excl")" x "content of excl"

_expect_requests "missing name" OPEN_ATOMIC=1 LOOKUP=0 -- \
	_assert_errno ENOENT fuse_test_open_ro "$TEST_MNT/missing"
_expect_requests "cached missing name" OPEN_ATOMIC=0 LOOKUP=0 -- \
	_assert_errno ENOENT fuse_test_open_ro "$TEST_MNT/missing"

# The reply for link is the entry only. The kernel then follows it to the
# cached old, and opens old with OPEN.
_expect_requests "symlink" OPEN_ATOMIC=1 LOOKUP=0 READLINK=1 OPEN=1 -- \
	_read "$TEST_MNT/link"
_assert_eq "$(cat "$TEST_TMP/out")" old "content through link"

fuse_umount
