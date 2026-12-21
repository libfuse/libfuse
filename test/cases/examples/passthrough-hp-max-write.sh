#!/usr/bin/env bash
# GROUP: examples passthrough
# A max_write that is not a multiple of the page size: the kernel then asks
# for reads of max_write rounded up to a page, whose replies over io-uring
# used to be cut to max_write or refused.

. "$TEST_LIB/common.sh"

head -c 1048576 /dev/urandom >"$TEST_SRC/big"
mkdir "$TEST_SRC/dir"
for i in $(seq 1000); do
	: >"$TEST_SRC/dir/entry-$i-with-a-name-long-enough-to-fill-pages"
done

# 2.5 pages, so reads are asked for in 3; --nopassthrough: reads have to
# go through the daemon
fuse_mount_at "$TEST_MNT" passthrough_hp --foreground --nocache \
	--nopassthrough --max-write=$(($(getconf PAGESIZE) * 5 / 2)) \
	"$TEST_SRC" >/dev/null

_assert_file_eq "$TEST_MNT/big" "$TEST_SRC/big"
entries=("$TEST_MNT"/dir/*)
_assert_eq "${#entries[@]}" 1000 "entries listed"

fuse_umount
