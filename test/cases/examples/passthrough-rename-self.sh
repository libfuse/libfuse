#!/usr/bin/env bash
# GROUP: examples passthrough
# Issue #1686: a rename of a name onto itself never got a reply.

. "$TEST_LIB/common.sh"

# FreeBSD fails the rename with ENOENT, as the file is gone.
_require_linux "a rename source from the dentry cache"

# passthrough requires auto_cache to retain the entry timeout.
fuse_mount passthrough -o auto_cache,entry_timeout=30 >/dev/null

file=$TEST_TMP/f
echo a >"$TEST_MNT$file"

# Without rm, the kernel sees the same file twice and skips the rename.
rm "$file"
python3 -c 'import os, sys; os.rename(sys.argv[1], sys.argv[1])' "$TEST_MNT$file"

fuse_umount
