#!/usr/bin/env bash
# GROUP: ctests
# Unit-test the fuse_loop_config setters; no mount.

_fuse_no_mount_needed=1
. "$TEST_LIB/common.sh"

"$FUSE_TEST_BIN_DIR/test_loop_config"
