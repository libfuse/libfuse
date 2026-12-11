#!/usr/bin/env bash
# GROUP: ctests quick
# A file system that passes the max_idle_threads of fuse_parse_cmdline()
# (UINT_MAX by default) in the struct fuse_loop_config of libfuse 3.2 to 3.11
# runs several worker threads.

FS_NAME=test/test_max_threads_v1
FS_OPTS=

. "$TEST_LIB/max-threads.sh"
