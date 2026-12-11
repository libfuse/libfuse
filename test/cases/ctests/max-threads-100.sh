#!/usr/bin/env bash
# GROUP: ctests quick
# -o max_threads=100 lets the daemon run several worker threads.

FS_NAME=test/test_max_threads
FS_OPTS=max_threads=100

. "$TEST_LIB/max-threads.sh"
