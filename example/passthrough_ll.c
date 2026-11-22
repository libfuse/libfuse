/*
  FUSE: Filesystem in Userspace
  Copyright (C) 2001-2007  Miklos Szeredi <miklos@szeredi.hu>

  This program can be distributed under the terms of the GNU GPLv2.
  See the file GPL2.txt.
*/

/** @file
 *
 * This file system mirrors the existing file system hierarchy of the
 * system, starting at the root file system. This is implemented by
 * just "passing through" all requests to the corresponding user-space
 * libc functions. In contrast to passthrough.c and passthrough_fh.c,
 * this implementation uses the low-level API. Its performance should
 * be the least bad among the three.
 *
 * When writeback caching is enabled (-o writeback mount option), it
 * is only possible to write to files for which the mounting user has
 * read permissions. This is because the writeback cache requires the
 * kernel to be able to issue read requests for all files (which the
 * passthrough filesystem cannot satisfy if it can't read the file in
 * the underlying filesystem).
 *
 * Compile with:
 *
 *     gcc -Wall passthrough_ll.c passthrough_ll_common.c \
 *         `pkg-config fuse3 --cflags --libs` -o passthrough_ll
 *
 * ## Source code ##
 * \include passthrough_ll.c
 * \include passthrough_ll_common.c
 */

#define _GNU_SOURCE
#define FUSE_USE_VERSION FUSE_MAKE_VERSION(3, 19)

#include "passthrough_ll_common.h"

int main(int argc, char *argv[])
{
	struct lo_data lo = { .args = FUSE_ARGS_INIT(argc, argv) };
	int ret;

	ret = lo_setup(&lo);
	if (ret || lo.opts.show_help || lo.opts.show_version)
		goto out;

	lo.se = fuse_session_new(&lo.args, &lo_oper, sizeof(lo_oper), &lo);
	ret = lo_mount(&lo);
	if (ret)
		goto out;

	ret = lo_loop(&lo);
	fuse_session_unmount(lo.se);
out:
	lo_cleanup(&lo);
	return ret ? 1 : 0;
}
