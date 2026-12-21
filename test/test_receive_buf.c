/* SPDX-License-Identifier: GPL-2.0-only */

#define FUSE_USE_VERSION FUSE_MAKE_VERSION(3, 19)

#include "fuse_i.h"

#include <stdio.h>

#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))

static int check_capacity(size_t pagesize, size_t size)
{
	size_t offset = fuse_receive_buf_offset(pagesize);
	size_t allocated = fuse_receive_buf_size(size, pagesize);
	size_t headers = sizeof(struct fuse_in_header) + sizeof(struct fuse_write_in);
	size_t data_pages = size / pagesize + (size % pagesize != 0);

	/* A non-WRITE request can use the entire advertised buffer. */
	if (offset + headers != pagesize ||
	    allocated != (data_pages + 1) * pagesize ||
	    allocated < offset || allocated - offset < size) {
		fprintf(stderr, "pagesize=%zu size=%zu offset=%zu allocated=%zu\n",
			pagesize, size, offset, allocated);
		return 1;
	}
	return 0;
}

int main(void)
{
	const size_t pagesizes[] = { 4096, 16384, 65536 };

	for (size_t i = 0; i < ARRAY_SIZE(pagesizes); i++) {
		size_t page = pagesizes[i];
		size_t largest = (SIZE_MAX / page - 1) * page;

		if (check_capacity(page, (1U << 20) + FUSE_BUFFER_HEADER_SIZE) ||
		    check_capacity(page, (4U << 20) + FUSE_BUFFER_HEADER_SIZE) ||
		    check_capacity(page, page - 1) ||
		    check_capacity(page, page) ||
		    check_capacity(page, page + 1) ||
		    check_capacity(page, largest))
			return 1;

		/* Adding the extra page and rounding up can overflow independently. */
		if (fuse_receive_buf_size(largest + 1, page) ||
		    fuse_receive_buf_size(SIZE_MAX, page)) {
			fprintf(stderr, "missed overflow for page size %zu\n", page);
			return 1;
		}
	}

	return 0;
}
