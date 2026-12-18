/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2001-2007  Miklos Szeredi <miklos@szeredi.hu>
 *
 * Chunked slab allocator for high-level FUSE node cache.
 *
 * This program can be distributed under the terms of the GNU LGPLv2.
 * See the file LGPL2.txt
 */

#ifndef FUSE_NODE_SLAB_H_
#define FUSE_NODE_SLAB_H_

#include <stddef.h>
#include <stdint.h>

struct fuse_slab_list {
	struct fuse_slab_list *next;
	struct fuse_slab_list *prev;
};

struct fuse_node_slab_pool {
	size_t pagesize;
	size_t node_size;
	size_t nodes_per_slab;
	size_t chunk_pages;
	size_t chunk_size;
	struct fuse_slab_list partial_slabs;
	struct fuse_slab_list full_slabs;
	struct fuse_slab_list avail_chunks;
	struct fuse_slab_list full_chunks;
	uint64_t madvise_failures;
};

struct fuse_node_slab_stats {
	size_t partial_slabs;
	size_t full_slabs;
	size_t avail_chunks;
	size_t full_chunks;
	size_t empty_pages;
	size_t active_slabs;
	uint64_t madvise_failures;
};

void fuse_node_slab_init(struct fuse_node_slab_pool *pool, size_t node_size);
void *fuse_node_slab_alloc(struct fuse_node_slab_pool *pool);
void fuse_node_slab_free(struct fuse_node_slab_pool *pool, void *node);
void fuse_node_slab_destroy(struct fuse_node_slab_pool *pool);
void fuse_node_slab_get_stats(const struct fuse_node_slab_pool *pool,
			      struct fuse_node_slab_stats *st);

#endif /* FUSE_NODE_SLAB_H_ */
