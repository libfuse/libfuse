/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2001-2007  Miklos Szeredi <miklos@szeredi.hu>
 *
 * Chunked slab allocator for high-level FUSE node cache.
 *
 * Allocates anonymous memory in multi-page chunks (default 2 MiB) and carves
 * page-sized slabs lazily from each chunk. When an individual page slab
 * becomes empty, its physical pages are released via madvise() without
 * splitting the VMA, and the page index is kept in chunk metadata for reuse.
 * A chunk is unmapped as a whole once all of its page slabs become inactive.
 *
 * This program can be distributed under the terms of the GNU LGPLv2.
 * See the file LGPL2.txt
 */

#define _GNU_SOURCE

#include "fuse_config.h"
#include "fuse_log.h"
#include "node_slab.h"

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define FUSE_NODE_SLAB 1

#ifndef MAP_ANONYMOUS
#undef FUSE_NODE_SLAB
#endif

/* Target chunk size (2 MiB = 512 x 4 KiB pages on x86_64) */
#define NODE_SLAB_CHUNK_BYTES (2UL * 1024UL * 1024UL)

static inline void slab_list_init(struct fuse_slab_list *list)
{
	list->next = list;
	list->prev = list;
}

static inline int slab_list_empty(const struct fuse_slab_list *head)
{
	return head->next == head;
}

static inline void slab_list_add(struct fuse_slab_list *entry,
				 struct fuse_slab_list *prev,
				 struct fuse_slab_list *next)
{
	next->prev = entry;
	entry->next = next;
	entry->prev = prev;
	prev->next = entry;
}

static inline void slab_list_add_head(struct fuse_slab_list *entry,
				      struct fuse_slab_list *head)
{
	slab_list_add(entry, head, head->next);
}

static inline void slab_list_add_tail(struct fuse_slab_list *entry,
				      struct fuse_slab_list *head)
{
	slab_list_add(entry, head->prev, head);
}

static inline void slab_list_del(struct fuse_slab_list *entry)
{
	struct fuse_slab_list *prev = entry->prev;
	struct fuse_slab_list *next = entry->next;

	next->prev = prev;
	prev->next = next;
}

#ifdef FUSE_NODE_SLAB

struct node_slab_chunk {
	struct fuse_slab_list list; /* must be the first member */
	char *base;
	size_t next_uninit;
	size_t active_slabs;
	size_t empty_count;
	uint32_t empty_pages[];
};

struct node_slab {
	struct fuse_slab_list list; /* must be the first member */
	struct fuse_slab_list freelist;
	struct node_slab_chunk *chunk;
	int used;
};

static inline struct node_slab *list_to_slab(struct fuse_slab_list *head)
{
	return (struct node_slab *)head;
}

static inline struct node_slab_chunk *list_to_chunk(struct fuse_slab_list *head)
{
	return (struct node_slab_chunk *)head;
}

static inline struct node_slab *node_to_slab(const struct fuse_node_slab_pool *pool,
					     void *node)
{
	uintptr_t mask = ~((uintptr_t)pool->pagesize - 1);

	return (struct node_slab *)(((uintptr_t)node) & mask);
}

static void discard_slab_range(struct fuse_node_slab_pool *pool,
			       void *addr, size_t len)
{
#ifdef HAVE_MADVISE
	int res = 0;

#if defined(__linux__) && defined(MADV_DONTNEED)
	res = madvise(addr, len, MADV_DONTNEED);
#elif defined(MADV_FREE)
	res = madvise(addr, len, MADV_FREE);
#elif defined(MADV_DONTNEED)
	res = madvise(addr, len, MADV_DONTNEED);
#else
	(void)addr;
	(void)len;
#endif
	if (res == -1) {
		if (pool->madvise_failures == 0)
			fuse_log(FUSE_LOG_WARNING,
				 "fuse warning: madvise(%p, %zu) failed: %s\n",
				 addr, len, strerror(errno));
		pool->madvise_failures++;
	}
#else
	(void)pool;
	(void)addr;
	(void)len;
#endif
}

static struct node_slab_chunk *alloc_slab_chunk(struct fuse_node_slab_pool *pool)
{
	void *mem;
	struct node_slab_chunk *chunk;
	size_t meta_size;

	meta_size = sizeof(*chunk) +
		    pool->chunk_pages * sizeof(chunk->empty_pages[0]);
	chunk = malloc(meta_size);
	if (chunk == NULL)
		return NULL;

	mem = mmap(NULL, pool->chunk_size, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED) {
		free(chunk);
		return NULL;
	}

	chunk->base = (char *)mem;
	chunk->next_uninit = 0;
	chunk->active_slabs = 0;
	chunk->empty_count = 0;
	slab_list_add_tail(&chunk->list, &pool->avail_chunks);

	return chunk;
}

static int free_slab_chunk(struct fuse_node_slab_pool *pool,
			   struct node_slab_chunk *chunk,
			   bool destroying)
{
	slab_list_del(&chunk->list);
	if (munmap(chunk->base, pool->chunk_size) == -1) {
		fuse_log(FUSE_LOG_WARNING,
			 "fuse warning: munmap(%p) failed: %s\n",
			 chunk->base, strerror(errno));
		discard_slab_range(pool, chunk->base, pool->chunk_size);
		if (!destroying) {
			chunk->next_uninit = 0;
			chunk->empty_count = 0;
			slab_list_add_tail(&chunk->list, &pool->avail_chunks);
		}
		return -1;
	}
	free(chunk);
	return 0;
}

static int alloc_slab(struct fuse_node_slab_pool *pool)
{
	struct node_slab_chunk *chunk;
	struct node_slab *slab;
	size_t page_idx;
	char *mem;
	char *start;
	size_t i;

	if (slab_list_empty(&pool->avail_chunks)) {
		if (alloc_slab_chunk(pool) == NULL)
			return -1;
	}

	chunk = list_to_chunk(pool->avail_chunks.next);
	if (chunk->empty_count > 0)
		page_idx = chunk->empty_pages[--chunk->empty_count];
	else
		page_idx = chunk->next_uninit++;

	if (chunk->empty_count == 0 && chunk->next_uninit == pool->chunk_pages) {
		slab_list_del(&chunk->list);
		slab_list_add_tail(&chunk->list, &pool->full_chunks);
	}

	mem = chunk->base + page_idx * pool->pagesize;
	slab = (struct node_slab *)mem;
	slab->chunk = chunk;
	slab_list_init(&slab->freelist);
	slab->used = 0;

	start = mem + pool->pagesize - pool->nodes_per_slab * pool->node_size;
	for (i = 0; i < pool->nodes_per_slab; i++) {
		struct fuse_slab_list *n;

		n = (struct fuse_slab_list *)(start + i * pool->node_size);
		slab_list_add_tail(n, &slab->freelist);
	}

	chunk->active_slabs++;
	slab_list_add_tail(&slab->list, &pool->partial_slabs);

	return 0;
}

static void free_slab(struct fuse_node_slab_pool *pool, struct node_slab *slab)
{
	struct node_slab_chunk *chunk = slab->chunk;
	size_t page_idx = (size_t)((char *)slab - chunk->base) / pool->pagesize;
	bool was_full = (chunk->empty_count == 0 &&
			 chunk->next_uninit == pool->chunk_pages);

	slab_list_del(&slab->list);
	assert(chunk->active_slabs > 0);
	chunk->active_slabs--;

	if (chunk->active_slabs == 0) {
		free_slab_chunk(pool, chunk, false);
		return;
	}

	/*
	 * Discard physical pages before recording the free page index in heap
	 * metadata so the slab page itself is not touched again until reused.
	 */
	discard_slab_range(pool, slab, pool->pagesize);
	assert(chunk->empty_count < pool->chunk_pages);
	chunk->empty_pages[chunk->empty_count++] = (uint32_t)page_idx;

	if (was_full) {
		slab_list_del(&chunk->list);
		slab_list_add_head(&chunk->list, &pool->avail_chunks);
	}
}

void fuse_node_slab_init(struct fuse_node_slab_pool *pool, size_t node_size)
{
	long ps = sysconf(_SC_PAGESIZE);
	size_t align = sizeof(void *);

	memset(pool, 0, sizeof(*pool));
	pool->pagesize = (ps > 0) ? (size_t)ps : 4096UL;

	if (node_size < sizeof(struct fuse_slab_list))
		node_size = sizeof(struct fuse_slab_list);
	pool->node_size = (node_size + align - 1) & ~(align - 1);

	if (pool->pagesize > sizeof(struct node_slab))
		pool->nodes_per_slab =
			(pool->pagesize - sizeof(struct node_slab)) /
			pool->node_size;
	else
		pool->nodes_per_slab = 0;

	pool->chunk_pages = NODE_SLAB_CHUNK_BYTES / pool->pagesize;
	if (pool->chunk_pages == 0)
		pool->chunk_pages = 1;
	pool->chunk_size = pool->chunk_pages * pool->pagesize;

	slab_list_init(&pool->partial_slabs);
	slab_list_init(&pool->full_slabs);
	slab_list_init(&pool->avail_chunks);
	slab_list_init(&pool->full_chunks);
}

void *fuse_node_slab_alloc(struct fuse_node_slab_pool *pool)
{
	struct node_slab *slab;
	struct fuse_slab_list *node;

	if (pool->nodes_per_slab == 0)
		return calloc(1, pool->node_size);

	if (slab_list_empty(&pool->partial_slabs)) {
		if (alloc_slab(pool) != 0)
			return NULL;
	}

	slab = list_to_slab(pool->partial_slabs.next);
	slab->used++;
	node = slab->freelist.next;
	slab_list_del(node);
	if (slab_list_empty(&slab->freelist)) {
		slab_list_del(&slab->list);
		slab_list_add_tail(&slab->list, &pool->full_slabs);
	}
	memset(node, 0, pool->node_size);

	return node;
}

void fuse_node_slab_free(struct fuse_node_slab_pool *pool, void *node)
{
	struct node_slab *slab;
	struct fuse_slab_list *n;

	if (pool->nodes_per_slab == 0) {
		free(node);
		return;
	}

	slab = node_to_slab(pool, node);
	n = (struct fuse_slab_list *)node;

	assert(slab->used > 0);
	slab->used--;
	if (slab->used) {
		if (slab_list_empty(&slab->freelist)) {
			slab_list_del(&slab->list);
			slab_list_add_head(&slab->list, &pool->partial_slabs);
		}
		slab_list_add_head(n, &slab->freelist);
	} else {
		free_slab(pool, slab);
	}
}

void fuse_node_slab_destroy(struct fuse_node_slab_pool *pool)
{
	struct fuse_slab_list retry;
	bool progress;

	assert(slab_list_empty(&pool->partial_slabs));
	assert(slab_list_empty(&pool->full_slabs));
	assert(slab_list_empty(&pool->full_chunks));

	slab_list_init(&retry);

	/*
	 * Retry unmapping chunks as long as progress is made: unmapping edge
	 * chunks can turn previously-interior merged chunks into standalone
	 * VMAs that can then be unmapped even at vm.max_map_count.
	 */
	do {
		progress = false;
		while (!slab_list_empty(&pool->avail_chunks)) {
			struct node_slab_chunk *chunk =
				list_to_chunk(pool->avail_chunks.next);

			assert(chunk->active_slabs == 0);
			if (free_slab_chunk(pool, chunk, true) == 0)
				progress = true;
			else
				slab_list_add_tail(&chunk->list, &retry);
		}
		while (!slab_list_empty(&retry)) {
			struct fuse_slab_list *entry = retry.next;

			slab_list_del(entry);
			slab_list_add_tail(entry, &pool->avail_chunks);
		}
	} while (progress && !slab_list_empty(&pool->avail_chunks));

	/*
	 * If munmap() still fails with no further progress, physical pages
	 * have already been discarded via madvise(); free chunk metadata to
	 * avoid heap leaks.
	 */
	while (!slab_list_empty(&pool->avail_chunks)) {
		struct node_slab_chunk *chunk =
			list_to_chunk(pool->avail_chunks.next);

		slab_list_del(&chunk->list);
		free(chunk);
	}

	assert(slab_list_empty(&pool->avail_chunks));
	assert(slab_list_empty(&pool->full_chunks));
}

void fuse_node_slab_get_stats(const struct fuse_node_slab_pool *pool,
			      struct fuse_node_slab_stats *st)
{
	const struct fuse_slab_list *curr;

	memset(st, 0, sizeof(*st));
	st->madvise_failures = pool->madvise_failures;

	for (curr = pool->partial_slabs.next; curr != &pool->partial_slabs;
	     curr = curr->next)
		st->partial_slabs++;

	for (curr = pool->full_slabs.next; curr != &pool->full_slabs;
	     curr = curr->next)
		st->full_slabs++;

	for (curr = pool->avail_chunks.next; curr != &pool->avail_chunks;
	     curr = curr->next) {
		const struct node_slab_chunk *chunk =
			(const struct node_slab_chunk *)curr;

		st->avail_chunks++;
		st->empty_pages += chunk->empty_count;
		st->active_slabs += chunk->active_slabs;
	}

	for (curr = pool->full_chunks.next; curr != &pool->full_chunks;
	     curr = curr->next) {
		const struct node_slab_chunk *chunk =
			(const struct node_slab_chunk *)curr;

		st->full_chunks++;
		st->empty_pages += chunk->empty_count;
		st->active_slabs += chunk->active_slabs;
	}
}

#else

void fuse_node_slab_init(struct fuse_node_slab_pool *pool, size_t node_size)
{
	memset(pool, 0, sizeof(*pool));
	pool->node_size = node_size;
	slab_list_init(&pool->partial_slabs);
	slab_list_init(&pool->full_slabs);
	slab_list_init(&pool->avail_chunks);
	slab_list_init(&pool->full_chunks);
}

void *fuse_node_slab_alloc(struct fuse_node_slab_pool *pool)
{
	return calloc(1, pool->node_size);
}

void fuse_node_slab_free(struct fuse_node_slab_pool *pool, void *node)
{
	(void)pool;
	free(node);
}

void fuse_node_slab_destroy(struct fuse_node_slab_pool *pool)
{
	(void)pool;
}

void fuse_node_slab_get_stats(const struct fuse_node_slab_pool *pool,
			      struct fuse_node_slab_stats *st)
{
	(void)pool;
	memset(st, 0, sizeof(*st));
}

#endif
