/*
 * Unit tests for the high-level FUSE chunked node_slab allocator.
 *
 * No FUSE mount is needed; the tests exercise lib/node_slab.c directly to
 * verify lazy page carving, zero-initialization on reuse, pinned node
 * integrity, bounded VMA counts and RSS release under checkerboard
 * reclamation, random reclamation, multi-round chunk reuse, node-size
 * re-initialization, and complete cleanup on destroy (including fallback
 * mode when MAP_ANONYMOUS is unavailable).
 */

#include "fuse_config.h"
#include "node_slab.h"

#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(name, cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL: %s: assertion failed: %s\n", \
				(name), #cond); \
			exit(1); \
		} \
	} while (0)

#ifdef __linux__
struct proc_mem_info {
	uint64_t total_vmas;
	uint64_t exact_page_holes;
	uint64_t vm_rss_kb;
};

static void read_proc_mem_info(struct proc_mem_info *info, size_t pagesize)
{
	FILE *fp;
	char line[512];
	bool prev_anon_rw = false;
	uint64_t prev_end = 0;

	memset(info, 0, sizeof(*info));

	fp = fopen("/proc/self/maps", "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp)) {
			uint64_t start = 0;
			uint64_t end = 0;
			uint64_t offset = 0;
			uint64_t inode = 0;
			char perms[8] = { 0 };
			char dev[16] = { 0 };
			char path[256] = { 0 };
			bool is_anon_rw;
			int n;

			n = sscanf(line,
				   "%" SCNx64 "-%" SCNx64 " %7s %" SCNx64
				   " %15s %" SCNu64 " %255s",
				   &start, &end, perms, &offset, dev,
				   &inode, path);
			if (n < 6)
				continue;

			info->total_vmas++;
			is_anon_rw = (strcmp(perms, "rw-p") == 0 &&
				      (n == 6 || path[0] == '\0'));
			if (is_anon_rw && prev_anon_rw &&
			    start > prev_end &&
			    (start - prev_end) == (uint64_t)pagesize)
				info->exact_page_holes++;

			prev_anon_rw = is_anon_rw;
			prev_end = end;
		}
		fclose(fp);
	}

	fp = fopen("/proc/self/status", "r");
	if (fp) {
		while (fgets(line, sizeof(line), fp)) {
			if (strncmp(line, "VmRSS:", 6) == 0) {
				if (sscanf(line + 6, "%" SCNu64,
					   &info->vm_rss_kb) == 1)
					break;
			}
		}
		fclose(fp);
	}
}
#endif

static bool is_all_zero(const unsigned char *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i] != 0)
			return false;
	}
	return true;
}

static void test_basic_size(const char *name, size_t node_size)
{
	struct fuse_node_slab_pool pool;
	struct fuse_node_slab_stats st;
	bool slab_enabled;
	void *p1;
	void *p2;

	fuse_node_slab_init(&pool, node_size);
	slab_enabled = (pool.nodes_per_slab > 0);

	p1 = fuse_node_slab_alloc(&pool);
	CHECK(name, p1 != NULL);
	CHECK(name, is_all_zero(p1, node_size));
	memset(p1, 0xA5, node_size);

	if (slab_enabled) {
		/* Lazy carving: 1 allocation touches only 1 slab in 1 chunk */
		fuse_node_slab_get_stats(&pool, &st);
		CHECK(name, st.avail_chunks == 1);
		CHECK(name, st.full_chunks == 0);
		CHECK(name, st.active_slabs == 1);
		CHECK(name, st.partial_slabs == 1);
		CHECK(name, st.full_slabs == 0);
		CHECK(name, st.empty_pages == 0);
	}

	/* Keep slab alive with p2 while freeing & reusing p1 */
	p2 = fuse_node_slab_alloc(&pool);
	CHECK(name, p2 != NULL);
	CHECK(name, p2 != p1);
	CHECK(name, is_all_zero(p2, node_size));

	fuse_node_slab_free(&pool, p1);
	p1 = fuse_node_slab_alloc(&pool);
	CHECK(name, p1 != NULL);
	CHECK(name, is_all_zero(p1, node_size));

	fuse_node_slab_free(&pool, p1);
	fuse_node_slab_free(&pool, p2);

	/* Entire chunk must be unmapped once active_slabs drops to 0 */
	fuse_node_slab_get_stats(&pool, &st);
	CHECK(name, st.avail_chunks == 0);
	CHECK(name, st.full_chunks == 0);
	CHECK(name, st.active_slabs == 0);
	CHECK(name, st.partial_slabs == 0);
	CHECK(name, st.full_slabs == 0);
	CHECK(name, st.empty_pages == 0);

	fuse_node_slab_destroy(&pool);
	printf("PASS: %s\n", name);
}

static void test_checkerboard_and_reuse(void)
{
	const char *name = "checkerboard_vma_and_reuse";
	struct fuse_node_slab_pool pool;
	struct fuse_node_slab_stats st;
	size_t n_chunks = 8;
	size_t n_slabs;
	size_t per_slab;
	size_t total_nodes;
	void **nodes;
	size_t s;
	size_t j;
	int round;
#ifdef __linux__
	struct proc_mem_info mem_peak;
	struct proc_mem_info mem_after;
#endif

	/* 152 bytes matches sizeof(struct node) on x86_64 */
	fuse_node_slab_init(&pool, 152);
	if (pool.nodes_per_slab == 0) {
		/* MAP_ANONYMOUS unavailable: exercise calloc/free fallback */
		size_t fallback_n = 2048;

		nodes = calloc(fallback_n, sizeof(*nodes));
		CHECK(name, nodes != NULL);
		for (size_t i = 0; i < fallback_n; i++) {
			nodes[i] = fuse_node_slab_alloc(&pool);
			CHECK(name, nodes[i] != NULL);
			*(uint64_t *)nodes[i] = (uint64_t)(i + 1);
		}
		for (size_t i = 0; i < fallback_n; i += 2) {
			fuse_node_slab_free(&pool, nodes[i]);
			nodes[i] = NULL;
		}
		for (size_t i = 1; i < fallback_n; i += 2) {
			CHECK(name, *(uint64_t *)nodes[i] == (uint64_t)(i + 1));
			fuse_node_slab_free(&pool, nodes[i]);
		}
		fuse_node_slab_destroy(&pool);
		free(nodes);
		printf("PASS: %s (calloc fallback)\n", name);
		return;
	}

	per_slab = pool.nodes_per_slab;
	CHECK(name, per_slab > 1);
	n_slabs = n_chunks * pool.chunk_pages;
	total_nodes = n_slabs * per_slab;

	nodes = calloc(total_nodes, sizeof(*nodes));
	CHECK(name, nodes != NULL);

	for (size_t i = 0; i < total_nodes; i++) {
		nodes[i] = fuse_node_slab_alloc(&pool);
		CHECK(name, nodes[i] != NULL);
		*(uint64_t *)nodes[i] = (uint64_t)(i + 1);
	}

	fuse_node_slab_get_stats(&pool, &st);
	CHECK(name, st.avail_chunks == 0);
	CHECK(name, st.full_chunks == n_chunks);
	CHECK(name, st.active_slabs == n_slabs);
	CHECK(name, st.full_slabs == n_slabs);
	CHECK(name, st.partial_slabs == 0);
	CHECK(name, st.empty_pages == 0);

#ifdef __linux__
	read_proc_mem_info(&mem_peak, pool.pagesize);
#endif

	/*
	 * Checkerboard reclaim: keep 1 node pinned in every odd slab, free all
	 * nodes in every even slab. With per-page munmap() this would split
	 * the VMA by +n_slabs/2 (+2048 VMAs on 4 KiB pages).
	 */
	for (s = 0; s < n_slabs; s++) {
		size_t base = s * per_slab;
		size_t start_j = (s % 2 == 0) ? 0 : 1;

		for (j = start_j; j < per_slab; j++) {
			fuse_node_slab_free(&pool, nodes[base + j]);
			nodes[base + j] = NULL;
		}
	}

	fuse_node_slab_get_stats(&pool, &st);
	CHECK(name, st.avail_chunks == n_chunks);
	CHECK(name, st.full_chunks == 0);
	CHECK(name, st.active_slabs == n_slabs / 2);
	CHECK(name, st.partial_slabs == n_slabs / 2);
	CHECK(name, st.full_slabs == 0);
	CHECK(name, st.empty_pages == n_slabs / 2);

#ifdef __linux__
	read_proc_mem_info(&mem_after, pool.pagesize);
	printf("  Linux checkerboard: VMA %" PRIu64 " -> %" PRIu64
	       ", page holes %" PRIu64 " -> %" PRIu64
	       ", VmRSS %" PRIu64 " -> %" PRIu64 " KiB\n",
	       mem_peak.total_vmas, mem_after.total_vmas,
	       mem_peak.exact_page_holes, mem_after.exact_page_holes,
	       mem_peak.vm_rss_kb, mem_after.vm_rss_kb);
	CHECK(name, mem_after.total_vmas <= mem_peak.total_vmas + 16);
	CHECK(name, mem_after.exact_page_holes <= mem_peak.exact_page_holes + 16);
#if defined(HAVE_MADVISE) && !defined(__SANITIZE_ADDRESS__)
	/* ~8 MiB of 16 MiB slabs discarded; require at least 4 MiB RSS drop */
	if (pool.chunk_pages >= 2 && mem_peak.vm_rss_kb > 4096)
		CHECK(name, mem_after.vm_rss_kb + 4096 <= mem_peak.vm_rss_kb);
#endif
#endif

	/* Multi-round reuse: chunks must be reused in-place without growing */
	for (round = 0; round < 3; round++) {
		for (s = 0; s < n_slabs; s++) {
			size_t base = s * per_slab;
			size_t start_j = (s % 2 == 0) ? 0 : 1;

			for (j = start_j; j < per_slab; j++) {
				nodes[base + j] = fuse_node_slab_alloc(&pool);
				CHECK(name, nodes[base + j] != NULL);
				CHECK(name, is_all_zero(nodes[base + j], 152));
				*(uint64_t *)nodes[base + j] = (uint64_t)round;
			}
		}

		fuse_node_slab_get_stats(&pool, &st);
		CHECK(name, st.avail_chunks + st.full_chunks == n_chunks);
		CHECK(name, st.empty_pages == 0);
		CHECK(name, st.active_slabs == n_slabs);

		for (s = 0; s < n_slabs; s++) {
			size_t base = s * per_slab;
			size_t start_j = (s % 2 == 0) ? 0 : 1;

			for (j = start_j; j < per_slab; j++) {
				fuse_node_slab_free(&pool, nodes[base + j]);
				nodes[base + j] = NULL;
			}
		}

		/* Verify pinned odd nodes were never corrupted by page discards */
		for (s = 1; s < n_slabs; s += 2) {
			size_t base = s * per_slab;

			CHECK(name, nodes[base] != NULL);
			CHECK(name,
			      *(uint64_t *)nodes[base] == (uint64_t)(base + 1));
		}

		fuse_node_slab_get_stats(&pool, &st);
		CHECK(name, st.avail_chunks == n_chunks);
		CHECK(name, st.empty_pages == n_slabs / 2);
	}

	/* Free all remaining pinned odd nodes -> all chunks must be unmapped */
	for (s = 1; s < n_slabs; s += 2) {
		size_t base = s * per_slab;

		CHECK(name, nodes[base] != NULL);
		CHECK(name, *(uint64_t *)nodes[base] == (uint64_t)(base + 1));
		fuse_node_slab_free(&pool, nodes[base]);
		nodes[base] = NULL;
	}

	fuse_node_slab_get_stats(&pool, &st);
	CHECK(name, st.avail_chunks == 0);
	CHECK(name, st.full_chunks == 0);
	CHECK(name, st.active_slabs == 0);
	CHECK(name, st.partial_slabs == 0);
	CHECK(name, st.full_slabs == 0);
	CHECK(name, st.empty_pages == 0);

	fuse_node_slab_destroy(&pool);
	free(nodes);
	printf("PASS: %s\n", name);
}

static void test_random_reclaim(void)
{
	const char *name = "random_reclaim_integrity";
	struct fuse_node_slab_pool pool;
	struct fuse_node_slab_stats st;
	size_t total_nodes = 16384;
	void **nodes;
	uint64_t rng = 0x9e3779b97f4a7c15ULL;
	int round;

	fuse_node_slab_init(&pool, 152);
	nodes = calloc(total_nodes, sizeof(*nodes));
	CHECK(name, nodes != NULL);

	for (size_t i = 0; i < total_nodes; i++) {
		nodes[i] = fuse_node_slab_alloc(&pool);
		CHECK(name, nodes[i] != NULL);
		*(uint64_t *)nodes[i] = (uint64_t)(i ^ 0x5a5a5a5aULL);
	}

	for (round = 0; round < 3; round++) {
		for (size_t i = 0; i < total_nodes; i++) {
			rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
			if ((rng >> 62) != 0 && nodes[i] != NULL) {
				CHECK(name, *(uint64_t *)nodes[i] ==
					    (uint64_t)(i ^ 0x5a5a5a5aULL));
				fuse_node_slab_free(&pool, nodes[i]);
				nodes[i] = NULL;
			}
		}

		for (size_t i = 0; i < total_nodes; i++) {
			if (nodes[i] != NULL) {
				CHECK(name, *(uint64_t *)nodes[i] ==
					    (uint64_t)(i ^ 0x5a5a5a5aULL));
			} else {
				nodes[i] = fuse_node_slab_alloc(&pool);
				CHECK(name, nodes[i] != NULL);
				CHECK(name, is_all_zero(nodes[i], 152));
				*(uint64_t *)nodes[i] =
					(uint64_t)(i ^ 0x5a5a5a5aULL);
			}
		}
	}

	for (size_t i = 0; i < total_nodes; i++) {
		CHECK(name, *(uint64_t *)nodes[i] ==
			    (uint64_t)(i ^ 0x5a5a5a5aULL));
		fuse_node_slab_free(&pool, nodes[i]);
	}

	fuse_node_slab_get_stats(&pool, &st);
	CHECK(name, st.avail_chunks == 0);
	CHECK(name, st.full_chunks == 0);
	CHECK(name, st.active_slabs == 0);

	fuse_node_slab_destroy(&pool);
	free(nodes);
	printf("PASS: %s\n", name);
}

static void test_reinit_node_size(void)
{
	const char *name = "reinit_node_size_152_to_184";
	struct fuse_node_slab_pool pool;
	void *root;
	void *nodes[64];

	/* Simulate fuse_new() with remember=0 followed by init() setting remember>0 */
	fuse_node_slab_init(&pool, 152);
	root = fuse_node_slab_alloc(&pool);
	CHECK(name, root != NULL);
	fuse_node_slab_free(&pool, root);
	fuse_node_slab_destroy(&pool);

	fuse_node_slab_init(&pool, 184);
	for (size_t i = 0; i < 64; i++) {
		nodes[i] = fuse_node_slab_alloc(&pool);
		CHECK(name, nodes[i] != NULL);
		CHECK(name, is_all_zero(nodes[i], 184));
		memset(nodes[i], (int)(i + 1), 184);
	}

	/* Verify full 184-byte regions (including trailing LRU bytes) did not overlap */
	for (size_t i = 0; i < 64; i++) {
		const unsigned char *p = nodes[i];

		for (size_t b = 0; b < 184; b++)
			CHECK(name, p[b] == (unsigned char)(i + 1));
		fuse_node_slab_free(&pool, nodes[i]);
	}

	fuse_node_slab_destroy(&pool);
	printf("PASS: %s\n", name);
}

static void test_large_node_fallback(void)
{
	const char *name = "large_node_fallback";
	struct fuse_node_slab_pool pool;
	void *p;

	/* Larger than a single page -> falls back cleanly to calloc/free */
	fuse_node_slab_init(&pool, 1024 * 1024);
	CHECK(name, pool.nodes_per_slab == 0);

	p = fuse_node_slab_alloc(&pool);
	CHECK(name, p != NULL);
	CHECK(name, is_all_zero(p, 1024));
	fuse_node_slab_free(&pool, p);
	fuse_node_slab_destroy(&pool);
	printf("PASS: %s\n", name);
}

int main(void)
{
	test_basic_size("basic_struct_node_152", 152);
	test_basic_size("basic_struct_node_lru_184", 184);
	test_checkerboard_and_reuse();
	test_random_reclaim();
	test_reinit_node_size();
	test_large_node_fallback();
	printf("All node_slab tests passed.\n");
	return 0;
}
