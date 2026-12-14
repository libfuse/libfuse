/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2026  Bernd Schubert <bernd@bsbernd.com>
 *
 * This program can be distributed under the terms of the GNU GPLv2.
 * See the file GPL2.txt.
 */

/** @file
 *
 * This file system mirrors a directory like passthrough_ll.c, with FUSE
 * requests and the underlying file I/O on one io_uring the application owns.
 *
 * In passthrough_ll.c, libfuse threads receive the requests and each handler
 * calls the blocking libc function. Here each reactor thread runs its own
 * ring for a share of the FUSE queues of one NUMA node: libfuse fills its
 * FUSE commands into SQEs taken from the ring, and most handlers queue
 * their file operation on the same ring and reply from its completion.
 * Handlers without an io_uring opcode call the blocking
 * functions from passthrough_ll_common.c.
 *
 * The reactor works like coroutines on one thread. A handler submits its
 * file operation and returns without waiting. Its request state stays in
 * struct app_io_req, and the complete callback there resumes the request
 * when the completion arrives. A blocking handler stalls every request on
 * the ring until its libc call returns.
 *
 * Needs a kernel with FUSE over io-uring. Without it the file system exits
 * after FUSE_INIT.
 *
 * ## Source code ##
 * \include passthrough_reactor_ll.c
 * \include passthrough_ll_common.c
 */

#define _GNU_SOURCE
#define FUSE_USE_VERSION FUSE_MAKE_VERSION(3, 19)

#include <fuse_lowlevel.h>
#include <fuse_kernel.h>
#include <fuse_uring.h>
#include <liburing.h>
#include <pthread.h>
#include <sched.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>

#include <poll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/queue.h>
#include <sys/sysmacros.h>

#include <fuse_daemonize.h>

#include "passthrough_ll_common.h"

#define DEFAULT_QUEUE_DEPTH 8
#define DEFAULT_THREADS_PER_NODE 2
#define FUSE_FD_INDEX 0
#define GET_SQE_TIMEOUT_MS 1000
#define IORING_MAX_ENTRIES 32768

/* Bounds the iovec array one merged SQE carries */
#define PTRLL_MAX_MERGED_IOS 16

/* Splits a 1 MiB direct write into several FUSE writes for -o merge_io */
#define PTRLL_MAX_WRITE (128 * 1024)

struct app_io_req {
	/* FUSE request awaiting a reply */
	fuse_req_t req;

	/* Next step when the pending operation completes */
	void (*complete)(struct app_io_req *io_req, int result);

	/* Saved for open, create and opendir replies */
	struct fuse_file_info fi;

	/* Attributes for inode and entry replies */
	struct statx attr;

	/* Target of statx, ftruncate, flock, read or write */
	int fd;

	/* Directory for lookup by name */
	int parent_fd;

	/* O_PATH descriptor for statx after truncation */
	int inode_fd;

	/* Entry name borrowed from the FUSE request */
	const char *name;

	/* Reply with both the new entry and its open handle */
	bool create;

	/* Close the writable descriptor after ftruncate */
	bool temporary_fd;

	/* /proc/self/fd path for reopen, link and xattr */
	char procname[64];

	/* FUSE buffer for copied reads, writes and getxattr */
	char *payload;

	/* Original flock flags across nonblocking retries */
	int lock_op;

	/* Requested file size for ftruncate */
	off_t length;

	/* File position of a read or write */
	off_t offset;

	/* Byte count of a read or write */
	size_t len;

	/* Fixed buffer of a read or write, or -1 */
	int zero_copy_index;

	/* Queued request is a write, not a read */
	bool write;

	/* Write to an O_APPEND file, the offset is ignored */
	bool append;

	/* Requests of the run this leader submits, in offset order */
	struct app_io_req *members[PTRLL_MAX_MERGED_IOS];
	struct iovec iovs[PTRLL_MAX_MERGED_IOS];
	unsigned int nr_members;
};

/* One entry of a FUSE queue: the state of its request and the libfuse part */
struct ptrll_entry {
	struct app_io_req io_req;
	alignas(max_align_t) char fuse_ent[]; /* struct fuse_ring_ent */
};

enum sqe_type { SQE_FUSE, SQE_UNDERLYING_FS, SQE_TEARDOWN, SQE_FREE };

struct app_user_data {
	enum sqe_type type;
	void *userdata; /* struct fuse_ring_ent * or struct app_io_req * */
	SLIST_ENTRY(app_user_data) next;
};

struct reactor {
	struct fuse_session		*se;
	unsigned int			nr_queues;
	unsigned int			ring_flags;
	unsigned int			depth;
	int				bufpool;
	int				zero_copy;
	int				merge_io;
	unsigned int			flags;
	unsigned int			threads_per_node;
	struct reactor_thread		*threads;
	unsigned int			nr_threads;

	/* qids of all threads, grouped by NUMA node */
	unsigned int			*qids;

	/* size of a struct ptrll_entry with its fuse_ent */
	size_t				entry_stride;
};

struct reactor_thread {
	/* qids of this thread, on CPUs of the node it is pinned to */
	unsigned int			*qids;
	unsigned int			nr_qids;
	struct io_uring			ring;
	bool				teardown;
	unsigned int			underlying_fs_inflight;

	/* struct ptrll_entry of all queues, entry_stride bytes each */
	char				*entries;

	/* Reads and writes of one reaped batch, at most one per entry */
	struct app_io_req		**pending;
	unsigned int			nr_pending;

	struct app_user_data		*user_data;
	SLIST_HEAD(, app_user_data)	free_user_data;
	void				*pools;
	size_t				pools_size;
	pthread_t			thread;
	int				error;
};

static struct reactor reactor;
static __thread struct reactor_thread *this_reactor;

static const struct fuse_opt reactor_opts[] = {
	{ "io_uring_q_depth=%u", offsetof(struct reactor, depth), 0 },
	{ "bufpool", offsetof(struct reactor, bufpool), 1 },
	{ "zero_copy", offsetof(struct reactor, zero_copy), 1 },
	{ "merge_io", offsetof(struct reactor, merge_io), 1 },
	{ "threads_per_node=%u", offsetof(struct reactor, threads_per_node), 0 },
	FUSE_OPT_END
};

static void ptrll_help(void)
{
	printf("    -o bufpool            Use one payload pool per FUSE queue\n"
	       "    -o zero_copy          Use fixed buffers for file I/O (implies bufpool)\n"
	       "    -o merge_io           Merge contiguous reads and writes into one SQE\n"
	       "    -o threads_per_node=N Reactor threads per NUMA node (default: %u)\n",
	       DEFAULT_THREADS_PER_NODE);
}

static long long ptrll_monotonic_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec * 1000LL + now.tv_nsec / 1000000;
}

/* An SQE on the reactor's ring, submitting the SQ when it is full */
static struct io_uring_sqe *ptrll_sqe_get(void)
{
	const struct timespec pause = { .tv_nsec = 1000000 };
	struct io_uring_sqe *sqe = io_uring_get_sqe(&this_reactor->ring);
	long long deadline_ms = 0;
	int ret;

	if (sqe == NULL)
		deadline_ms = ptrll_monotonic_ms() + GET_SQE_TIMEOUT_MS;

	while (sqe == NULL) {
		ret = io_uring_submit(&this_reactor->ring);
		sqe = io_uring_get_sqe(&this_reactor->ring);
		if (sqe != NULL)
			break;

		long long now = ptrll_monotonic_ms();

		if (now >= deadline_ms) {
			fuse_log(FUSE_LOG_ERR,
				 "passthrough_reactor_ll: io_uring_get_sqe(): SQ full for %d ms, last io_uring_submit() returned %d\n",
				 GET_SQE_TIMEOUT_MS, ret);
			abort();
		}
		nanosleep(&pause, NULL);
	}

	return sqe;
}

static struct app_user_data *ptrll_user_data_get(enum sqe_type type, void *userdata)
{
	struct app_user_data *ud = SLIST_FIRST(&this_reactor->free_user_data);

	if (!ud) {
		/* Cannot happen: at most two SQEs per entry are in flight. */
		fuse_log(FUSE_LOG_ERR, "passthrough_reactor_ll: no free user data\n");
		abort();
	}
	SLIST_REMOVE_HEAD(&this_reactor->free_user_data, next);
	ud->type = type;
	ud->userdata = userdata;
	return ud;
}

static struct io_uring_sqe *ptrll_fuse_sqe_get(void *app_ctx, unsigned int qid,
					       struct fuse_ring_ent *fuse_ring_ent)
{
	struct io_uring_sqe *sqe = ptrll_sqe_get();

	(void)app_ctx;
	(void)qid;

	io_uring_sqe_set_data(sqe, ptrll_user_data_get(SQE_FUSE, fuse_ring_ent));
	return sqe;
}

static void *ptrll_payload_mem_alloc(void *app_ctx, unsigned int qid, size_t size,
				     void **mem_handle)
{
	void *mem = mmap(NULL, size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	(void)app_ctx;
	(void)qid;

	if (mem == MAP_FAILED)
		return NULL;
	*mem_handle = NULL;
	return mem;
}

static void ptrll_payload_mem_free(void *app_ctx, unsigned int qid, void *mem,
				   size_t size, void *mem_handle)
{
	(void)app_ctx;
	(void)qid;
	(void)mem_handle;

	munmap(mem, size);
}

/* Get the app_io_req of a FUSE request */
static struct app_io_req *ptrll_init_io_req(fuse_req_t req)
{
	struct fuse_ring_ent *ent = fuse_app_uring_get_entry(req);
	struct ptrll_entry *entry;

	/* If FUSE_INIT leaves io_uring off, /dev/fuse requests have no entry. */
	if (!ent)
		return NULL;
	entry = (struct ptrll_entry *)((char *)ent - offsetof(struct ptrll_entry, fuse_ent));
	entry->io_req = (struct app_io_req){ .req = req };
	return &entry->io_req;
}

static struct io_uring_sqe *ptrll_underlying_fs_sqe(struct app_io_req *io_req,
						    void (*complete)(struct app_io_req *, int))
{
	struct io_uring_sqe *sqe = ptrll_sqe_get();

	io_req->complete = complete;
	io_uring_sqe_set_data(sqe, ptrll_user_data_get(SQE_UNDERLYING_FS, io_req));
	this_reactor->underlying_fs_inflight++;
	return sqe;
}

/*
 * Passes one CQE to its owner: libfuse for a FUSE command, the request's
 * complete callback for file I/O, the teardown flag for the exit poll.
 */
static void ptrll_process_cqe(struct io_uring_cqe *cqe)
{
	struct app_user_data *ud = io_uring_cqe_get_data(cqe);
	enum sqe_type type = ud->type;
	void *userdata = ud->userdata;

	ud->type = SQE_FREE;
	SLIST_INSERT_HEAD(&this_reactor->free_user_data, ud, next);
	if (type == SQE_FUSE) {
		fuse_app_uring_process_cqe(userdata, cqe);
	} else if (type == SQE_TEARDOWN) {
		this_reactor->teardown = true;
	} else {
		struct app_io_req *io_req = userdata;

		this_reactor->underlying_fs_inflight--;
		io_req->complete(io_req, cqe->res);
	}
}

static void ptrll_reply_status(struct app_io_req *io_req, int result)
{
	fuse_reply_err(io_req->req, -result);
}

static void ptrll_reply_bytes(struct app_io_req *io_req, int result)
{
	if (result < 0)
		fuse_reply_err(io_req->req, -result);
	else
		fuse_reply_buf(io_req->req, io_req->payload, result);
}

static void ptrll_reply_written(struct app_io_req *io_req, int result)
{
	if (result < 0)
		fuse_reply_err(io_req->req, -result);
	else
		fuse_reply_write(io_req->req, result);
}

/* The payload buffer of a request, and its size in @capacity */
static char *ptrll_get_payload_buf(fuse_req_t req, size_t *capacity)
{
	char *payload;
	int ret;

	ret = fuse_req_get_payload(req, &payload, capacity, NULL);
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "fuse_req_get_payload(): %s\n", strerror(-ret));
		abort();
	}
	return payload;
}

static char *ptrll_request_buffer(fuse_req_t req, size_t size)
{
	size_t capacity;
	char *payload = ptrll_get_payload_buf(req, &capacity);

	if (size > capacity) {
		fuse_log(FUSE_LOG_ERR,
			 "fuse_req_get_payload(): no buffer for %zu bytes\n", size);
		abort();
	}
	return payload;
}

/* Holds a read or write back so that ptrll_submit_queued_ios() can merge it with its neighbours */
static void ptrll_queue_for_merge(struct app_io_req *io_req, int fd, size_t size, off_t offset)
{
	struct lo_data *lo = lo_data(io_req->req);
	int index = fuse_req_get_zero_copy_index(io_req->req);

	io_req->fd = fd;
	io_req->len = size;
	io_req->offset = offset;
	io_req->zero_copy_index = index;
	if (index >= 0) {
		if (lo->debug)
			fuse_log(FUSE_LOG_DEBUG, "zero_copy %s index=%d\n",
				 io_req->write ? "write" : "read", index);
	} else {
		io_req->payload = ptrll_request_buffer(io_req->req, size);
	}
	this_reactor->pending[this_reactor->nr_pending++] = io_req;
}

static void ptrll_read(fuse_req_t req, fuse_ino_t ino, size_t size,
		       off_t offset, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	if (!io_req)
		return lo_oper.read(req, ino, size, offset, fi);
	ptrll_queue_for_merge(io_req, fi->fh, size, offset);
}

static void ptrll_write(fuse_req_t req, fuse_ino_t ino, const char *buf,
			size_t size, off_t offset, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	if (!io_req) {
		struct fuse_bufvec input = FUSE_BUFVEC_INIT(size);

		input.buf[0].mem = (void *)buf;
		return lo_oper.write_buf(req, ino, &input, offset, fi);
	}
	io_req->write = true;
	io_req->append = fi->flags & O_APPEND;
	ptrll_queue_for_merge(io_req, fi->fh, size, offset);
}

/*
 * Replies to each request of a merged SQE with its share of @result, in
 * offset order. Example: 3 reads of 128 KiB, result 300 KiB
 * -> 128 KiB, 128 KiB, 44 KiB. An error goes to every request.
 */
static void ptrll_merged_complete(struct app_io_req *leader, int result)
{
	int bytes_left = result;

	for (unsigned int member_idx = 0; member_idx < leader->nr_members; member_idx++) {
		struct app_io_req *member = leader->members[member_idx];
		int member_bytes = result;

		if (result >= 0) {
			member_bytes = bytes_left < (int)member->len ?
				       bytes_left : (int)member->len;
			bytes_left -= member_bytes;
		}
		if (member->write)
			ptrll_reply_written(member, member_bytes);
		else
			ptrll_reply_bytes(member, member_bytes);
	}
}

/* Sends one read or write as READ/WRITE, or READ_FIXED/WRITE_FIXED for zero-copy */
static void ptrll_submit_single(struct app_io_req *io_req)
{
	struct io_uring_sqe *sqe = ptrll_underlying_fs_sqe(io_req, io_req->write ?
							   ptrll_reply_written :
							   ptrll_reply_bytes);
	int index = io_req->zero_copy_index;

	if (io_req->write && index >= 0)
		io_uring_prep_write_fixed(sqe, io_req->fd, NULL, io_req->len, io_req->offset,
					  index);
	else if (io_req->write)
		io_uring_prep_write(sqe, io_req->fd, io_req->payload, io_req->len,
				    io_req->offset);
	else if (index >= 0)
		io_uring_prep_read_fixed(sqe, io_req->fd, NULL, io_req->len, io_req->offset,
					 index);
	else
		io_uring_prep_read(sqe, io_req->fd, io_req->payload, io_req->len,
				   io_req->offset);
}

/*
 * Merges @nr_reqs contiguous requests into one READV or WRITEV: each
 * request's payload buffer becomes one iovec entry of reqs[0], the leader.
 * ptrll_merged_complete() replies to every request from the leader.
 *
 * @reqs: requests on the same fd and in the same direction, sorted by offset,
 *	  each one starting where the previous one ends
 * @nr_reqs: number of requests in @reqs, 2 to PTRLL_MAX_MERGED_IOS
 */
static void ptrll_merge_and_submit(struct app_io_req **reqs, unsigned int nr_reqs)
{
	struct app_io_req *leader = reqs[0];
	struct io_uring_sqe *sqe = ptrll_underlying_fs_sqe(leader, ptrll_merged_complete);
	int opcode = leader->write ? IORING_OP_WRITEV : IORING_OP_READV;

	for (unsigned int req_idx = 0; req_idx < nr_reqs; req_idx++) {
		leader->members[req_idx] = reqs[req_idx];
		leader->iovs[req_idx] = (struct iovec) {
			.iov_base	= reqs[req_idx]->payload,
			.iov_len	= reqs[req_idx]->len,
		};
	}
	leader->nr_members = nr_reqs;
	if (lo_data(leader->req)->debug)
		fuse_log(FUSE_LOG_DEBUG, "merged %u %s\n", nr_reqs,
			 leader->write ? "writes" : "reads");
	io_uring_prep_rw(opcode, sqe, leader->fd, leader->iovs, nr_reqs, leader->offset);
}

/* Orders queued requests by fd, then offset, so mergeable ones are adjacent */
static int ptrll_merge_order(const void *left_ptr, const void *right_ptr)
{
	const struct app_io_req *left = *(struct app_io_req * const *)left_ptr;
	const struct app_io_req *right = *(struct app_io_req * const *)right_ptr;

	if (left->fd != right->fd)
		return left->fd < right->fd ? -1 : 1;
	if (left->offset != right->offset)
		return left->offset < right->offset ? -1 : 1;
	return 0;
}

/* Whether @next can go into the same vectored SQE as @prev */
static bool ptrll_can_merge(const struct app_io_req *prev, const struct app_io_req *next)
{
	bool same_file = next->fd == prev->fd;
	bool same_direction = next->write == prev->write;
	bool next_starts_at_prev_end = next->offset == prev->offset + (off_t)prev->len;

	/* a fixed buffer has no address to put in an iovec */
	bool both_copied = prev->zero_copy_index < 0 && next->zero_copy_index < 0;

	/* O_APPEND writes go to the end of file; the same fd means both have it */
	bool uses_offset = !prev->append;

	return same_file && same_direction && next_starts_at_prev_end &&
	       both_copied && uses_offset;
}

/*
 * Counts the requests at the start of @reqs that one SQE can carry: each one
 * passes ptrll_can_merge() with the one before it, at most
 * PTRLL_MAX_MERGED_IOS. Without -o merge_io every request goes alone.
 */
static unsigned int ptrll_mergeable_count(struct app_io_req **reqs, unsigned int nr_left)
{
	unsigned int count = 1;

	if (!reactor.merge_io)
		return 1;
	while (count < nr_left && count < PTRLL_MAX_MERGED_IOS &&
	       ptrll_can_merge(reqs[count - 1], reqs[count]))
		count++;
	return count;
}

/*
 * Submits the reads and writes the handlers queued in this batch, each
 * mergeable run as one SQE. Sorted by fd, then offset:
 *
 *   fd 5: r 0-128k | r 128k-256k | r 256k-384k | r 1M-1.1M    fd 7: w 0-4k
 *         \______ one READV, 3 requests ______/   READ              WRITE
 */
static void ptrll_submit_queued_ios(void)
{
	struct app_io_req **pending = this_reactor->pending;
	unsigned int nr_pending = this_reactor->nr_pending;
	unsigned int nr_mergeable;

	if (reactor.merge_io)
		qsort(pending, nr_pending, sizeof(*pending), ptrll_merge_order);

	for (unsigned int start = 0; start < nr_pending; start += nr_mergeable) {
		struct app_io_req **reqs = &pending[start];

		nr_mergeable = ptrll_mergeable_count(reqs, nr_pending - start);
		if (nr_mergeable > 1)
			ptrll_merge_and_submit(reqs, nr_mergeable);
		else
			ptrll_submit_single(reqs[0]);
	}
	this_reactor->nr_pending = 0;
}

static struct stat ptrll_basic_attributes(const struct statx *attr)
{
	return (struct stat) {
		.st_dev		= makedev(attr->stx_dev_major, attr->stx_dev_minor),
		.st_rdev	= makedev(attr->stx_rdev_major, attr->stx_rdev_minor),
		.st_ino		= attr->stx_ino,
		.st_mode	= attr->stx_mode,
		.st_nlink	= attr->stx_nlink,
		.st_uid		= attr->stx_uid,
		.st_gid		= attr->stx_gid,
		.st_size	= attr->stx_size,
		.st_blksize	= attr->stx_blksize,
		.st_blocks	= attr->stx_blocks,
		.st_atim	= { attr->stx_atime.tv_sec, attr->stx_atime.tv_nsec },
		.st_mtim	= { attr->stx_mtime.tv_sec, attr->stx_mtime.tv_nsec },
		.st_ctim	= { attr->stx_ctime.tv_sec, attr->stx_ctime.tv_nsec },
	};
}

static void ptrll_reply_attr(struct app_io_req *io_req, int result)
{
	struct lo_data *lo = lo_data(io_req->req);
	struct stat attr;

	if (result < 0)
		return ptrll_reply_status(io_req, result);
	attr = ptrll_basic_attributes(&io_req->attr);
	fuse_reply_attr(io_req->req, &attr, lo->timeout);
}

static void ptrll_stat_fd(struct app_io_req *io_req, void (*complete)(struct app_io_req *, int))
{
	struct io_uring_sqe *sqe = ptrll_underlying_fs_sqe(io_req, complete);

	io_uring_prep_statx(sqe, io_req->fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
			    STATX_BASIC_STATS, &io_req->attr);
}

static void ptrll_getattr(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	if (!io_req)
		return lo_oper.getattr(req, ino, fi);
	io_req->fd = fi ? (int)fi->fh : lo_fd(req, ino);
	ptrll_stat_fd(io_req, ptrll_reply_attr);
}

#ifdef HAVE_STATX
static void ptrll_reply_statx(struct app_io_req *io_req, int result)
{
	struct lo_data *lo = lo_data(io_req->req);

	if (result < 0)
		return ptrll_reply_status(io_req, result);
	fuse_reply_statx(io_req->req, 0, &io_req->attr, lo->timeout);
}

static void ptrll_statx(fuse_req_t req, fuse_ino_t ino, int flags, int mask,
			struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;
	int fd;

	if (!io_req)
		return lo_oper.statx(req, ino, flags, mask, fi);

	fd = fi ? (int)fi->fh : lo_fd(req, ino);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_statx);
	io_uring_prep_statx(sqe, fd, "", flags | AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
			    mask, &io_req->attr);
}
#endif

static void ptrll_reply_entry(struct app_io_req *io_req, int result)
{
	struct lo_data *lo = lo_data(io_req->req);
	struct fuse_entry_param entry = {
		.attr_timeout	= lo->timeout,
		.entry_timeout	= lo->timeout,
	};
	int error = -result;

	if (result < 0)
		goto fail;
	entry.attr = ptrll_basic_attributes(&io_req->attr);
	error = -lo_lookup_inode(lo, io_req->fd, &entry);
	if (error)
		goto fail;

	if (io_req->create)
		fuse_reply_create(io_req->req, &entry, &io_req->fi);
	else
		fuse_reply_entry(io_req->req, &entry);
	return;

fail:
	if (io_req->fd >= 0)
		close(io_req->fd);
	if (io_req->create)
		close(io_req->fi.fh);
	fuse_reply_err(io_req->req, error);
}

static void ptrll_stat_entry(struct app_io_req *io_req, int fd)
{
	io_req->fd = fd;
	if (fd < 0)
		return ptrll_reply_entry(io_req, fd);
	ptrll_stat_fd(io_req, ptrll_reply_entry);
}

static void ptrll_lookup_entry(struct app_io_req *io_req, int result)
{
	struct io_uring_sqe *sqe;

	if (result < 0)
		return ptrll_reply_status(io_req, result);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_stat_entry);
	io_uring_prep_openat(sqe, io_req->parent_fd, io_req->name, O_PATH | O_NOFOLLOW, 0);
}

static void ptrll_lookup(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	if (!io_req)
		return lo_oper.lookup(req, parent, name);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	ptrll_lookup_entry(io_req, 0);
}

static void ptrll_close_new_file(struct app_io_req *io_req, int fd)
{
	struct io_uring_sqe *sqe;

	if (fd < 0)
		return ptrll_reply_status(io_req, fd);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_lookup_entry);
	io_uring_prep_close(sqe, fd);
}

static void ptrll_mknod(fuse_req_t req, fuse_ino_t parent, const char *name,
			mode_t mode, dev_t rdev)
{
	struct app_io_req *io_req = S_ISREG(mode) ? ptrll_init_io_req(req) : NULL;
	struct io_uring_sqe *sqe;

	if (!io_req)
		return lo_oper.mknod(req, parent, name, mode, rdev);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_close_new_file);
	io_uring_prep_openat(sqe, io_req->parent_fd, name, O_CREAT | O_EXCL | O_WRONLY, mode);
}

static void ptrll_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name,
			mode_t mode)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;

	if (!io_req)
		return lo_oper.mkdir(req, parent, name, mode);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_lookup_entry);
	io_uring_prep_mkdirat(sqe, io_req->parent_fd, name, mode);
}

static void ptrll_symlink(fuse_req_t req, const char *target,
			  fuse_ino_t parent, const char *name)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;

	if (!io_req)
		return lo_oper.symlink(req, target, parent, name);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_lookup_entry);
	io_uring_prep_symlinkat(sqe, target, io_req->parent_fd, name);
}

static void ptrll_link(fuse_req_t req, fuse_ino_t ino, fuse_ino_t parent,
		       const char *name)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;
	int fd;

	if (!io_req)
		return lo_oper.link(req, ino, parent, name);
	fd = lo_fd(req, ino);
	sprintf(io_req->procname, "/proc/self/fd/%d", fd);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_lookup_entry);
	io_uring_prep_linkat(sqe, AT_FDCWD, io_req->procname, io_req->parent_fd,
			     name, AT_SYMLINK_FOLLOW);
}

static void ptrll_rename(fuse_req_t req, fuse_ino_t parent, const char *name,
			 fuse_ino_t newparent, const char *newname, unsigned int flags)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;
	int old_fd, new_fd;

	if (!io_req)
		return lo_oper.rename(req, parent, name, newparent, newname, flags);
	old_fd = lo_fd(req, parent);
	new_fd = lo_fd(req, newparent);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_renameat(sqe, old_fd, name, new_fd, newname, flags);
}

static void ptrll_unlink(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;
	int fd;

	if (!io_req)
		return lo_oper.unlink(req, parent, name);
	fd = lo_fd(req, parent);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_unlinkat(sqe, fd, name, 0);
}

static void ptrll_rmdir(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;
	int fd;

	if (!io_req)
		return lo_oper.rmdir(req, parent, name);
	fd = lo_fd(req, parent);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_unlinkat(sqe, fd, name, AT_REMOVEDIR);
}

static void ptrll_reply_open(struct app_io_req *io_req, int fd)
{
	struct lo_data *lo = lo_data(io_req->req);
	struct fuse_file_info *fi = &io_req->fi;
	struct io_uring_sqe *sqe;

	if (fd < 0)
		return ptrll_reply_status(io_req, fd);
	fi->fh = fd;
	fi->direct_io = lo->cache == CACHE_NEVER || (fi->flags & O_DIRECT);
	fi->keep_cache = lo->cache == CACHE_ALWAYS;
	fi->parallel_direct_writes = 1;
	fi->io_uring_zero_copy = reactor.zero_copy;
	if (!io_req->create) {
		fuse_reply_open(io_req->req, fi);
		return;
	}

	/* A rename between create and lookup could return a different inode. */
	sprintf(io_req->procname, "/proc/self/fd/%d", fd);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_stat_entry);
	io_uring_prep_openat(sqe, AT_FDCWD, io_req->procname, O_PATH, 0);
}

static void ptrll_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct lo_data *lo = lo_data(req);
	struct io_uring_sqe *sqe;
	int fd;

	if (!io_req)
		return lo_oper.open(req, ino, fi);
	fd = lo_fd(req, ino);
	sprintf(io_req->procname, "/proc/self/fd/%d", fd);
	io_req->fi = *fi;
	lo_open_flags(lo, &io_req->fi);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_open);
	io_uring_prep_openat(sqe, AT_FDCWD, io_req->procname, io_req->fi.flags & ~O_NOFOLLOW, 0);
}

static void ptrll_create_file(struct app_io_req *io_req, fuse_ino_t parent, const char *name,
			      mode_t mode, struct fuse_file_info *fi, int flags)
{
	struct lo_data *lo = lo_data(io_req->req);
	int fd = lo_fd(io_req->req, parent);
	struct io_uring_sqe *sqe;

	io_req->create = true;
	io_req->fi = *fi;
	lo_open_flags(lo, &io_req->fi);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_open);
	io_uring_prep_openat(sqe, fd, name, (io_req->fi.flags | flags) & ~O_NOFOLLOW, mode);
}

static void ptrll_create(fuse_req_t req, fuse_ino_t parent, const char *name,
			 mode_t mode, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	if (!io_req)
		return lo_oper.create(req, parent, name, mode, fi);
	ptrll_create_file(io_req, parent, name, mode, fi, O_CREAT);
}

static void ptrll_tmpfile(fuse_req_t req, fuse_ino_t parent, mode_t mode,
			  struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	if (!io_req)
		return lo_oper.tmpfile(req, parent, mode, fi);
	ptrll_create_file(io_req, parent, ".", mode, fi, O_TMPFILE);
}

static void ptrll_reply_opendir(struct app_io_req *io_req, int fd)
{
	if (fd < 0)
		return ptrll_reply_status(io_req, fd);
	lo_open_dir(io_req->req, fd, &io_req->fi);
}

static void ptrll_opendir(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;
	int fd;

	if (!io_req)
		return lo_oper.opendir(req, ino, fi);
	fd = lo_fd(req, ino);
	io_req->fi = *fi;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_opendir);
	io_uring_prep_openat(sqe, fd, ".", O_RDONLY | O_DIRECTORY, 0);
}

static void ptrll_release(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;

	if (!io_req)
		return lo_oper.release(req, ino, fi);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_close(sqe, fi->fh);
}

static void ptrll_flush(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct lo_data *lo = lo_data(req);
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	bool on_ring = fuse_req_is_uring(req);
	int fd;

	if (!on_ring)
		return lo_oper.flush(req, ino, fi);
	pthread_mutex_lock(&lo->mutex);
	fd = dup(fi->fh);
	pthread_mutex_unlock(&lo->mutex);
	if (fd < 0)
		return (void)fuse_reply_err(req, errno);
	io_req = ptrll_init_io_req(req);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_close(sqe, fd);
}

static void ptrll_fsync(fuse_req_t req, fuse_ino_t ino, int datasync,
			struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;

	if (!io_req)
		return lo_oper.fsync(req, ino, datasync, fi);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_fsync(sqe, fi->fh, datasync ? IORING_FSYNC_DATASYNC : 0);
}

static void ptrll_fsyncdir(fuse_req_t req, fuse_ino_t ino, int datasync,
			   struct fuse_file_info *fi)
{
	struct lo_dirp *dir = lo_dirp(fi);
	struct fuse_file_info file = { .fh = dirfd(dir->dp) };

	ptrll_fsync(req, ino, datasync, &file);
}

static void ptrll_fallocate(fuse_req_t req, fuse_ino_t ino, int mode, off_t offset,
			    off_t length, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);
	struct io_uring_sqe *sqe;

	if (!io_req)
		return lo_oper.fallocate(req, ino, mode, offset, length, fi);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_fallocate(sqe, fi->fh, mode, offset, length);
}

#ifdef HAVE_URING_FTRUNCATE
static void ptrll_stat_truncated(struct app_io_req *io_req, int result)
{
	if (io_req->temporary_fd) {
		close(io_req->fd);
		io_req->fd = io_req->inode_fd;
	}
	if (result < 0)
		return ptrll_reply_status(io_req, result);
	ptrll_stat_fd(io_req, ptrll_reply_attr);
}

static void ptrll_truncate_file(struct app_io_req *io_req, int fd)
{
	struct io_uring_sqe *sqe;

	if (fd < 0)
		return ptrll_reply_status(io_req, fd);
	io_req->fd = fd;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_stat_truncated);
	io_uring_prep_ftruncate(sqe, fd, io_req->length);
}

static void ptrll_setattr(fuse_req_t req, fuse_ino_t ino, struct stat *attr,
			  int valid, struct fuse_file_info *fi)
{
	const int other = FUSE_SET_ATTR_MODE | FUSE_SET_ATTR_UID | FUSE_SET_ATTR_GID |
			  FUSE_SET_ATTR_ATIME | FUSE_SET_ATTR_MTIME;
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;

	io_req = (valid & FUSE_SET_ATTR_SIZE) && !(valid & other) ?
		 ptrll_init_io_req(req) : NULL;
	if (!io_req)
		return lo_oper.setattr(req, ino, attr, valid, fi);

	io_req->length = attr->st_size;
	if (fi)
		return ptrll_truncate_file(io_req, fi->fh);
	io_req->temporary_fd = true;
	io_req->inode_fd = lo_fd(req, ino);
	sprintf(io_req->procname, "/proc/self/fd/%d", io_req->inode_fd);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_truncate_file);
	io_uring_prep_openat(sqe, AT_FDCWD, io_req->procname, O_WRONLY, 0);
}
#endif

static void ptrll_reply_xattr(struct app_io_req *io_req, int result)
{
	if (result < 0 || io_req->payload)
		return ptrll_reply_bytes(io_req, result);
	fuse_reply_xattr(io_req->req, result);
}

static void ptrll_getxattr(fuse_req_t req, fuse_ino_t ino, const char *name, size_t size)
{
	struct lo_data *lo = lo_data(req);
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!lo->xattr)
		return (void)fuse_reply_err(req, ENOSYS);

	io_req = ptrll_init_io_req(req);
	if (!io_req)
		return lo_oper.getxattr(req, ino, name, size);

	fd = lo_fd(req, ino);
	sprintf(io_req->procname, "/proc/self/fd/%d", fd);
	if (size) {
		size_t capacity;

		io_req->payload = ptrll_get_payload_buf(req, &capacity);
		if (size > capacity)
			size = capacity;
	}
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_xattr);
	io_uring_prep_getxattr(sqe, name, io_req->payload, io_req->procname, size);
}

static void ptrll_setxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
			   const char *value, size_t size, int flags)
{
	struct lo_data *lo = lo_data(req);
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!lo->xattr)
		return (void)fuse_reply_err(req, ENOSYS);

	io_req = ptrll_init_io_req(req);
	if (!io_req)
		return lo_oper.setxattr(req, ino, name, value, size, flags);

	fd = lo_fd(req, ino);
	sprintf(io_req->procname, "/proc/self/fd/%d", fd);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_setxattr(sqe, name, value, io_req->procname, flags, size);
}

static void ptrll_retry_flock(struct app_io_req *io_req, int result)
{
	static struct __kernel_timespec retry_delay = { .tv_nsec = 10000000 };
	struct io_uring_sqe *sqe;
	bool exiting = fuse_session_exited(reactor.se);
	int ret;

	if (exiting)
		return ptrll_reply_status(io_req, -EINTR);
	if (result < 0 && result != -ETIME)
		return ptrll_reply_status(io_req, result);

	/*
	 * Blocking here would prevent the reactor from serving LOCK_UN.
	 * io_uring has no lock op, so flock() on a network filesystem can still block.
	 */
	ret = flock(io_req->fd, io_req->lock_op | LOCK_NB);
	if (!ret || errno != EWOULDBLOCK || (io_req->lock_op & LOCK_NB))
		return ptrll_reply_status(io_req, ret ? -errno : 0);

	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_retry_flock);
	io_uring_prep_timeout(sqe, &retry_delay, 0, 0);
}

static void ptrll_flock(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi,
			int op)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	if (!io_req)
		return lo_oper.flock(req, ino, fi, op);
	io_req->fd = fi->fh;
	io_req->lock_op = op;
	ptrll_retry_flock(io_req, 0);
}

static void ptrll_init(void *userdata, struct fuse_conn_info *conn)
{
	lo_init(userdata, conn);
	conn->max_write = PTRLL_MAX_WRITE;
}

static const struct fuse_lowlevel_ops reactor_ops = {
	.init		= ptrll_init,
	.destroy	= lo_destroy,
	.lookup		= ptrll_lookup,
	.mkdir		= ptrll_mkdir,
	.mknod		= ptrll_mknod,
	.symlink	= ptrll_symlink,
	.link		= ptrll_link,
	.unlink		= ptrll_unlink,
	.rmdir		= ptrll_rmdir,
	.rename		= ptrll_rename,
	.forget		= lo_forget,
	.forget_multi	= lo_forget_multi,
	.getattr	= ptrll_getattr,
#ifdef HAVE_URING_FTRUNCATE
	.setattr	= ptrll_setattr,
#else
	.setattr	= lo_setattr,
#endif
	.readlink	= lo_readlink,
	.opendir	= ptrll_opendir,
	.readdir	= lo_readdir,
	.readdirplus	= lo_readdirplus,
	.releasedir	= lo_releasedir,
	.fsyncdir	= ptrll_fsyncdir,
	.create		= ptrll_create,
	.tmpfile	= ptrll_tmpfile,
	.open		= ptrll_open,
	.release	= ptrll_release,
	.flush		= ptrll_flush,
	.fsync		= ptrll_fsync,
	.read		= ptrll_read,
	.write		= ptrll_write,
	.statfs		= lo_statfs,
	.fallocate	= ptrll_fallocate,
	.flock		= ptrll_flock,
	.getxattr	= ptrll_getxattr,
	.listxattr	= lo_listxattr,
	.setxattr	= ptrll_setxattr,
	.removexattr	= lo_removexattr,
#ifdef HAVE_COPY_FILE_RANGE
	.copy_file_range = lo_copy_file_range,
#endif
	.lseek		= lo_lseek,
#ifdef HAVE_STATX
	.statx		= ptrll_statx,
#endif
};

/* Frees the memory that libfuse uses until the session is released. */
static void ptrll_free_entries(void *app_ctx)
{
	(void)app_ctx;

	for (unsigned int thread_idx = 0; thread_idx < reactor.nr_threads; thread_idx++)
		free(reactor.threads[thread_idx].entries);
	free(reactor.threads);
}

static struct fuse_session *ptrll_session_new(struct fuse_args *args, struct lo_data *lo)
{
	const struct fuse_uring_app_ops hooks = {
		.alloc_payload_mem	= ptrll_payload_mem_alloc,
		.free_payload_mem	= ptrll_payload_mem_free,
		.get_sqe		= ptrll_fuse_sqe_get,
		.session_released	= ptrll_free_entries,
	};
	const char *depth = getenv("FUSE_URING_QUEUE_DEPTH");
	struct fuse_session *se;
	int ret;

	reactor.depth = depth ? atoi(depth) : DEFAULT_QUEUE_DEPTH;
	reactor.threads_per_node = DEFAULT_THREADS_PER_NODE;
	ret = fuse_opt_parse(args, &reactor, reactor_opts, NULL);
	if (ret)
		return NULL;

	if (reactor.bufpool || reactor.zero_copy)
		reactor.flags |= FUSE_URING_QUEUE_BUFPOOL;
	if (reactor.zero_copy)
		reactor.flags |= FUSE_URING_QUEUE_ZERO_COPY;

	se = fuse_session_new(args, &reactor_ops, sizeof(reactor_ops), lo);
	if (!se)
		return NULL;
	ret = fuse_uring_use_app_rings(se, &hooks, sizeof(hooks));
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "fuse_uring_use_app_rings(): %s\n",
			 strerror(-ret));
		fuse_session_destroy(se);
		return NULL;
	}
	reactor.nr_queues = fuse_app_uring_get_nr_queues(se);
	reactor.ring_flags = fuse_app_uring_get_ring_flags(se);
	return se;
}

static int ptrll_add_bufpool(unsigned int queue_idx)
{
	unsigned int qid = this_reactor->qids[queue_idx];
	struct fuse_uring_bufpool pool = { .fub_buf_index = -1 };
	size_t chunk = fuse_app_uring_get_bufpool_chunk_sz(reactor.se);
	int ret;

	if (chunk > UINT32_MAX / reactor.depth)
		return -EOVERFLOW;
	pool.fub_size = chunk * reactor.depth;
	if (!queue_idx) {
		if (pool.fub_size > SIZE_MAX / this_reactor->nr_qids)
			return -EOVERFLOW;
		this_reactor->pools_size = pool.fub_size * this_reactor->nr_qids;
		this_reactor->pools = mmap(NULL, this_reactor->pools_size,
					   PROT_READ | PROT_WRITE,
					   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (this_reactor->pools == MAP_FAILED)
			return -errno;
	}

	pool.fub_addr = (char *)this_reactor->pools + queue_idx * pool.fub_size;
	ret = fuse_app_uring_add_bufpool(reactor.se, qid, &pool);
	if (ret)
		fuse_log(FUSE_LOG_ERR, "fuse_app_uring_add_bufpool(%u): %s\n", qid, strerror(-ret));
	return ret;
}

static int ptrll_register_queue(unsigned int queue_idx)
{
	unsigned int qid = this_reactor->qids[queue_idx];
	const struct fuse_uring_queue_params params = {
		.fuqp_fuse_fd_index	= FUSE_FD_INDEX,
		.fuqp_max_entries	= reactor.depth,
		.fuqp_flags		= reactor.flags,
		.fuqp_zero_copy_base	= queue_idx * reactor.depth,
	};
	const struct timespec pause = { .tv_nsec = 1000000 };
	int ret;

	do {
		bool exiting = fuse_session_exited(reactor.se);

		if (exiting)
			return -EINTR;
		ret = fuse_app_uring_prepare_queue(reactor.se, qid, &params);
		if (ret == -EAGAIN)
			nanosleep(&pause, NULL);
	} while (ret == -EAGAIN);
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "fuse_app_uring_prepare_queue(%u): %s\n",
			 qid, strerror(-ret));
		return ret;
	}

	if (reactor.flags & FUSE_URING_QUEUE_BUFPOOL) {
		ret = ptrll_add_bufpool(queue_idx);
		if (ret)
			return ret;
	}

	for (unsigned int entry_idx = 0; entry_idx < reactor.depth; entry_idx++) {
		size_t thread_entry_idx = queue_idx * reactor.depth + entry_idx;
		struct ptrll_entry *entry = (struct ptrll_entry *)
			(this_reactor->entries + thread_entry_idx * reactor.entry_stride);

		ret = fuse_app_uring_register_entry(reactor.se, qid,
						    (struct fuse_ring_ent *)entry->fuse_ent);
		if (ret) {
			fuse_log(FUSE_LOG_ERR, "fuse_app_uring_register_entry(%u): %s\n",
				 qid, strerror(-ret));
			return ret;
		}
	}
	return 0;
}

/*
 * Serves FUSE requests and their file I/O on the ring until
 * fuse_session_exit() and the file I/O still in flight has completed.
 */
static void ptrll_event_loop(void)
{
	while (!this_reactor->teardown || this_reactor->underlying_fs_inflight) {
		struct io_uring_cqe *cqe;
		unsigned int head;
		unsigned int reaped = 0;
		int ret = io_uring_submit_and_wait(&this_reactor->ring, 1);

		if (ret == -EINTR)
			continue;
		if (ret < 0) {
			fuse_log(FUSE_LOG_ERR, "io_uring_submit_and_wait(): %s\n", strerror(-ret));
			abort();
		}
		io_uring_for_each_cqe(&this_reactor->ring, head, cqe) {
			ptrll_process_cqe(cqe);
			reaped++;
		}
		io_uring_cq_advance(&this_reactor->ring, reaped);
		ptrll_submit_queued_ios();
	}
}

static int ptrll_register_files_and_buffers(unsigned int entries)
{
	int fd = fuse_session_fd(reactor.se);
	int ret = io_uring_register_files(&this_reactor->ring, &fd, 1);

	if (ret) {
		fuse_log(FUSE_LOG_ERR, "io_uring_register_files(): %s\n", strerror(-ret));
		return ret;
	}

	if (reactor.zero_copy) {
		ret = io_uring_register_buffers_sparse(&this_reactor->ring, entries);
		if (ret) {
			fuse_log(FUSE_LOG_ERR, "io_uring_register_buffers_sparse(%u): %s\n",
				 entries, strerror(-ret));
			return ret;
		}
	}

	for (unsigned int queue_idx = 0; queue_idx < this_reactor->nr_qids; queue_idx++) {
		ret = ptrll_register_queue(queue_idx);
		if (ret)
			return ret;
	}
	return 0;
}

static void *ptrll_thread(void *arg)
{
	unsigned int entries;
	struct io_uring_params params = {
		.flags = reactor.ring_flags | IORING_SETUP_SINGLE_ISSUER |
			 IORING_SETUP_DEFER_TASKRUN,
	};
	struct io_uring_cqe cqe = { .res = -ENOTCONN };
	struct io_uring_sqe *sqe;
	int ret;

	this_reactor = arg;
	entries = reactor.depth * this_reactor->nr_qids;
	if (entries > IORING_MAX_ENTRIES) {
		this_reactor->error = -EINVAL;
		fuse_session_exit(reactor.se);
		goto out;
	}

	this_reactor->entries = calloc(entries, reactor.entry_stride);
	this_reactor->pending = calloc(entries, sizeof(*this_reactor->pending));
	this_reactor->user_data = calloc(entries + 1, sizeof(*this_reactor->user_data));
	if (!this_reactor->entries || !this_reactor->pending || !this_reactor->user_data) {
		this_reactor->error = -ENOMEM;
		fuse_session_exit(reactor.se);
		goto out;
	}
	SLIST_INIT(&this_reactor->free_user_data);
	for (unsigned int idx = 0; idx < entries + 1; idx++) {
		this_reactor->user_data[idx].type = SQE_FREE;
		SLIST_INSERT_HEAD(&this_reactor->free_user_data, &this_reactor->user_data[idx],
				  next);
	}

	ret = io_uring_queue_init_params(entries, &this_reactor->ring, &params);
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "io_uring_queue_init_params(%u): %s\n",
			 entries, strerror(-ret));
		this_reactor->error = ret;
		fuse_session_exit(reactor.se);
		goto out;
	}

	sqe = ptrll_sqe_get();
	io_uring_prep_poll_add(sqe, fuse_get_session_exit_fd(reactor.se), POLLIN);
	io_uring_sqe_set_data(sqe, ptrll_user_data_get(SQE_TEARDOWN, NULL));

	ret = ptrll_register_files_and_buffers(entries);
	if (ret) {
		this_reactor->error = ret;
		fuse_session_exit(reactor.se);
	}
	ptrll_event_loop();

	/* commits from the last reaped batch are still in the SQ */
	io_uring_submit(&this_reactor->ring);
	io_uring_queue_exit(&this_reactor->ring);

	/* Ring exit cancels idle fetches; their -ENOTCONN goes to the unmapped CQ ring */
	for (unsigned int idx = 0; idx < entries + 1; idx++) {
		struct app_user_data *ud = &this_reactor->user_data[idx];

		if (ud->type != SQE_FUSE)
			continue;
		cqe.user_data = (uintptr_t)ud;
		ptrll_process_cqe(&cqe);
	}
	if (this_reactor->pools && this_reactor->pools != MAP_FAILED)
		munmap(this_reactor->pools, this_reactor->pools_size);
out:
	free(this_reactor->pending);
	free(this_reactor->user_data);
	return NULL;
}

/*
 * Finds the NUMA node of each CPU by running on it. A CPU that
 * sched_setaffinity() rejects (offline) gets node 0 and stays out of @runnable.
 */
static int ptrll_cpu_nodes(unsigned int *nodes, cpu_set_t *runnable, unsigned int nr_cpus)
{
	cpu_set_t original, one_cpu;
	int ret = sched_getaffinity(0, sizeof(original), &original);

	if (ret)
		return -errno;
	CPU_ZERO(runnable);
	for (unsigned int cpu = 0; cpu < nr_cpus; cpu++) {
		CPU_ZERO(&one_cpu);
		CPU_SET(cpu, &one_cpu);
		nodes[cpu] = 0;
		ret = sched_setaffinity(0, sizeof(one_cpu), &one_cpu);
		if (ret && errno != EINVAL) {
			ret = -errno;
			break;
		}
		if (!ret) {
			getcpu(NULL, &nodes[cpu]);
			CPU_SET(cpu, runnable);
		}
		ret = 0;
	}
	sched_setaffinity(0, sizeof(original), &original);
	return ret;
}

static int ptrll_join(void)
{
	int error = 0;
	int ret;

	fuse_session_exit(reactor.se);
	for (unsigned int thread_idx = 0; thread_idx < reactor.nr_threads; thread_idx++) {
		struct reactor_thread *thread = &reactor.threads[thread_idx];

		ret = pthread_join(thread->thread, NULL);
		if (ret) {
			fuse_log(FUSE_LOG_ERR, "pthread_join(): %s\n", strerror(ret));
			abort();
		}
		if (!error)
			error = thread->error;
	}
	free(reactor.qids);
	return error;
}

static int ptrll_start(struct fuse_session *se)
{
	uint64_t entries = (uint64_t)reactor.nr_queues * reactor.depth;
	unsigned int nr_queues = reactor.nr_queues;
	unsigned int *nodes = NULL;
	cpu_set_t runnable;
	unsigned int nr_planned = 0;
	unsigned int nr_assigned = 0;
	int ret;

	if (!entries || entries > UINT32_MAX ||
	    (reactor.zero_copy && entries > UINT16_MAX + 1U)) {
		fuse_log(FUSE_LOG_ERR, "Invalid io_uring queue depth %u\n", reactor.depth);
		return -EINVAL;
	}
	if (!reactor.threads_per_node) {
		fuse_log(FUSE_LOG_ERR, "threads_per_node must be at least 1\n");
		return -EINVAL;
	}

	reactor.se = se;
	reactor.entry_stride = sizeof(struct ptrll_entry) + fuse_app_uring_get_entry_size();
	nodes = calloc(nr_queues, sizeof(*nodes));
	reactor.qids = calloc(nr_queues, sizeof(*reactor.qids));

	/* at most one thread per qid */
	reactor.threads = calloc(nr_queues, sizeof(*reactor.threads));
	if (!nodes || !reactor.qids || !reactor.threads) {
		ret = -ENOMEM;
		goto out;
	}
	ret = ptrll_cpu_nodes(nodes, &runnable, nr_queues);
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "sched_setaffinity(): %s\n", strerror(-ret));
		goto out;
	}

	for (unsigned int node = 0; nr_assigned < nr_queues; node++) {
		unsigned int node_start = nr_assigned;
		unsigned int nr_node_qids;
		unsigned int nr_node_threads;

		for (unsigned int cpu = 0; cpu < nr_queues; cpu++) {
			if (nodes[cpu] == node)
				reactor.qids[nr_assigned++] = cpu;
		}
		nr_node_qids = nr_assigned - node_start;
		nr_node_threads = reactor.threads_per_node < nr_node_qids ?
				  reactor.threads_per_node : nr_node_qids;
		for (unsigned int group = 0; group < nr_node_threads; group++) {
			struct reactor_thread *thread = &reactor.threads[nr_planned++];
			unsigned int start = nr_node_qids * group / nr_node_threads;
			unsigned int end = nr_node_qids * (group + 1) / nr_node_threads;

			thread->qids = &reactor.qids[node_start + start];
			thread->nr_qids = end - start;
		}
	}

	for (unsigned int thread_idx = 0; thread_idx < nr_planned; thread_idx++) {
		struct reactor_thread *thread = &reactor.threads[thread_idx];
		unsigned int node = nodes[thread->qids[0]];
		pthread_attr_t attr;
		cpu_set_t cpus;

		/* pthread_create() fails with EINVAL on a set of offline CPUs only */
		CPU_ZERO(&cpus);
		for (unsigned int cpu = 0; cpu < nr_queues; cpu++) {
			if (nodes[cpu] == node && CPU_ISSET(cpu, &runnable))
				CPU_SET(cpu, &cpus);
		}
		pthread_attr_init(&attr);

		/* empty under taskset: node 0 holds only the CPUs outside the allowed set */
		if (CPU_COUNT(&cpus))
			pthread_attr_setaffinity_np(&attr, sizeof(cpus), &cpus);
		ret = pthread_create(&thread->thread, &attr, ptrll_thread, thread);
		pthread_attr_destroy(&attr);
		if (ret) {
			fuse_log(FUSE_LOG_ERR, "pthread_create(): %s\n", strerror(ret));
			ret = -ret;
			goto out;
		}
		reactor.nr_threads++;
	}

out:
	free(nodes);
	if (ret)
		ptrll_join();
	return ret;
}

int main(int argc, char *argv[])
{
	struct lo_data lo = { .args = FUSE_ARGS_INIT(argc, argv) };
	int ret;
	int reactor_error;
	bool started;

	ret = lo_setup(&lo);
	if (!ret && lo.opts.show_help)
		ptrll_help();
	if (ret || lo.opts.show_help || lo.opts.show_version)
		goto out;

	lo.se = ptrll_session_new(&lo.args, &lo);
	ret = lo_mount(&lo);
	if (ret) {
		if (fuse_daemonize_early_is_active())
			fuse_daemonize_early_fail(ret);
		goto out;
	}

	ret = ptrll_start(lo.se);
	started = !ret;
	if (started)
		ret = lo_loop(&lo);
	else if (fuse_daemonize_early_is_active())
		fuse_daemonize_early_fail(ret);
	if (started) {
		reactor_error = ptrll_join();
		if (reactor_error)
			ret = reactor_error;
	}
	fuse_session_unmount(lo.se);
out:
	lo_cleanup(&lo);
	return ret ? 1 : 0;
}
