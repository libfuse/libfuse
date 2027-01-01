/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2025  Bernd Schubert <bschubert@ddn.com>
 *
 * Implementation of (most of) FUSE-over-io-uring.
 *
 * This program can be distributed under the terms of the GNU LGPLv2.
 * See the file LGPL2.txt
 */

#define _GNU_SOURCE

#include "fuse_i.h"
#include "fuse_kernel.h"
#include "fuse_uring_i.h"
#include "fuse_tsan_i.h"

#include <stdalign.h>
#include <stddef.h>
#include <stdlib.h>
#include <liburing.h>
#include <sys/sysinfo.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/mempolicy.h>
#include <pthread.h>
#include <stdio.h>
#include <linux/sched.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <time.h>

/* Size of command data area in SQE when IORING_SETUP_SQE128 is used */
#define FUSE_URING_MAX_SQE128_CMD_DATA 80

#define FUSE_URING_DRAIN_POLL_US	10000
#define FUSE_URING_SUBMIT_MAX_RETRIES	100
#define FUSE_URING_MAX_ENTRIES		32768

/*
 * A queue's bufpool is the only buffer the queue registers with io_uring, so
 * it always lands at index 0 of the ring's registered buffer table.
 */
#define FUSE_URING_BUFPOOL_BUF_INDEX 0

struct fuse_ring_ent {
	struct fuse_ring_queue *ring_queue; /* back pointer */
	struct fuse_req req;

	struct fuse_uring_req_header *req_header;
	void *op_payload;
	size_t req_payload_sz;

	/* commit id of a fuse request */
	uint64_t req_commit_id;

	enum fuse_uring_cmd last_cmd;

	/*
	 * Fixed buffer slot in the application's ring where the kernel puts
	 * the pages of a zero-copy READ or WRITE. Unused without
	 * FUSE_URING_QUEUE_ZERO_COPY.
	 */
	uint16_t zero_copy_index;

	/* header and payload */
	struct iovec iov[2];
};

struct fuse_ring_queue {
	/* back pointer */
	struct fuse_ring_pool *ring_pool;
	int qid;
	pthread_t tid;
	int eventfd;
	size_t req_header_sz;
	struct io_uring ring;

	/*
	 * All payload buffers of this queue are in one contiguous mapping.
	 *
	 * In bufpool mode the kernel owns the assignment of buffers to entries
	 * and tells us per request which one it picked. Otherwise each entry
	 * keeps one buffer of the mapping for the lifetime of the ring.
	 */
	void *payload_mem;
	size_t payload_mem_sz;

	/*
	 * Index of payload_mem in this ring's registered buffer table, or -1
	 * where it is not registered (eg every queue not on a bufpool, or a
	 * pooled one whose registration RLIMIT_MEMLOCK refused.
	 */
	int bufpool_buf_index;

	/*
	 * Let the kernel manage the payload memory regions for the queues
	 * instead of allocating + binding a buffer to every entry for the
	 * lifetime of the ring. Only allowed if the kernel has advertised
	 * FUSE_HAS_IO_URING_BUFPOOL.
	 */
	bool use_bufpool;

	pthread_mutex_t ring_lock;

	/* batched inline replies across cqe handling; flushed by the loop */
	_Atomic bool cqe_processing;

	/* the ring thread submits for every replier until its queue is empty */
	_Atomic bool draining;

	/* one for the pool, one per entry handed to the application */
	_Atomic int ref_cnt;

	/* Only for application-owned rings, all zero on libfuse-owned rings */
	struct {
		/* The fuse server created the ring and submits its SQEs */
		bool app_owned;

		/*
		 * Position of the /dev/fuse fd in the array of fds that the
		 * fuse server passed to io_uring_register_files()
		 */
		unsigned int app_fuse_fd_index;

		/* Entries registered so far, at most max_entries */
		unsigned int app_nr_entries;

		/*
		 * Set by the alloc_payload_mem() callback or by
		 * fuse_app_uring_add_bufpool(), for example to a
		 * struct ibv_mr *, or NULL. The fuse server gets it back from
		 * fuse_req_get_payload().
		 */
		void *app_payload_mem_handle;

		/*
		 * True from fuse_app_uring_add_bufpool() until the kernel has the
		 * buffer pool. Entries registered in between are sent to the
		 * kernel only after that.
		 */
		bool app_setup_pending;

		/*
		 * FUSE_URING_QUEUE_ZERO_COPY is set for this queue: files opened
		 * with fi->io_uring_zero_copy are read and written without
		 * copying the data to a payload buffer
		 */
		bool app_zero_copy;

		/* Fixed buffer slot of the first entry, the others follow */
		unsigned int app_zero_copy_base;
	};

	size_t max_entries;

	/*
	 * Array of max_entries pointers. On its own rings libfuse allocates
	 * every entry. On application-owned rings the application does, and only
	 * the first app_nr_entries pointers are set.
	 */
	struct fuse_ring_ent **ent;
};

/**
 * Main fuse_ring structure, holds all fuse-ring data
 */
struct fuse_ring_pool {
	struct fuse_session *se;

	/*
	 * Held by se->uring.pool and by every queue; a queue teardown could
	 * not clean up keeps the pool, and through it the session, alive.
	 */
	_Atomic int ref_cnt;

	/*
	 * Ring teardown in progress. Not se->mt_exited: a failed
	 * fuse_uring_start() falls back to /dev/fuse and keeps serving.
	 */
	_Atomic bool stopping;

	/* mirror of se->conn.io_uring_single_issuer, fixed at ring creation */
	bool single_issuer;

	/* number of queues */
	size_t nr_queues;

	/* max payload size for fuse requests*/
	size_t max_req_payload_sz;

	/*
	 * Size of one payload buffer within a queue's payload_mem. At least
	 * max_req_payload_sz.
	 */
	size_t payload_chunk_sz;

	unsigned int started_threads;
	unsigned int failed_threads;

	/* Avoid sending queue entries before FUSE_INIT reply*/
	sem_t init_sem;

	pthread_cond_t thread_start_cond;
	pthread_mutex_t thread_start_mutex;

	/* pointer to the first queue */
	struct fuse_ring_queue *queues;
};

static struct fuse_ring_queue *
fuse_uring_get_queue(struct fuse_ring_pool *fuse_ring, int qid)
{
	return &fuse_ring->queues[qid];
}

static void fuse_uring_register_sqe_fill(struct fuse_ring_queue *queue,
					 struct fuse_ring_ent *ent,
					 struct io_uring_sqe *sqe);

/**
 * return a pointer to the 80B area
 */
static void *fuse_uring_get_sqe_cmd(struct io_uring_sqe *sqe)
{
	return (void *)&sqe->cmd[0];
}

static void fuse_uring_sqe_set_req_data(struct fuse_uring_cmd_req *req,
					const unsigned int qid,
					const uint64_t commit_id)
{
	/*
	 * SQEs are recycled and liburing does not clear the 80B command area,
	 * so what a previous command left in the reserved fields and in the
	 * union would be read back as this command's. The kernel rejects a
	 * REGISTER whose ent_zero_copy_buf_index is set on a queue that is not
	 * a zero-copy one, and an ADD_BUFPOOL with a non-zero reserved field.
	 */
	memset(req, 0, sizeof(*req));

	req->qid = qid;
	req->commit_id = commit_id;
}

/*
 * Set the SQE fields that are common to all fuse-io-uring commands
 *
 * @fuse_fd_index: position of the /dev/fuse fd in the array of fds that was
 *                 passed to io_uring_register_files()
 *   - libfuse-owned ring: always 0, /dev/fuse is the only fd in the array
 *   - application-owned ring: the application registers the array and sets
 *     the position in struct fuse_uring_queue_params, e.g. 1 for
 *     files[] = { socket_fd, fuse_fd }
 */
static void
fuse_uring_sqe_prepare(struct io_uring_sqe *sqe, __u32 cmd_op,
		       unsigned int fuse_fd_index)
{
	// get_sqe() of the application has already set user_data.
	const __u64 user_data = sqe->user_data;

	memset(sqe, 0, sizeof(*sqe));
	sqe->user_data = user_data;

	sqe->opcode = IORING_OP_URING_CMD;

	/*
	 * IOSQE_FIXED_FILE: fd is the index to the fd *array*
	 * given to io_uring_register_files()
	 */
	sqe->flags = IOSQE_FIXED_FILE;
	sqe->fd = fuse_fd_index;
	sqe->cmd_op = cmd_op;
}

/*
 * Point the SQE at the queue's registered bufpool. The kernel refuses any
 * command that imports a payload from a registered bufpool without it, so this
 * has to be applied to every REGISTER, COMMIT_AND_FETCH and ADD_BUFPOOL SQE of
 * such a queue. A no-op if the pool is not registered.
 */
static void fuse_uring_sqe_set_bufpool(struct io_uring_sqe *sqe,
				       const struct fuse_ring_queue *queue)
{
	if (queue->bufpool_buf_index < 0)
		return;

	sqe->uring_cmd_flags |= IORING_URING_CMD_FIXED;
	sqe->buf_index = queue->bufpool_buf_index;
}

static int fuse_uring_submit(struct fuse_ring_queue *queue, unsigned int wait_nr)
{
	unsigned int retries = 0;

	do {
		struct fuse_session *se = queue->ring_pool->se;
		int res = io_uring_submit_and_wait(&queue->ring, wait_nr);
		if (res == -EINTR)
			continue;
		if (res == -EAGAIN && retries++ < FUSE_URING_SUBMIT_MAX_RETRIES) {
			usleep(FUSE_URING_DRAIN_POLL_US);
			continue;
		}
		if (res < 0) {
			se->error = res;
			fuse_log(FUSE_LOG_ERR, "qid=%d failed to submit: %s\n",
				 queue->qid, strerror(-res));
			fuse_session_exit(se);
			return res;
		}
	} while (io_uring_sq_ready(&queue->ring));

	return 0;
}

static void fuse_uring_queue_get(struct fuse_ring_queue *queue);
static void fuse_uring_queue_put(struct fuse_ring_queue *queue);

/* Put the next command of @ent on the app-owned ring, for the app to submit */
static void fuse_uring_app_sqe_fill(struct fuse_ring_queue *queue,
				    struct fuse_ring_ent *ent,
				    enum fuse_uring_cmd cmd_op)
{
	struct fuse_session_uring *uring = &queue->ring_pool->se->uring;
	struct io_uring_sqe *sqe;
	struct fuse_uring_cmd_req *cmd;

	sqe = uring->app_ops.get_sqe(uring->app_ctx, queue->qid, ent);

	/* get_sqe() is documented to never return NULL */
	if (sqe == NULL) {
		fuse_log(FUSE_LOG_ERR, "qid=%d app get_sqe() returned NULL\n",
			 queue->qid);
		abort();
	}

	/* fuse_app_uring_process_cqe() sends it again on -EAGAIN and -EINTR */
	ent->last_cmd = cmd_op;
	fuse_uring_sqe_prepare(sqe, cmd_op, queue->app_fuse_fd_index);
	cmd = fuse_uring_get_sqe_cmd(sqe);
	sqe->addr = 0;
	sqe->len = 0;
	if (cmd_op != FUSE_IO_URING_CMD_ADD_QUEUE)
		fuse_uring_sqe_set_bufpool(sqe, queue);

	switch (cmd_op) {
	case FUSE_IO_URING_CMD_ADD_QUEUE:
		fuse_uring_sqe_set_req_data(cmd, queue->qid, 0);
		if (queue->app_zero_copy)
			cmd->flags = FUSE_URING_ZERO_COPY;
		break;
	case FUSE_IO_URING_CMD_ADD_BUFPOOL:
		fuse_uring_sqe_set_req_data(cmd, queue->qid, 0);
		cmd->bufpool.uaddr = (uintptr_t)queue->payload_mem;
		cmd->bufpool.len = queue->payload_mem_sz;
		break;
	case FUSE_IO_URING_CMD_REGISTER:
		fuse_uring_register_sqe_fill(queue, ent, sqe);
		if (queue->app_zero_copy)
			cmd->ent_zero_copy_buf_index = ent->zero_copy_index;
		break;
	case FUSE_IO_URING_CMD_COMMIT_AND_FETCH:
		fuse_uring_sqe_set_req_data(cmd, queue->qid, ent->req_commit_id);
		break;
	default:
		/* Only queued commands can complete or be retried. */
		abort();
	}

	/* held until the CQE, or until the reply of the request it brings */
	fuse_uring_queue_get(queue);
}

static int fuse_uring_commit_sqe(struct fuse_ring_pool *ring_pool,
				 struct fuse_ring_queue *queue,
				 struct fuse_ring_ent *ring_ent)
{
	const bool draining = atomic_load(&queue->draining);
	const bool locked = !ring_pool->single_issuer || draining;
	struct fuse_session *se = ring_pool->se;
	struct fuse_uring_req_header *rrh = ring_ent->req_header;
	struct fuse_out_header *out = (struct fuse_out_header *)&rrh->in_out;
	struct fuse_uring_ent_in_out *ent_in_out =
		(struct fuse_uring_ent_in_out *)&rrh->ring_ent_in_out;
	struct io_uring_sqe *sqe;
	int res = 0;

	if (queue->app_owned) {
		tsan_release_reply(se);

		/*
		 * App-owned ring: the SQE comes from the app's get_sqe() and
		 * the app submits it. No lock, the reactor thread replies.
		 */
		fuse_uring_app_sqe_fill(queue, ring_ent,
					FUSE_IO_URING_CMD_COMMIT_AND_FETCH);

		/* the request's queue reference; the queue may be gone after this */
		fuse_uring_queue_put(queue);
		return 0;
	}

	/*
	 * Multi-issuer: serialise every submission-side SQ access under
	 * ring_lock. Single-issuer: only the uring thread submits, so skip the
	 * lock and batch inline replies (cqe_processing), flushed by the next
	 * submit_and_wait().
	 */
	if (locked)
		pthread_mutex_lock(&queue->ring_lock);

	sqe = io_uring_get_sqe(&queue->ring);

	if (sqe == NULL) {
		/* This is an impossible condition, unless there is a bug.
		 * The kernel sent back an SQEs, which is assigned to a request.
		 * There is no way to get out of SQEs, as the number of
		 * SQEs matches the number tof requests.
		 */

		se->error = -EIO;
		fuse_log(FUSE_LOG_ERR, "Failed to get a ring SQEs\n");
		res = -EIO;
		goto out;
	}

	ring_ent->last_cmd = FUSE_IO_URING_CMD_COMMIT_AND_FETCH;
	fuse_uring_sqe_prepare(sqe, ring_ent->last_cmd, 0);
	io_uring_sqe_set_data(sqe, ring_ent);
	fuse_uring_sqe_set_bufpool(sqe, queue);
	fuse_uring_sqe_set_req_data(fuse_uring_get_sqe_cmd(sqe), queue->qid,
				    ring_ent->req_commit_id);

	if (se->debug) {
		fuse_log(FUSE_LOG_DEBUG, "    unique: %" PRIu64 ", result=%d\n",
			 out->unique, ent_in_out->payload_sz);
	}

	tsan_release_reply(se);

	/* while draining only the ring thread submits, for everyone */
	if (!draining &&
	    !atomic_load_explicit(&queue->cqe_processing, memory_order_relaxed))
		res = fuse_uring_submit(queue, 0);

out:
	if (locked)
		pthread_mutex_unlock(&queue->ring_lock);

	/* the request's queue reference; the queue may be gone after this */
	fuse_uring_queue_put(queue);

	return res < 0 ? res : 0;
}

int fuse_req_get_payload(fuse_req_t req, char **payload, size_t *payload_sz,
			 void **mem_handle)
{
	struct fuse_ring_ent *ring_ent;

	/* Not possible without io-uring interface */
	if (!req->flags.is_uring)
		return -EINVAL;

	ring_ent = container_of(req, struct fuse_ring_ent, req);

	if (ring_ent->req_header->ring_ent_in_out.flags & FUSE_URING_ENT_ZERO_COPY)
		return -ENODATA;

	*payload = ring_ent->op_payload;
	*payload_sz = ring_ent->req_payload_sz;

	/* opaque MR from the app payload hook (NULL with the default allocator) */
	if (mem_handle)
		*mem_handle = ring_ent->ring_queue->app_payload_mem_handle;

	return 0;
}

int fuse_req_get_zero_copy_index(fuse_req_t req)
{
	const struct fuse_ring_ent *ent;

	if (!req->flags.is_uring)
		return -1;
	ent = container_of(req, struct fuse_ring_ent, req);
	if (!(ent->req_header->ring_ent_in_out.flags & FUSE_URING_ENT_ZERO_COPY))
		return -1;
	return ent->zero_copy_index;
}

size_t fuse_app_uring_get_entry_size(void)
{
	return ROUND_UP(sizeof(struct fuse_ring_ent), alignof(max_align_t));
}

struct fuse_ring_ent *fuse_app_uring_get_entry(fuse_req_t req)
{
	struct fuse_ring_ent *ent;

	if (!req->flags.is_uring)
		return NULL;
	ent = container_of(req, struct fuse_ring_ent, req);
	return ent->ring_queue->app_owned ? ent : NULL;
}

int fuse_send_reply_uring(fuse_req_t req, int error, const void *arg, size_t argsize)
{
	int res;
	struct fuse_ring_ent *ring_ent =
		container_of(req, struct fuse_ring_ent, req);
	struct fuse_uring_req_header *rrh = ring_ent->req_header;
	struct fuse_out_header *out = (struct fuse_out_header *)&rrh->in_out;
	struct fuse_uring_ent_in_out *ent_in_out =
		(struct fuse_uring_ent_in_out *)&rrh->ring_ent_in_out;

	struct fuse_ring_queue *queue = ring_ent->ring_queue;
	struct fuse_ring_pool *ring_pool = queue->ring_pool;
	size_t max_payload_sz = ring_pool->max_req_payload_sz;

	if (argsize > max_payload_sz) {
		fuse_log(FUSE_LOG_ERR, "argsize %zu exceeds buffer size %zu",
			 argsize, max_payload_sz);
		error = -EINVAL;
	} else if (argsize && ring_ent->op_payload) {
		if (arg != ring_ent->op_payload)
			memcpy(ring_ent->op_payload, arg, argsize);
	}
	ent_in_out->payload_sz = argsize;

	out->error  = error;
	out->unique = req->unique;

	/* the entry can carry the next request as soon as it is committed */
	fuse_free_req(req);

	res = fuse_uring_commit_sqe(ring_pool, queue, ring_ent);

	return res;
}

int fuse_reply_data_uring(fuse_req_t req, struct fuse_bufvec *bufv,
		    enum fuse_buf_copy_flags flags)
{
	struct fuse_ring_ent *ring_ent =
		container_of(req, struct fuse_ring_ent, req);

	struct fuse_ring_queue *queue = ring_ent->ring_queue;
	struct fuse_ring_pool *ring_pool = queue->ring_pool;
	struct fuse_uring_req_header *rrh = ring_ent->req_header;
	struct fuse_out_header *out = (struct fuse_out_header *)&rrh->in_out;
	struct fuse_uring_ent_in_out *ent_in_out =
		(struct fuse_uring_ent_in_out *)&rrh->ring_ent_in_out;
	size_t max_payload_sz = ring_ent->req_payload_sz;
	struct fuse_bufvec dest_vec = FUSE_BUFVEC_INIT(max_payload_sz);
	int res;

	dest_vec.buf[0].mem = ring_ent->op_payload;
	dest_vec.buf[0].size = max_payload_sz;

	res = fuse_buf_copy(&dest_vec, bufv, flags);

	out->error  = res < 0 ? res : 0;
	out->unique = req->unique;

	ent_in_out->payload_sz = res > 0 ? res : 0;

	/* the entry can carry the next request as soon as it is committed */
	fuse_free_req(req);

	res = fuse_uring_commit_sqe(ring_pool, queue, ring_ent);

	return res;
}

/**
 * Copy the iov into the ring buffer and submit and commit/fetch sqe
 */
int fuse_send_msg_uring(fuse_req_t req, struct iovec *iov, int count)
{
	struct fuse_ring_ent *ring_ent =
		container_of(req, struct fuse_ring_ent, req);

	struct fuse_ring_queue *queue = ring_ent->ring_queue;
	struct fuse_ring_pool *ring_pool = queue->ring_pool;
	struct fuse_uring_req_header *rrh = ring_ent->req_header;
	struct fuse_out_header *out = (struct fuse_out_header *)&rrh->in_out;
	struct fuse_uring_ent_in_out *ent_in_out =
		(struct fuse_uring_ent_in_out *)&rrh->ring_ent_in_out;
	size_t max_buf = ring_pool->max_req_payload_sz;
	size_t len = 0;
	int res = 0;

	/* copy iov into the payload, idx=0 is the header section */
	for (int idx = 1; idx < count; idx++) {
		const struct iovec *cur = &iov[idx];

		if (len + cur->iov_len > max_buf) {
			fuse_log(FUSE_LOG_ERR,
				 "iov[%d] exceeds buffer size %zu",
				 idx, max_buf);
			res = -EINVAL; /* Gracefully handle this? */
			break;
		}

		memcpy((char *)ring_ent->op_payload + len, cur->iov_base, cur->iov_len);
		len += cur->iov_len;
	}

	ent_in_out->payload_sz = len;

	out->error  = res;
	out->unique = req->unique;
	out->len = len;

	/* the entry can carry the next request as soon as it is committed */
	fuse_free_req(req);

	return fuse_uring_commit_sqe(ring_pool, queue, ring_ent);
}

static int fuse_queue_setup_io_uring(struct io_uring *ring, size_t qid,
				     size_t depth, int fd, int evfd,
				     bool single_issuer)
{
	int rc;
	struct io_uring_params params = {0};
	int files[2] = { fd, evfd };

	depth += 1; /* for the eventfd poll SQE */

	params.flags = IORING_SETUP_SQE128;

	/* Replies are batched and flushed in one io_uring_enter; don't let a
	 * single failing commit SQE stall submission of the rest of the batch.
	 */
	params.flags |= IORING_SETUP_SUBMIT_ALL;

	/* Avoid cq overflow */
	params.flags |= IORING_SETUP_CQSIZE;
	params.cq_entries = depth * 2;

	/* These flags should help to increase performance, but actually
	 * make it a bit slower - reason should get investigated.
	 */
	if (0) {
		/* Has the main slow down effect */
		params.flags |= IORING_SETUP_SINGLE_ISSUER;

		// params.flags |= IORING_SETUP_DEFER_TASKRUN;
		params.flags |= IORING_SETUP_TASKRUN_FLAG;

		/* Second main effect to make it slower */
		params.flags |= IORING_SETUP_COOP_TASKRUN;
	}

	rc = io_uring_queue_init_params(depth, ring, &params);
	if (rc != 0) {
		fuse_log(FUSE_LOG_ERR, "Failed to setup qid %zu: %d (%s)\n",
			 qid, rc, strerror(-rc));
		return rc;
	}

#ifdef HAVE_IO_URING_SET_IOWAIT
	/*
	 * Waiting for the next request is not I/O, but with the queue's
	 * commands in flight the kernel would account it as iowait.
	 * Fails with -EOPNOTSUPP before Linux 6.15.
	 */
	io_uring_set_iowait(ring, false);
#endif

	rc = io_uring_register_files(ring, files, 1);
	if (rc != 0) {
		rc = -errno;
		fuse_log(FUSE_LOG_ERR,
			 "Failed to register files for ring idx %zu: %s",
			 qid, strerror(errno));
		return rc;
	}

	if (single_issuer) {
		/*
		 * Only fuse_uring_thread() issues io_uring_enter() on this
		 * ring, so the registered ring-fd index is valid. Non-fatal -
		 * older kernels just keep using the normal ring fd.
		 */
		rc = io_uring_register_ring_fd(ring);
		if (rc < 0)
			fuse_log(FUSE_LOG_DEBUG,
				 "qid=%zu register_ring_fd failed: %s\n",
				 qid, strerror(-rc));
	}

	return 0;
}

/* Number of entries the application still holds (ref_cnt > 1). */
static size_t fuse_uring_queue_held(struct fuse_ring_queue *queue)
{
	return atomic_load(&queue->ref_cnt) - 1;
}

static void fuse_uring_pool_get(struct fuse_ring_pool *fuse_ring)
{
	fuse_ring->ref_cnt++;
}

static void fuse_uring_pool_put(struct fuse_ring_pool *fuse_ring)
{
	struct fuse_session *se = fuse_ring->se;

	if (--fuse_ring->ref_cnt != 0)
		return;

	/*
	 * se->uring.pool still points here, so freeing would be worse than
	 * leaking. Leak and name the bug instead.
	 */
	if (!atomic_load(&fuse_ring->stopping)) {
		fuse_log(FUSE_LOG_ERR,
			 "fuse: ring pool released before teardown\n");
		PANIC_IF_PEDANTIC();
		return;
	}

	free(fuse_ring->queues);
	pthread_cond_destroy(&fuse_ring->thread_start_cond);
	pthread_mutex_destroy(&fuse_ring->thread_start_mutex);
	free(fuse_ring);

	/*
	 * Can be the last session reference: the session goes away here
	 * when the application replies after fuse_session_destroy().
	 */
	fuse_session_put(se);
}

static void fuse_uring_queue_destroy(struct fuse_ring_queue *queue)
{
	struct fuse_ring_pool *fuse_ring = queue->ring_pool;
	struct fuse_session_uring *uring = &fuse_ring->se->uring;

	if (queue->eventfd >= 0) {
		close(queue->eventfd);
		queue->eventfd = -1;
	}

	if (queue->ring.ring_fd != -1)
		io_uring_queue_exit(&queue->ring);

	for (size_t idx = 0; queue->ent && idx < queue->max_entries; idx++) {
		struct fuse_ring_ent *ent = queue->ent[idx];

		/* the queue has fewer entries than max_entries */
		if (!ent)
			break;
		if (ent->req_header)
			munmap(ent->req_header, queue->req_header_sz);
		if (!queue->app_owned)
			free(ent);
	}
	free(queue->ent);

	/* The application owns the pool it supplies. */
	if (queue->payload_mem && !(queue->app_owned && queue->use_bufpool)) {
		if (uring->app_ops.free_payload_mem)
			uring->app_ops.free_payload_mem(uring->app_ctx,
							queue->qid,
							queue->payload_mem,
							queue->payload_mem_sz,
							queue->app_payload_mem_handle);
		else
			munmap(queue->payload_mem, queue->payload_mem_sz);
	}

	pthread_mutex_destroy(&queue->ring_lock);
	fuse_uring_pool_put(fuse_ring);
}

static void fuse_uring_queue_get(struct fuse_ring_queue *queue)
{
	queue->ref_cnt++;
}

static void fuse_uring_queue_put(struct fuse_ring_queue *queue)
{
	if (--queue->ref_cnt != 0)
		return;

	/* the ring thread still walks this queue; leak and name the bug */
	if (!atomic_load(&queue->ring_pool->stopping)) {
		fuse_log(FUSE_LOG_ERR, "fuse: qid=%d released before teardown\n",
			 queue->qid);
		PANIC_IF_PEDANTIC();
		return;
	}

	fuse_uring_queue_destroy(queue);
}

static void fuse_session_destruct_uring(struct fuse_ring_pool *fuse_ring)
{
	/*
	 * Phase 1: ask every ring thread to drain. The eventfd completes the
	 * poll SQE armed in fuse_uring_register_queue(); init_sem releases a
	 * thread that is still waiting to be let into the loop, which happens
	 * when ring startup failed before FUSE_INIT was answered.
	 */
	atomic_store(&fuse_ring->stopping, true);

	for (size_t qid = 0; qid < fuse_ring->nr_queues; qid++) {
		struct fuse_ring_queue *queue =
			fuse_uring_get_queue(fuse_ring, qid);
		uint64_t value = 1ULL;
		ssize_t res;

		if (queue->tid == 0)
			continue;

		sem_post(&fuse_ring->init_sem);

		do {
			res = write(queue->eventfd, &value, sizeof(value));
		} while (res < 0 && errno == EINTR);

		if (res != (ssize_t)sizeof(value))
			fuse_log(FUSE_LOG_ERR, "qid=%d eventfd wake failed: %s\n",
				 queue->qid, strerror(errno));
	}

	/*
	 * Phase 2: join, then drop the pool's queue reference. A thread only
	 * returns once its queue has nothing outstanding, so there is no
	 * deadline here; an application that never replies is what
	 * fuse_session_start_teardown_watchdog() is for.
	 */
	for (size_t qid = 0; qid < fuse_ring->nr_queues; qid++) {
		struct fuse_ring_queue *queue =
			fuse_uring_get_queue(fuse_ring, qid);
		size_t held;

		if (queue->tid != 0) {
			pthread_join(queue->tid, NULL);
			queue->tid = 0;
		}

		held = fuse_uring_queue_held(queue);
		if (queue->app_owned && held)
			fuse_log(FUSE_LOG_WARNING,
				 "fuse: qid=%d: %zu CQEs or replies missing\n",
				 queue->qid, held);

		fuse_uring_queue_put(queue);
	}

	/*
	 * se->uring.pool's own reference, dropped last so the loop above can
	 * never free the pool it is walking.
	 */
	fuse_uring_pool_put(fuse_ring);
}

/*
 * Submit a queue setup command and wait for its completion.
 *
 * ADD_QUEUE and ADD_BUFPOOL are handled synchronously by the kernel. Unlike
 * REGISTER they complete without waiting for fuse traffic. Nothing else has
 * been submitted on this ring yet, so the next CQE is the one for the sqe.
 */
static int fuse_uring_submit_setup_sqe(struct fuse_ring_queue *queue)
{
	struct io_uring_cqe *cqe;
	int res;

	res = io_uring_submit(&queue->ring);
	if (res < 0)
		return res;

	do {
		res = io_uring_wait_cqe(&queue->ring, &cqe);
	} while (res == -EINTR);
	if (res < 0)
		return res;

	res = cqe->res;
	io_uring_cqe_seen(&queue->ring, cqe);

	return res;
}

/* Get an SQE for a queue setup command */
static struct io_uring_sqe *
fuse_uring_setup_sqe(struct fuse_ring_queue *queue, __u32 cmd_op,
		     struct fuse_uring_cmd_req **cmd_req)
{
	struct io_uring_sqe *sqe;

	sqe = io_uring_get_sqe(&queue->ring);
	if (!sqe) {
		fuse_log(FUSE_LOG_ERR, "qid=%d failed to get a setup SQE\n",
			 queue->qid);
		return NULL;
	}

	fuse_uring_sqe_prepare(sqe, cmd_op, 0);
	io_uring_sqe_set_data(sqe, NULL);
	sqe->addr = 0;
	sqe->len = 0;

	*cmd_req = fuse_uring_get_sqe_cmd(sqe);
	fuse_uring_sqe_set_req_data(*cmd_req, queue->qid, 0);

	return sqe;
}

/*
 * Create the queue in the kernel up front.
 *
 * A queue is otherwise created implicitly by the first REGISTER, which also
 * fixes it to per-entry payload buffers, which would be too late for
 * bufpools.
 */
static int fuse_uring_add_queue(struct fuse_ring_queue *queue)
{
	struct fuse_uring_cmd_req *cmd_req;
	const struct io_uring_sqe *sqe;

	sqe = fuse_uring_setup_sqe(queue, FUSE_IO_URING_CMD_ADD_QUEUE, &cmd_req);
	if (!sqe)
		return -EIO;

	return fuse_uring_submit_setup_sqe(queue);
}

static int fuse_uring_add_bufpool(struct fuse_ring_queue *queue)
{
	struct fuse_uring_cmd_req *cmd_req;
	struct io_uring_sqe *sqe;

	sqe = fuse_uring_setup_sqe(queue, FUSE_IO_URING_CMD_ADD_BUFPOOL,
				   &cmd_req);
	if (!sqe)
		return -EIO;

	cmd_req->bufpool.uaddr = (uint64_t)(uintptr_t)queue->payload_mem;
	cmd_req->bufpool.len = queue->payload_mem_sz;

	fuse_uring_sqe_set_bufpool(sqe, queue);

	return fuse_uring_submit_setup_sqe(queue);
}

/*
 * Register the bufpool as an io_uring fixed buffer (if possible), so that the
 * kernel can skip pinning overhead per i/o. This is best effort. This may
 * fail because of RLIMIT_MEMLOCK. If it fails, the pool still works without
 * it, but i/o requests incur pinning overhead.
 */
static void fuse_uring_register_bufpool(struct fuse_ring_queue *queue)
{
	struct iovec iov = {
		.iov_base = queue->payload_mem,
		.iov_len = queue->payload_mem_sz,
	};
	int rc;

	rc = io_uring_register_buffers(&queue->ring, &iov, 1);
	if (rc < 0) {
		fuse_log(FUSE_LOG_DEBUG,
			 "qid=%d bufpool not registered as fixed buffer: %s\n",
			 queue->qid, strerror(-rc));
		return;
	}

	queue->bufpool_buf_index = FUSE_URING_BUFPOOL_BUF_INDEX;
}

/*
 * Give an entry its own slice of the queue's mapping, which is what a queue
 * not on a bufpool registers and owns for the lifetime of the ring.
 */
static void fuse_uring_bind_ent_payload(struct fuse_ring_queue *queue,
					struct fuse_ring_ent *ent,
					size_t entry_idx)
{
	ent->op_payload = (char *)queue->payload_mem +
			  entry_idx * queue->ring_pool->payload_chunk_sz;
}

/*
 * Give up on this queue's bufpool and leave it with a payload buffer per entry.
 *
 * The kernel has not committed the queue to either mode until a REGISTER
 * arrives, so one that failed ADD_QUEUE or ADD_BUFPOOL can still take the
 * per-entry path. The mapping is allocated either way and is at least as large
 * per-entry needs, so nothing has to be reallocated.
 */
static void fuse_uring_disable_bufpool(struct fuse_ring_queue *queue)
{
	queue->use_bufpool = false;
	/* stops the SQEs importing a payload that is no longer pooled */
	queue->bufpool_buf_index = -1;
	for (size_t idx = 0; idx < queue->max_entries; idx++)
		fuse_uring_bind_ent_payload(queue, queue->ent[idx], idx);
}

static int fuse_uring_register_ent(struct fuse_ring_queue *queue,
				   struct fuse_ring_ent *ent)
{
	struct io_uring_sqe *sqe;

	sqe = io_uring_get_sqe(&queue->ring);
	if (sqe == NULL) {
		/*
		 * All SQEs are idle here - no good reason this
		 * could fail
		 */
		fuse_log(FUSE_LOG_ERR, "Failed to get all ring SQEs");
		return -EIO;
	}

	ent->last_cmd = FUSE_IO_URING_CMD_REGISTER;
	fuse_uring_sqe_prepare(sqe, ent->last_cmd, 0);
	io_uring_sqe_set_data(sqe, ent);
	fuse_uring_sqe_set_bufpool(sqe, queue);
	fuse_uring_register_sqe_fill(queue, ent, sqe);

	return 0;
}

/* Point a prepared REGISTER SQE at the header and payload buffers of @ent */
static void fuse_uring_register_sqe_fill(struct fuse_ring_queue *queue,
					 struct fuse_ring_ent *ent,
					 struct io_uring_sqe *sqe)
{
	/* only needed for fetch */
	ent->iov[0].iov_base = ent->req_header;
	ent->iov[0].iov_len = queue->req_header_sz;

	if (queue->use_bufpool) {
		/*
		 * The entry does not own a payload buffer. The buffer gets
		 * assigned by the kernel out of the buffer pool per request.
		 */
		ent->iov[1].iov_base = NULL;
		ent->iov[1].iov_len = 0;
	} else {
		/*
		 * The whole slot: REGISTER rejects an iov below the payload
		 * size the kernel derived, which rounds max_write up to a
		 * page.
		 */
		ent->iov[1].iov_base = ent->op_payload;
		ent->iov[1].iov_len = queue->ring_pool->payload_chunk_sz;
	}

	sqe->addr = (uint64_t)(ent->iov);
	sqe->len = 2;

	/* this is a fetch, kernel does not read commit id */
	fuse_uring_sqe_set_req_data(fuse_uring_get_sqe_cmd(sqe), queue->qid, 0);
}

static int fuse_uring_register_queue(struct fuse_ring_queue *queue)
{
	unsigned int sq_ready;
	struct io_uring_sqe *sqe;

	for (size_t idx = 0; idx < queue->max_entries; idx++) {
		struct fuse_ring_ent *ent = queue->ent[idx];
		int res;

		res = fuse_uring_register_ent(queue, ent);
		if (res != 0)
			return res;
	}

	sq_ready = io_uring_sq_ready(&queue->ring);
	if (sq_ready != queue->max_entries) {
		fuse_log(FUSE_LOG_ERR,
			 "SQE ready mismatch, expected %zu got %u\n",
			 queue->max_entries, sq_ready);
		return -EINVAL;
	}

	/* Poll SQE for the eventfd to wake up on teardown */
	sqe = io_uring_get_sqe(&queue->ring);
	if (sqe == NULL) {
		fuse_log(FUSE_LOG_ERR, "Failed to get eventfd SQE");
		return -EIO;
	}

	io_uring_prep_poll_add(sqe, queue->eventfd, POLLIN);
	io_uring_sqe_set_data(sqe, (void *)(uintptr_t)queue->eventfd);

	/* Only preparation until here, no submission yet */

	return 0;
}

static struct fuse_ring_pool *fuse_create_ring(struct fuse_session *se)
{
	struct fuse_ring_pool *fuse_ring = NULL;
	const size_t nr_queues = se->uring.app_owned ?
		se->uring.app_nr_queues : (size_t)get_nprocs_conf();
	size_t payload_sz = se->bufsize - FUSE_BUFFER_HEADER_SIZE;
	bool use_bufpool = se->conn.want_ext & FUSE_CAP_IO_URING_BUFPOOL;
	const size_t page_sz = sysconf(_SC_PAGESIZE);
	size_t chunk_sz;

	if (se->debug)
		fuse_log(FUSE_LOG_DEBUG,
			 "starting io-uring q-depth=%d bufpool=%d\n",
			 se->uring.q_depth, use_bufpool);

	if (!payload_sz) {
		fuse_log(FUSE_LOG_ERR,
			 "fuse: io-uring requires a non-zero max_write\n");
		goto err;
	}

	/*
	 * The kernel sizes a payload buffer itself, as
	 *   max(FUSE_MIN_READ_BUFFER, max_write, max_pages * page_sz)
	 * and both modes have to agree with it: a bufpool queue because the
	 * kernel carves the pool into chunks of that size, a per-entry queue
	 * because REGISTER refuses an iov shorter than it.
	 */
	chunk_sz = ROUND_UP(payload_sz, page_sz);
	if (chunk_sz < FUSE_MIN_READ_BUFFER)
		chunk_sz = FUSE_MIN_READ_BUFFER;

	/* ADD_BUFPOOL passes the pool length in a u32 */
	if (!se->uring.app_owned && use_bufpool &&
	    se->uring.q_depth > UINT32_MAX / chunk_sz) {
		fuse_log(FUSE_LOG_WARNING,
			 "fuse: %u buffers of %zu bytes exceed the pool limit, using a payload buffer per entry\n",
			 se->uring.q_depth, chunk_sz);
		use_bufpool = false;
		/* want_ext is the negotiation result from here on */
		fuse_unset_feature_flag(&se->conn, FUSE_CAP_IO_URING_BUFPOOL);
	}

	fuse_ring = calloc(1, sizeof(*fuse_ring));
	if (fuse_ring == NULL) {
		fuse_log(FUSE_LOG_ERR, "Allocating the ring failed\n");
		goto err;
	}

	/* Both are dropped by fuse_session_destruct_uring() on the err path. */
	fuse_ring->se = se;
	fuse_ring->ref_cnt = 1;
	fuse_session_get(se);

	fuse_ring->queues = calloc(nr_queues, sizeof(*fuse_ring->queues));
	if (fuse_ring->queues == NULL) {
		fuse_log(FUSE_LOG_ERR, "Allocating the queues failed\n");
		goto err;
	}

	fuse_ring->nr_queues = nr_queues;
	/*
	 * Not max_write: a READ can ask for up to max_pages pages, more than
	 * max_write when that is not a multiple of a page.
	 */
	fuse_ring->max_req_payload_sz = chunk_sz;
	fuse_ring->payload_chunk_sz = chunk_sz;
	fuse_ring->single_issuer = se->conn.io_uring_single_issuer;

	/*
	 * very basic queue initialization, that cannot fail and will
	 * allow easy cleanup if something (like mmap) fails in the middle
	 * below
	 */
	for (size_t qid = 0; qid < nr_queues; qid++) {
		struct fuse_ring_queue *queue =
			fuse_uring_get_queue(fuse_ring, qid);

		queue->ring.ring_fd = -1;
		queue->qid = qid;
		queue->ring_pool = fuse_ring;
		queue->eventfd = -1;
		queue->bufpool_buf_index = -1;
		queue->app_owned = se->uring.app_owned;
		if (!queue->app_owned) {
			queue->use_bufpool = use_bufpool;
			queue->max_entries = se->uring.q_depth;
		}
		pthread_mutex_init(&queue->ring_lock, NULL);
		queue->ref_cnt = 1;
		fuse_uring_pool_get(fuse_ring);
	}

	pthread_cond_init(&fuse_ring->thread_start_cond, NULL);
	pthread_mutex_init(&fuse_ring->thread_start_mutex, NULL);
	sem_init(&fuse_ring->init_sem, 0, 0);

	return fuse_ring;

err:
	if (fuse_ring)
		fuse_session_destruct_uring(fuse_ring);

	return NULL;
}

static void fuse_uring_resubmit(struct fuse_ring_queue *queue,
				struct fuse_ring_ent *ent)
{
	const bool draining = atomic_load(&queue->draining);
	const bool locked = !queue->ring_pool->single_issuer || draining;
	struct io_uring_sqe *sqe;

	if (locked)
		pthread_mutex_lock(&queue->ring_lock);

	sqe = io_uring_get_sqe(&queue->ring);
	if (sqe == NULL) {
		/* This is an impossible condition, unless there is a bug.
		 * The kernel sent back an SQEs, which is assigned to a request.
		 * There is no way to get out of SQEs, as the number of
		 * SQEs matches the number tof requests.
		 */

		if (locked)
			pthread_mutex_unlock(&queue->ring_lock);
		queue->ring_pool->se->error = -EIO;
		fuse_log(FUSE_LOG_ERR, "Failed to get a ring SQEs\n");

		return;
	}

	fuse_uring_sqe_prepare(sqe, ent->last_cmd, 0);
	io_uring_sqe_set_data(sqe, ent);
	fuse_uring_sqe_set_bufpool(sqe, queue);

	switch (ent->last_cmd) {
	case FUSE_IO_URING_CMD_REGISTER:
		sqe->addr = (uint64_t)(ent->iov);
		sqe->len = 2;
		fuse_uring_sqe_set_req_data(fuse_uring_get_sqe_cmd(sqe),
					    queue->qid, 0);
		break;
	case FUSE_IO_URING_CMD_COMMIT_AND_FETCH:
		fuse_uring_sqe_set_req_data(fuse_uring_get_sqe_cmd(sqe),
					    queue->qid, ent->req_commit_id);
		break;
	default:
		fuse_log(FUSE_LOG_ERR, "Unknown command type: %d\n",
			 ent->last_cmd);
		queue->ring_pool->se->error = -EINVAL;
		break;
	}

	if (!draining &&
	    !atomic_load_explicit(&queue->cqe_processing, memory_order_relaxed))
		fuse_uring_submit(queue, 0);
	if (locked)
		pthread_mutex_unlock(&queue->ring_lock);
}

static void fuse_uring_dispatch_request(struct fuse_ring_ent *ent)
{
	struct fuse_ring_queue *queue = ent->ring_queue;
	struct fuse_req *req = &ent->req;
	struct fuse_ring_pool *fuse_ring = queue->ring_pool;
	struct fuse_uring_req_header *rrh = ent->req_header;

	struct fuse_in_header *in = (struct fuse_in_header *)&rrh->in_out;
	const struct fuse_uring_ent_in_out *ent_in_out = &rrh->ring_ent_in_out;

	tsan_acquire_request(fuse_ring->se);

	ent->req_commit_id = ent_in_out->commit_id;
	if (unlikely(ent->req_commit_id == 0)) {
		/*
		 * If this happens kernel will not find the response - it will
		 * be stuck forever - better to abort immediately.
		 */
		fuse_log(FUSE_LOG_ERR, "Received invalid commit_id=0\n");
		abort();
	}

	if ((ent_in_out->flags & FUSE_URING_ENT_ZERO_COPY) &&
	    in->opcode == FUSE_READ) {
		/* The kernel assigns no pool buffer to a zero-copy read. */
		ent->op_payload = NULL;
	} else if (queue->use_bufpool) {
		/*
		 * The buffer the kernel picked for this request out of the
		 * bufpool.
		 */
		if (unlikely(ent_in_out->offset >
			     queue->payload_mem_sz - ent->req_payload_sz)) {
			fuse_log(FUSE_LOG_ERR,
				 "Received out of range bufpool offset %u\n",
				 ent_in_out->offset);
			abort();
		}

		ent->op_payload = (char *)queue->payload_mem + ent_in_out->offset;
	}

	memset(&req->flags, 0, sizeof(req->flags));
	memset(&req->u, 0, sizeof(req->u));
	req->flags.is_uring = 1;
	req->ref_cnt++;
	req->ch = NULL; /* not needed for uring */
	req->interrupted = 0;
	fuse_list_init_req(req);

	/* dropped by the commit of the reply */
	fuse_uring_queue_get(queue);

	fuse_session_process_uring_cqe(fuse_ring->se, queue->qid, req, in,
				       &rrh->op_in, ent->op_payload,
				       ent_in_out->payload_sz);
}

static int fuse_uring_queue_handle_cqes(struct fuse_ring_queue *queue)
{
	struct fuse_ring_pool *ring_pool = queue->ring_pool;
	struct fuse_session *se = ring_pool->se;
	size_t num_completed = 0;
	struct io_uring_cqe *cqe;
	unsigned int head;
	struct fuse_ring_ent *ent;
	int ret = 0;

	io_uring_for_each_cqe(&queue->ring, head, cqe) {
		int err = 0;

		num_completed++;

		err = cqe->res;
		if (unlikely(err != 0)) {
			if (err > 0 && ((uintptr_t)io_uring_cqe_get_data(cqe) ==
					(unsigned int)queue->eventfd)) {
				/* teardown wake; stopping ends the thread loop */
				break;
			}


			switch (err) {
			case -EAGAIN:
				fallthrough;
			case -EINTR:
				ent = io_uring_cqe_get_data(cqe);
				/*
				 * A queue setup command carries no entry, so
				 * there is nothing to resubmit. Reaching here
				 * means its submitter already gave up on it
				 * and moved the queue on without it.
				 */
				if (!ent)
					continue;
				fuse_uring_resubmit(queue, ent);
				continue;
			default:
				break;
			}

			/* -ENOTCONN is ok on umount  */
			if (err != -ENOTCONN)
				se->error = cqe->res;

			/*
			 * Stop processing CQEs when kernel signaled us an error,
			 * overall system state is unclear then.
			 */
			ret = err;
			break;
		} else {
			ent = io_uring_cqe_get_data(cqe);
			if (ent)
				fuse_uring_dispatch_request(ent);
			else
				fuse_log(FUSE_LOG_ERR,
					 "cqe=%p io_uring_cqe_get_data returned NULL\n", cqe);
		}
	}

	if (num_completed)
		io_uring_cq_advance(&queue->ring, num_completed);

	return ret;
}

/*
 * Submit what repliers queued and report how many entries the application
 * still owes a reply for. Completions are advanced but not dispatched: a
 * commit re-arms a fetch, and a request taken now would never be answered.
 *
 * @return number of entries the application still holds
 */
static size_t fuse_uring_drain(struct fuse_ring_queue *queue)
{
	struct fuse_ring_pool *ring_pool = queue->ring_pool;
	struct fuse_session_uring *uring = &ring_pool->se->uring;
	struct io_uring_cqe *cqe;
	unsigned int head;
	size_t num_completed = 0;
	size_t held;

	/* repliers only queue now; read the count before flushing them */
	atomic_store(&queue->draining, true);
	held = fuse_uring_queue_held(queue);

	pthread_mutex_lock(&queue->ring_lock);
	fuse_uring_submit(queue, 0);
	pthread_mutex_unlock(&queue->ring_lock);

	io_uring_for_each_cqe(&queue->ring, head, cqe)
		num_completed++;
	if (num_completed)
		io_uring_cq_advance(&queue->ring, num_completed);

	if (held) {
		fuse_teardown_waiting_fn waiting;

		waiting = atomic_exchange(&uring->fsu_test_teardown_waiting, NULL);
		if (waiting)
			waiting();
		usleep(FUSE_URING_DRAIN_POLL_US);
	}

	return held;
}

/**
 * In per-core-queue configuration we have thread per core - the thread
 * to that core
 */
static void fuse_uring_set_thread_core(int qid)
{
	cpu_set_t mask;
	int rc;

	CPU_ZERO(&mask);
	CPU_SET(qid, &mask);
	rc = sched_setaffinity(0, sizeof(cpu_set_t), &mask);
	if (rc != 0)
		fuse_log(FUSE_LOG_ERR, "Failed to bind qid=%d to its core: %s\n",
			 qid, strerror(errno));

	if (0) {
		const int policy = SCHED_IDLE;
		const struct sched_param param = {
			.sched_priority = sched_get_priority_min(policy),
		};

		/* Set the lowest possible priority, so that the application
		 * submitting requests is not moved away from the current core.
		 */
		rc = sched_setscheduler(0, policy, &param);
		if (rc != 0)
			fuse_log(FUSE_LOG_ERR, "Failed to set scheduler: %s\n",
				strerror(errno));
	}
}

static void *alloc_local(size_t size)
{
	void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return NULL;
	syscall(SYS_mbind, p, size, MPOL_LOCAL, NULL, 0, 0);
	if (madvise(p, size, MADV_POPULATE_WRITE) < 0) {
		munmap(p, size);
		return NULL;
	}
	return p;
}

/*
 * Give the queue its payload buffers and the array for its entries. Shared by
 * the libfuse-owned and the app-owned driver.
 */
static int fuse_uring_queue_alloc_buffers(struct fuse_ring_queue *queue)
{
	struct fuse_ring_pool *ring = queue->ring_pool;
	struct fuse_session *se = ring->se;
	const unsigned int max_entries = queue->max_entries;
	size_t page_sz = sysconf(_SC_PAGESIZE);

	if (max_entries > FUSE_URING_MAX_ENTRIES)
		return -EOVERFLOW;

	queue->req_header_sz = ROUND_UP(sizeof(struct fuse_uring_req_header),
				       page_sz);

	queue->ent = calloc(max_entries, sizeof(*queue->ent));
	if (!queue->ent)
		return -ENOMEM;

	if (!(queue->app_owned && queue->use_bufpool)) {
		if (max_entries > SIZE_MAX / ring->payload_chunk_sz)
			return -EOVERFLOW;
		queue->payload_mem_sz = max_entries * ring->payload_chunk_sz;
		if (se->uring.app_ops.alloc_payload_mem)
			queue->payload_mem = se->uring.app_ops.alloc_payload_mem(
				se->uring.app_ctx, queue->qid,
				queue->payload_mem_sz, &queue->app_payload_mem_handle);
		else
			queue->payload_mem = alloc_local(queue->payload_mem_sz);
		if (!queue->payload_mem)
			return -ENOMEM;

		if (queue->use_bufpool)
			fuse_uring_register_bufpool(queue);
	}

	return 0;
}

/*
 * Make an entry ready for registration: give it a header and, on a queue
 * without a bufpool, its payload buffer. The memory of the entry has to be
 * zeroed.
 */
static int fuse_uring_setup_ent(struct fuse_ring_queue *queue,
				struct fuse_ring_ent *ent, size_t entry_idx)
{
	struct fuse_ring_pool *ring = queue->ring_pool;
	struct fuse_req *req = &ent->req;

	/*
	 * Also allocate the header to have it page aligned, which
	 * is a requirement for page pinning
	 */
	ent->req_header = alloc_local(queue->req_header_sz);
	if (!ent->req_header)
		return -ENOMEM;

	ent->ring_queue = queue;
	ent->req_payload_sz = ring->max_req_payload_sz;
	if (!queue->use_bufpool)
		fuse_uring_bind_ent_payload(queue, ent, entry_idx);

	req->se = ring->se;
	pthread_mutex_init(&req->lock, NULL);
	req->flags.is_uring = 1;
	req->ref_cnt = 1; /* extra ref to avoid destruction */
	fuse_list_init_req(req);

	return 0;
}

/*
 * @return negative error code or io-uring file descriptor
 */
static int fuse_uring_init_queue(struct fuse_ring_queue *queue)
{
	const struct fuse_ring_pool *ring = queue->ring_pool;
	const struct fuse_session *se = ring->se;
	int res;

	queue->eventfd = eventfd(0, EFD_CLOEXEC);
	if (queue->eventfd < 0) {
		res = -errno;
		fuse_log(FUSE_LOG_ERR,
			 "Failed to create eventfd for qid %d: %s\n",
			 queue->qid, strerror(errno));
		return res;
	}

	res = fuse_queue_setup_io_uring(&queue->ring, queue->qid,
					queue->max_entries, se->fd,
					queue->eventfd, ring->single_issuer);
	if (res != 0) {
		fuse_log(FUSE_LOG_ERR, "qid=%d io_uring init failed\n",
			 queue->qid);
		return res;
	}

	res = fuse_uring_queue_alloc_buffers(queue);
	if (res != 0)
		return res;

	for (size_t idx = 0; idx < queue->max_entries; idx++) {
		struct fuse_ring_ent *ent = calloc(1, sizeof(*ent));

		if (!ent)
			return -ENOMEM;
		queue->ent[idx] = ent;
		res = fuse_uring_setup_ent(queue, ent, idx);
		if (res != 0)
			return res;
	}

	return queue->ring.ring_fd;
}

/*
 * Bring the queue up in the kernel and prepare its entries.
 *
 * Has to run after the FUSE_INIT reply, the kernel rejects any of these
 * commands with -EAGAIN while the connection is not initialized yet.
 */
static int fuse_uring_start_queue(struct fuse_ring_queue *queue)
{
	int res;

	if (queue->use_bufpool) {
		res = fuse_uring_add_queue(queue);
		if (!res)
			res = fuse_uring_add_bufpool(queue);
		if (res) {
			fuse_log(FUSE_LOG_WARNING,
				 "qid=%d bufpool setup failed (%s), falling back to a payload buffer per entry\n",
				 queue->qid, strerror(-res));
			EMIT_INIT_STATUS_LINE("io_uring_bufpool=off:qid=%d:%s",
					      queue->qid, strerror(-res));
			fuse_uring_disable_bufpool(queue);
		}
	}

	res = fuse_uring_register_queue(queue);
	if (res)
		fuse_log(FUSE_LOG_ERR,
			 "fuse-uring error on preparing SQEs, aborting: %s\n",
			 strerror(-res));

	return res;
}

static void *fuse_uring_thread(void *arg)
{
	struct fuse_ring_queue *queue = arg;
	struct fuse_ring_pool *ring_pool = queue->ring_pool;
	struct fuse_session *se = ring_pool->se;
	const bool single_issuer = ring_pool->single_issuer;
	int err;
	char thread_name[16] = { 0 };

	snprintf(thread_name, 16, "fuse-ring-%d", queue->qid);
	thread_name[15] = '\0';
	fuse_set_thread_name(thread_name);

	fuse_uring_set_thread_core(queue->qid);

	err = fuse_uring_init_queue(queue);
	pthread_mutex_lock(&ring_pool->thread_start_mutex);
	if (err < 0)
		ring_pool->failed_threads++;
	ring_pool->started_threads++;
	pthread_cond_broadcast(&ring_pool->thread_start_cond);
	pthread_mutex_unlock(&ring_pool->thread_start_mutex);

	if (err < 0) {
		fuse_log(FUSE_LOG_ERR, "qid=%d queue setup failed\n",
			 queue->qid);
		goto out;
	}

	while (sem_wait(&ring_pool->init_sem) == -1 && errno == EINTR)
		;

	/* teardown posted init_sem rather than FUSE_INIT letting us in */
	if (atomic_load_explicit(&ring_pool->stopping, memory_order_relaxed))
		goto out;

	/*
	 * The connection is initialized now, so the kernel accepts the queue
	 * setup commands. This is also what prepares the registration SQEs.
	 */
	err = fuse_uring_start_queue(queue);
	if (err) {
		fuse_log(FUSE_LOG_ERR, "qid=%d queue start failed\n",
			 queue->qid);
		se->error = err;
		fuse_session_exit(se);
		goto out;
	}

	/*
	 * Multi-issuer flushes the registration SQEs here - safe without
	 * ring_lock, no request can reach this queue yet. Single-issuer's
	 * first submit_and_wait() below flushes them instead.
	 */
	if (!single_issuer)
		fuse_uring_submit(queue, 0);

	/* Not using fuse_session_exited(se), as that cannot be inlined */
	while (true) {
		const bool stopped =
			atomic_load_explicit(&se->mt_exited,
					     memory_order_relaxed) ||
			atomic_load_explicit(&ring_pool->stopping,
					     memory_order_relaxed);

		if (stopped) {
			if (fuse_uring_drain(queue) == 0)
				break;
			continue;
		}

		/*
		 * Single-issuer: one combined submit_and_wait() flushes the
		 * previous iteration's batched replies and waits. Multi-issuer:
		 * split it - wait only here (no ring_lock) so off-thread
		 * repliers keep submitting; the batched inline replies are
		 * flushed below. The returned cqe is ignored; handle_cqes()
		 * re-scans and advances the CQ.
		 */
		if (single_issuer) {
			fuse_uring_submit(queue, 1);
		} else {
			struct io_uring_cqe *cqe;

			io_uring_wait_cqe(&queue->ring, &cqe);
		}

		/* the thread submits for every replier while it handles cqes */
		atomic_store_explicit(&queue->cqe_processing, true,
				      memory_order_relaxed);

		err = fuse_uring_queue_handle_cqes(queue);

		atomic_store_explicit(&queue->cqe_processing, false,
				      memory_order_relaxed);

		if (err < 0) {
			fuse_session_exit(se);
			continue;
		}

		/*
		 * Multi-issuer does not use io_uring_submit_and_wait(),
		 * but io_uring_wait_cqe() and locked io_uring_submit().
		 */
		if (!single_issuer) {
			pthread_mutex_lock(&queue->ring_lock);
			fuse_uring_submit(queue, 0);
			pthread_mutex_unlock(&queue->ring_lock);
		}
	}

out:
	return NULL;
}

static int fuse_uring_start_ring_threads(struct fuse_ring_pool *ring)
{
	int rc = 0;

	for (size_t qid = 0; qid < ring->nr_queues; qid++) {
		struct fuse_ring_queue *queue = fuse_uring_get_queue(ring, qid);

		rc = pthread_create(&queue->tid, NULL, fuse_uring_thread, queue);
		if (rc != 0)
			break;
	}

	return rc;
}

static int fuse_uring_sanity_check(const struct fuse_session *se)
{
	if (se->uring.q_depth == 0) {
		fuse_log(FUSE_LOG_ERR, "io-uring queue depth must be > 0\n");
		return -EINVAL;
	}

	_Static_assert(sizeof(struct fuse_uring_cmd_req) <=
		       FUSE_URING_MAX_SQE128_CMD_DATA,
		       "SQE128_CMD_DATA has 80B cmd data");

	return 0;
}

int fuse_uring_start(struct fuse_session *se)
{
	int err = 0;
	struct fuse_ring_pool *fuse_ring;

	err = fuse_uring_sanity_check(se);
	if (err)
		return err;

	fuse_ring = fuse_create_ring(se);
	if (fuse_ring == NULL) {
		err = -EADDRNOTAVAIL;
		goto err;
	}

	se->uring.pool = fuse_ring;
	err = fuse_uring_start_ring_threads(fuse_ring);
	if (err)
		goto err;

	/*
	 * Wait for all threads to start or to fail
	 */
	pthread_mutex_lock(&fuse_ring->thread_start_mutex);
	while (fuse_ring->started_threads < fuse_ring->nr_queues)
		pthread_cond_wait(&fuse_ring->thread_start_cond,
				  &fuse_ring->thread_start_mutex);

	if (fuse_ring->failed_threads != 0)
		err = -EADDRNOTAVAIL;
	pthread_mutex_unlock(&fuse_ring->thread_start_mutex);

err:
	if (err) {
		/* Note all threads need to have been started */
		if (fuse_ring)
			fuse_session_destruct_uring(fuse_ring);
		se->uring.pool = NULL;
	}
	return err;
}

int fuse_uring_stop(struct fuse_session *se)
{
	if (se->uring.app_owned) {
		/* The reactor reads the queues until the application joins it. */
		atomic_store(&se->uring.app_queue_setup_status, -ENODEV);
		return 0;
	}

	fuse_uring_destroy(se);

	return 0;
}

void fuse_uring_destroy(struct fuse_session *se)
{
	struct fuse_ring_pool *ring = se->uring.pool;

	if (ring == NULL)
		return;

	/*
	 * App-owned queues have tid 0, eventfd -1 and ring_fd -1, so the
	 * thread/eventfd/ring teardown is skipped for them.
	 */
	fuse_session_destruct_uring(ring);
	se->uring.pool = NULL;
}

void fuse_uring_wake_ring_threads(struct fuse_session *se)
{
	struct fuse_ring_pool *ring = se->uring.pool;

	/* Wake up the threads to let them send SQEs */
	for (size_t qid = 0; qid < ring->nr_queues; qid++)
		sem_post(&ring->init_sem);
}

static void fuse_uring_app_register(struct fuse_ring_queue *queue,
				    unsigned int entry_idx)
{
	struct fuse_ring_ent *ent = queue->ent[entry_idx];

	fuse_uring_app_sqe_fill(queue, ent, FUSE_IO_URING_CMD_REGISTER);
}

void fuse_app_uring_process_cqe(struct fuse_ring_ent *ent,
				const struct io_uring_cqe *cqe)
{
	struct fuse_ring_queue *queue = ent->ring_queue;
	struct fuse_session *se = queue->ring_pool->se;
	int err = cqe->res;

	if (err == -EAGAIN || err == -EINTR) {
		/* keep the same command and fill another SQE for it */
		fuse_uring_app_sqe_fill(queue, ent, ent->last_cmd);
	} else if (err == -EPERM && queue->app_zero_copy &&
		   ent->last_cmd == FUSE_IO_URING_CMD_ADD_QUEUE) {
		fuse_log(FUSE_LOG_WARNING,
			 "fuse: qid=%d: no CAP_SYS_ADMIN, zero copy is off\n",
			 queue->qid);
		queue->app_zero_copy = false;
		fuse_uring_app_sqe_fill(queue, ent, FUSE_IO_URING_CMD_ADD_QUEUE);
	} else if (err) {
		/* -ENOTCONN: the kernel aborted the connection at umount */
		if (err != -ENOTCONN) {
			fuse_log(FUSE_LOG_ERR,
				 "qid=%d FUSE io_uring command %u failed: %s\n",
				 queue->qid, ent->last_cmd, strerror(-err));
			se->error = err;
			fuse_session_exit(se);
		}
	} else if (ent->last_cmd == FUSE_IO_URING_CMD_ADD_QUEUE) {
		fuse_uring_app_sqe_fill(queue, ent, FUSE_IO_URING_CMD_ADD_BUFPOOL);
	} else if (ent->last_cmd == FUSE_IO_URING_CMD_ADD_BUFPOOL) {
		queue->app_setup_pending = false;
		for (unsigned int entry_idx = 0; entry_idx < queue->app_nr_entries;
		     entry_idx++)
			fuse_uring_app_register(queue, entry_idx);
	} else if (fuse_session_exited(se)) {
		/* a request taken now would never be answered */
	} else {
		fuse_uring_dispatch_request(ent);
	}
	fuse_uring_queue_put(queue);
}

size_t fuse_app_uring_get_bufpool_chunk_sz(const struct fuse_session *se)
{
	const struct fuse_ring_pool *ring = se->uring.pool;

	return ring ? ring->payload_chunk_sz : 0;
}

int fuse_app_uring_get_nr_queues(const struct fuse_session *se)
{
	return se->uring.app_nr_queues;
}

unsigned int fuse_app_uring_get_ring_flags(const struct fuse_session *se)
{
	(void)se;
	return IORING_SETUP_SQE128;
}

int fuse_uring_use_app_rings(struct fuse_session *se,
			     const struct fuse_uring_app_ops *ops,
			     size_t op_size)
{
	// An application built with an older libfuse passes fewer callbacks, the others stay NULL.
	struct fuse_uring_app_ops app_ops = { 0 };

	if (!ops)
		return -EINVAL;

	if (READ_ONCE(se->got_init) || se->uring.pool) {
		fuse_log(FUSE_LOG_ERR,
			 "fuse: %s() must be called before fuse_session_mount()\n",
			 __func__);
		return -EBUSY;
	}

	/* Copy at most what this libfuse knows about (ABI growth via op_size) */
	if (op_size > sizeof(app_ops))
		op_size = sizeof(app_ops);
	memcpy(&app_ops, ops, op_size);
	if (!app_ops.get_sqe ||
	    !!app_ops.alloc_payload_mem != !!app_ops.free_payload_mem)
		return -EINVAL;
	se->uring.app_ops = app_ops;
	se->uring.app_ctx = se->userdata;

	if (se->exit_fd == -1) {
		// Without an exit before, the read() in fuse_session_reset() would block.
		se->exit_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
		if (se->exit_fd == -1)
			return -errno;
	}

	se->uring.enabled = true;
	se->uring.app_owned = true;
	se->uring.bufpool = true;
	se->uring.app_nr_queues = get_nprocs_conf();
	atomic_store(&se->uring.app_queue_setup_status, -EAGAIN);
	return 0;
}

int fuse_uring_app_start(struct fuse_session *se)
{
	se->uring.pool = fuse_create_ring(se);
	return se->uring.pool ? 0 : -ENOMEM;
}

static int fuse_uring_app_queue(struct fuse_session *se, unsigned int qid,
				struct fuse_ring_queue **queue)
{
	int status = atomic_load(&se->uring.app_queue_setup_status);

	if (!se->uring.app_owned)
		return -ENODEV;
	if (status)
		return status;
	if (!se->uring.pool)
		return -ENODEV;
	if (qid >= se->uring.app_nr_queues)
		return -EINVAL;
	*queue = &se->uring.pool->queues[qid];
	return 0;
}

int fuse_app_uring_prepare_queue(struct fuse_session *se, unsigned int qid,
				 const struct fuse_uring_queue_params *params)
{
	static const struct fuse_uring_queue_params zeroed;
	struct fuse_ring_queue *queue;
	int reserved_diff;
	int res = fuse_uring_app_queue(se, qid, &queue);

	if (res)
		return res;
	if (queue->max_entries)
		return -EALREADY;
	if (!params || !params->fuqp_max_entries ||
	    params->fuqp_max_entries > FUSE_URING_MAX_ENTRIES ||
	    params->fuqp_flags & ~(FUSE_URING_QUEUE_BUFPOOL | FUSE_URING_QUEUE_ZERO_COPY))
		return -EINVAL;

	// An application that leaves garbage in fuqp_reserved might break with a newer libfuse.
	reserved_diff = memcmp(params->fuqp_reserved, zeroed.fuqp_reserved,
			       sizeof(zeroed.fuqp_reserved));
	if (reserved_diff) {
		fuse_log(FUSE_LOG_ERR,
			 "fuse: %s(): qid=%u: fuqp_reserved is not zero, zero-initialize struct fuse_uring_queue_params\n",
			 __func__, qid);
		return -EINVAL;
	}

	queue->use_bufpool = params->fuqp_flags & FUSE_URING_QUEUE_BUFPOOL;
	queue->app_zero_copy = params->fuqp_flags & FUSE_URING_QUEUE_ZERO_COPY;
	if (queue->use_bufpool && !(se->conn.want_ext & FUSE_CAP_IO_URING_BUFPOOL))
		return -EOPNOTSUPP;
	if (queue->app_zero_copy &&
	    (!queue->use_bufpool || params->fuqp_zero_copy_base > UINT16_MAX ||
	     params->fuqp_max_entries - 1 > UINT16_MAX - params->fuqp_zero_copy_base))
		return -EINVAL;

	queue->app_fuse_fd_index = params->fuqp_fuse_fd_index;
	queue->max_entries = params->fuqp_max_entries;
	queue->app_zero_copy_base = params->fuqp_zero_copy_base;
	res = fuse_uring_queue_alloc_buffers(queue);
	if (res)
		fuse_session_exit(se);
	return res;
}

int fuse_app_uring_add_bufpool(struct fuse_session *se, unsigned int qid,
			       const struct fuse_uring_bufpool *pool)
{
	static const struct fuse_uring_bufpool zeroed;
	struct fuse_ring_queue *queue;
	int reserved_diff;
	int res = fuse_uring_app_queue(se, qid, &queue);

	if (res)
		return res;
	if (!queue->ent || !queue->use_bufpool || !pool || !pool->fub_addr ||
	    pool->fub_size < queue->ring_pool->payload_chunk_sz ||
	    pool->fub_size > UINT32_MAX || pool->fub_buf_index < -1 ||
	    pool->fub_buf_index > UINT16_MAX)
		return -EINVAL;

	// An application that leaves garbage in fub_reserved might break with a newer libfuse.
	reserved_diff = memcmp(pool->fub_reserved, zeroed.fub_reserved,
			       sizeof(zeroed.fub_reserved));
	if (reserved_diff) {
		fuse_log(FUSE_LOG_ERR,
			 "fuse: %s(): qid=%u: fub_reserved is not zero, zero-initialize struct fuse_uring_bufpool\n",
			 __func__, qid);
		return -EINVAL;
	}

	if (queue->payload_mem)
		return -EALREADY;

	queue->payload_mem = pool->fub_addr;
	queue->payload_mem_sz = pool->fub_size;
	queue->bufpool_buf_index = pool->fub_buf_index;
	queue->app_payload_mem_handle = pool->fub_mem_handle;

	/* The first registered entry sends the pool to the kernel. */
	queue->app_setup_pending = true;
	return 0;
}

int fuse_app_uring_register_entry(struct fuse_session *se, unsigned int qid,
				  struct fuse_ring_ent *ent)
{
	struct fuse_ring_queue *queue;
	int res = fuse_uring_app_queue(se, qid, &queue);

	if (res)
		return res;
	if (!ent || !queue->ent || !queue->payload_mem)
		return -EINVAL;
	if (queue->app_nr_entries == queue->max_entries)
		return -ENOSPC;

	unsigned int entry_idx = queue->app_nr_entries;

	memset(ent, 0, sizeof(*ent));
	res = fuse_uring_setup_ent(queue, ent, entry_idx);
	if (res)
		return res;

	if (queue->app_zero_copy)
		ent->zero_copy_index = queue->app_zero_copy_base + entry_idx;

	queue->ent[entry_idx] = ent;
	queue->app_nr_entries++;
	if (!queue->app_setup_pending)
		fuse_uring_app_register(queue, entry_idx);
	else if (entry_idx == 0)
		fuse_uring_app_sqe_fill(queue, ent, FUSE_IO_URING_CMD_ADD_QUEUE);
	return 0;
}
