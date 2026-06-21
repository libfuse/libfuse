/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2025  Bernd Schubert <bschubert@ddn.com>
 *
 * Application hooks for FUSE over io_uring.
 *
 * This program can be distributed under the terms of the GNU LGPLv2.
 * See the file LGPL2.txt
 */

#ifndef FUSE_URING_H_
#define FUSE_URING_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct io_uring_sqe;
struct io_uring_cqe;
struct fuse_session;
struct fuse_ring_ent;

/**
 * Application-provided hooks for application rings.
 *
 * get_sqe is required. The payload hooks are optional.
 */
struct fuse_uring_app_ops {
	/**
	 * Allocate the payload buffers of one queue.
	 *
	 * Optional. *mem_handle receives the app's registration handle
	 * (e.g. struct ibv_mr *), returned per request through
	 * fuse_req_get_payload().
	 *
	 * @param app_ctx the session userdata
	 * @param qid the queue
	 * @param size number of bytes to allocate
	 * @param mem_handle receives the registration handle
	 * @return @p size page-aligned bytes, NULL on failure
	 */
	void *(*alloc_payload_mem)(void *app_ctx, unsigned int qid,
				   size_t size, void **mem_handle);

	/**
	 * Free memory from alloc_payload_mem().
	 *
	 * Required with alloc_payload_mem.
	 *
	 * @param app_ctx the session userdata
	 * @param qid the queue
	 * @param mem the memory alloc_payload_mem() returned
	 * @param size the size passed to alloc_payload_mem()
	 * @param mem_handle the handle alloc_payload_mem() stored
	 */
	void (*free_payload_mem)(void *app_ctx, unsigned int qid,
				 void *mem, size_t size, void *mem_handle);

	/**
	 * Get a free SQE on the owning reactor for one FUSE command.
	 *
	 * Required. The application sets user_data so it can recover
	 * @p fuse_ring_ent on completion. On a full submission queue the
	 * application submits to make room.
	 *
	 * @param app_ctx the session userdata
	 * @param qid the queue
	 * @param fuse_ring_ent the entry to pass to fuse_uring_process_cqe()
	 * @return a free SQE, never NULL
	 */
	struct io_uring_sqe *(*get_sqe)(void *app_ctx, unsigned int qid,
					struct fuse_ring_ent *fuse_ring_ent);
};

/**
 * Enable application rings before FUSE_INIT.
 *
 * Every hook receives the session userdata as app_ctx. The application
 * supplies get_sqe and owns all submissions.
 *
 * @param se the session
 * @param ops the application hooks
 * @param op_size sizeof(*ops)
 * @return 0 on success;
 *         -EINVAL for NULL @p ops, @p op_size smaller than the struct,
 *         no get_sqe, or only one of alloc_payload_mem and free_payload_mem;
 *         -errno of eventfd();
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_uring_use_app_rings(struct fuse_session *se,
			     const struct fuse_uring_app_ops *ops,
			     size_t op_size);

/**
 * Get the number of FUSE queues for the application rings.
 *
 * @param se the session
 * @return the number of queues, qid 0 to n - 1, one per CPU;
 *         0 when io-uring is not enabled for @p se;
 *         -1 for dynamic queues, where the application picks the count
 *         (not possible yet)
 */
int fuse_uring_get_nr_queues(struct fuse_session *se);

/**
 * Get the io_uring setup flags each application ring needs.
 *
 * @param se the session
 * @return the IORING_SETUP_* flags, 0 when libfuse is built without io-uring
 */
unsigned int fuse_uring_get_ring_flags(struct fuse_session *se);

/**
 * Get an eventfd that becomes readable once fuse_session_exit() was called.
 *
 * Poll it on each application ring.
 *
 * @param se the session
 * @return the eventfd, -1 without fuse_uring_use_app_rings()
 */
int fuse_session_exit_fd(const struct fuse_session *se);

/** The queue takes its payload buffers from a pool, fuse_uring_add_bufpool() */
#define FUSE_URING_QUEUE_BUFPOOL (1U << 0)
/** Reads and writes may use zero copy; needs FUSE_URING_QUEUE_BUFPOOL */
#define FUSE_URING_QUEUE_ZERO_COPY (1U << 1)

/** Parameters of fuse_uring_prepare_queue() */
struct fuse_uring_queue_params {
	/** Index of the /dev/fuse fd in the ring's registered files */
	unsigned int fuse_fd_index;
	/** Maximum number of entries, at least 1 */
	unsigned int max_entries;
	/** FUSE_URING_QUEUE_* flags */
	unsigned int flags;

	/** Reserve max_entries empty fixed buffer slots starting here. */
	unsigned int zero_copy_base;
	/** Set to zero */
	uint64_t reserved[4];
};

/** Payload buffer pool of fuse_uring_add_bufpool() */
struct fuse_uring_bufpool {
	/** Start of the pool */
	void *addr;
	/** Size of the pool in bytes */
	size_t size;
	/** Fixed buffer index, -1 for an unregistered pool */
	int buf_index;
	/** Set to zero */
	uint64_t reserved[4];
};

/**
 * Get the maximum payload bytes per entry after FUSE_INIT negotiation.
 *
 * @param se the session
 * @return the payload size, 0 when libfuse is built without io-uring
 */
size_t fuse_uring_get_max_payload(const struct fuse_session *se);

/**
 * Allocate space for max_entries once on the owning reactor.
 *
 * Use per-entry payloads by default. Zero copy requires a buffer pool.
 * Set reserved fields to zero.
 *
 * @param se the session
 * @param qid the queue
 * @param params the queue parameters
 * @return 0 on success;
 *         -EAGAIN until the INIT reply or synchronous mount completes;
 *         -ENODEV without fuse_uring_use_app_rings(), when FUSE_INIT did
 *         not enable io-uring, or after the session stopped;
 *         -EINVAL for @p qid out of range, NULL @p params, max_entries 0,
 *         unknown flags, zero copy without FUSE_URING_QUEUE_BUFPOOL, or
 *         zero-copy slots beyond index 65535;
 *         -EALREADY when the queue is already prepared;
 *         -EOPNOTSUPP for FUSE_URING_QUEUE_BUFPOOL without
 *         FUSE_CAP_IO_URING_BUFPOOL;
 *         -ENOMEM, -EOVERFLOW when allocation fails, the session exits;
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_uring_prepare_queue(struct fuse_session *se, unsigned int qid,
			     const struct fuse_uring_queue_params *params);

/**
 * Supply one pool before registering entries on a FUSE_URING_QUEUE_BUFPOOL
 * queue.
 *
 * Keep it mapped until the ring drains. Submit and dispatch both
 * setup completions through the reactor like any other FUSE command.
 *
 * @param se the session
 * @param qid the queue
 * @param pool the buffer pool
 * @return 0 on success;
 *         -EAGAIN, -ENODEV as for fuse_uring_prepare_queue();
 *         -EINVAL for @p qid out of range, a queue not prepared or without
 *         FUSE_URING_QUEUE_BUFPOOL, NULL @p pool or addr, size below one
 *         payload chunk or above UINT32_MAX, buf_index outside -1 to 65535;
 *         -EALREADY when the queue already has a pool;
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_uring_add_bufpool(struct fuse_session *se, unsigned int qid,
			   const struct fuse_uring_bufpool *pool);

/**
 * Request one more entry on the owning reactor, up to max_entries.
 *
 * Keep entry_userdata valid until the ring drains, or pass NULL.
 * libfuse defers REGISTER until the pool setup commands succeed.
 *
 * @param se the session
 * @param qid the queue
 * @param entry_userdata returned by fuse_req_get_entry_userdata()
 * @return 0 on success;
 *         -EAGAIN, -ENODEV as for fuse_uring_prepare_queue();
 *         -EINVAL for @p qid out of range, a queue not prepared, or a
 *         FUSE_URING_QUEUE_BUFPOOL queue without a pool;
 *         -ENOSPC when the queue has max_entries entries;
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_uring_register_entry(struct fuse_session *se, unsigned int qid,
			      void *entry_userdata);

/**
 * Dispatch one FUSE completion with the @p fuse_ring_ent passed to get_sqe.
 *
 * Process completions and send replies on the owning reactor only.
 * Reap all completions including -ENOTCONN and join the reactors before
 * fuse_session_destroy() so the queues can be freed.
 *
 * @param fuse_ring_ent the entry passed to get_sqe
 * @param cqe the completion of that SQE
 */
void fuse_uring_process_cqe(struct fuse_ring_ent *fuse_ring_ent, const struct io_uring_cqe *cqe);

#ifdef __cplusplus
}
#endif

#endif /* FUSE_URING_H_ */
