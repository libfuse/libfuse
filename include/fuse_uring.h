/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2026  Bernd Schubert <bernd@bsbernd.com>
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

/** Opaque, the application allocates it for fuse_app_uring_register_entry() */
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
	 * fuse_req_get_payload(). Not called for a queue with
	 * FUSE_URING_QUEUE_BUFPOOL.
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
	 * Get a free SQE for one FUSE command.
	 *
	 * Required. Store @p fuse_ring_ent with the SQE, for example with
	 * io_uring_sqe_set_data(), and pass it to fuse_app_uring_process_cqe()
	 * when the CQE arrives. If the submission queue is full, submit first.
	 *
	 * Called inside fuse_reply_*(), fuse_app_uring_register_entry() and
	 * fuse_app_uring_process_cqe(). libfuse fills the SQE after get_sqe()
	 * returns. If several threads use the ring, a lock only inside
	 * get_sqe() is not enough.
	 *
	 * @param app_ctx the session userdata
	 * @param qid the queue
	 * @param fuse_ring_ent opaque libfuse pointer
	 * @return a free SQE, never NULL
	 */
	struct io_uring_sqe *(*get_sqe)(void *app_ctx, unsigned int qid,
					struct fuse_ring_ent *fuse_ring_ent);

	/**
	 * Tells the application that it can free the ring entries, the buffer
	 * pools and the session userdata.
	 *
	 * Optional. Called once, inside fuse_session_destroy(), after the
	 * destroy() operation. If requests or SQEs are still open then, it is
	 * called inside the last fuse_reply_*() or
	 * fuse_app_uring_process_cqe() instead.
	 *
	 * @param app_ctx the session userdata
	 */
	void (*session_released)(void *app_ctx);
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
 *         -EINVAL for NULL @p ops, no get_sqe, or only one of
 *         alloc_payload_mem and free_payload_mem;
 *         -EBUSY after FUSE_INIT;
 *         -errno of eventfd();
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_uring_use_app_rings(struct fuse_session *se,
			     const struct fuse_uring_app_ops *ops,
			     size_t op_size);

/**
 * Get the number of FUSE queues for the application rings.
 *
 * One ring can serve several queues. Every queue needs a ring.
 *
 * @param se the session
 * @return the number of queues, qid 0 to n - 1, one per CPU;
 *         0 when io-uring is not enabled for @p se;
 *         -1 for dynamic queues, where the application picks the count
 *         (not possible yet)
 */
int fuse_app_uring_get_nr_queues(const struct fuse_session *se);

/**
 * Get the io_uring setup flags each application ring needs.
 *
 * @param se the session
 * @return the IORING_SETUP_* flags, 0 when libfuse is built without io-uring
 */
unsigned int fuse_app_uring_get_ring_flags(const struct fuse_session *se);

/**
 * Get an eventfd that becomes readable once fuse_session_exit() was called.
 *
 * Poll it on each application ring.
 *
 * @param se the session
 * @return the eventfd, -1 without fuse_uring_use_app_rings()
 */
int fuse_get_session_exit_fd(const struct fuse_session *se);

/**
 * The queue takes its payload buffers from a pool,
 * fuse_app_uring_add_bufpool()
 */
#define FUSE_URING_QUEUE_BUFPOOL (1U << 0)

/**
 * READ/WRITE pages in fixed buffer slot fuqp_zero_copy_base + entry index.
 * Needs CAP_SYS_ADMIN, FUSE_URING_QUEUE_BUFPOOL and
 * io_uring_register_buffers_sparse() on the ring.
 *
 * Without CAP_SYS_ADMIN the data is copied and fuse_req_get_zero_copy_index()
 * returns -1.
 */
#define FUSE_URING_QUEUE_ZERO_COPY (1U << 1)

/** Parameters of fuse_app_uring_prepare_queue() */
struct fuse_uring_queue_params {
	/**
	 * The server passes an array of fds to io_uring_register_files().
	 * If files[1] is the /dev/fuse fd, set this to 1.
	 */
	unsigned int fuqp_fuse_fd_index;

	/** Maximum number of entries, 1 to 32768 */
	unsigned int fuqp_max_entries;

	/** FUSE_URING_QUEUE_* flags */
	unsigned int fuqp_flags;

	/**
	 * Only for FUSE_URING_QUEUE_ZERO_COPY: number of the first fixed
	 * buffer slot of this queue. The queue uses fuqp_max_entries slots.
	 *
	 * One queue on the ring: 0.
	 * Several queues on the ring: count up by fuqp_max_entries.
	 *
	 * Example, 3 queues with fuqp_max_entries = 8 on one ring:
	 *   io_uring_register_buffers_sparse(ring, 24)    3 * 8 slots
	 *   1st queue: fuqp_zero_copy_base = 0            slots  0 to  7
	 *   2nd queue: fuqp_zero_copy_base = 8            slots  8 to 15
	 *   3rd queue: fuqp_zero_copy_base = 16           slots 16 to 23
	 *
	 * For own fixed buffers on the same ring, reserve more slots and use
	 * only those, here from slot 24.
	 */
	unsigned int fuqp_zero_copy_base;

	/** Set to zero */
	uint64_t fuqp_reserved[4];
};

/** Payload buffer pool of fuse_app_uring_add_bufpool() */
struct fuse_uring_bufpool {
	/** Start of the pool */
	void *fub_addr;

	/**
	 * Size of the pool in bytes: the number of chunks times
	 * fuse_app_uring_get_bufpool_chunk_sz(). At least one chunk. With
	 * fewer chunks than ring entries, requests might have to wait for a
	 * free chunk.
	 */
	size_t fub_size;

	/** Fixed buffer index, -1 for an unregistered pool */
	int fub_buf_index;

	/**
	 * Optional handle of the pool memory, for example struct ibv_mr *.
	 * fuse_req_get_payload() returns it with each request.
	 */
	void *fub_mem_handle;

	/** Set to zero */
	uint64_t fub_reserved[4];
};

/**
 * Get the chunk size of a buffer pool, after FUSE_INIT negotiation.
 *
 * The kernel divides a buf pool into chunks of this size. Each request whose
 * payload is copied uses one chunk until the reply.
 *
 * @param se the session
 * @return the size in bytes, 0 before FUSE_INIT or when libfuse is built
 *         without io-uring
 */
size_t fuse_app_uring_get_bufpool_chunk_sz(const struct fuse_session *se);

/**
 * Set up one queue.
 *
 * To be called for every queue, from the thread that handles the ring of the
 * given queue, after fuse_session_mount() and before
 * fuse_app_uring_register_entry().
 *
 * On -EAGAIN call it again later, FUSE_INIT is not handled yet.
 *
 * @param se the session
 * @param qid the queue
 * @param params the queue parameters
 * @return 0 on success;
 *         -EAGAIN while FUSE_INIT is pending;
 *         -ENODEV when the application did not request to own the rings,
 *         when io-uring is not enabled, or after the session stopped;
 *         -EINVAL for @p qid out of range, NULL @p params,
 *         fuqp_max_entries 0 or above 32768, unknown flags, non-zero
 *         fuqp_reserved, zero copy without FUSE_URING_QUEUE_BUFPOOL, or
 *         zero-copy slots beyond index 65535;
 *         -EALREADY when the queue is already prepared;
 *         -EOPNOTSUPP for FUSE_URING_QUEUE_BUFPOOL without
 *         FUSE_CAP_IO_URING_BUFPOOL;
 *         -ENOMEM, -EOVERFLOW when allocation fails, the session exits;
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_app_uring_prepare_queue(struct fuse_session *se, unsigned int qid,
				 const struct fuse_uring_queue_params *params);

/**
 * Give a queue its pool of payload buffers.
 *
 * To be called once for every queue with FUSE_URING_QUEUE_BUFPOOL, after
 * fuse_app_uring_prepare_queue() and before fuse_app_uring_register_entry().
 *
 * Takes no SQE, the pool is sent to the kernel with the first entry, see
 * fuse_app_uring_register_entry().
 *
 * The memory stays owned by the application. Keep it mapped as long as the
 * queue is in use.
 *
 * @param se the session
 * @param qid the queue
 * @param pool the buffer pool
 * @return 0 on success;
 *         -EAGAIN while FUSE_INIT is pending;
 *         -ENODEV when the application did not request to own the rings,
 *         when io-uring is not enabled, or after the session stopped;
 *         -EINVAL for @p qid out of range, a queue not prepared or without
 *         FUSE_URING_QUEUE_BUFPOOL, NULL @p pool or fub_addr, fub_size
 *         below one payload chunk or above UINT32_MAX, fub_buf_index outside
 *         -1 to 65535, non-zero fub_reserved;
 *         -EALREADY when the queue already has a pool;
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_app_uring_add_bufpool(struct fuse_session *se, unsigned int qid,
			       const struct fuse_uring_bufpool *pool);

/**
 * Get the size of struct fuse_ring_ent, the libfuse part of a ring entry.
 *
 * The application allocates the memory for the entries, see
 * fuse_app_uring_register_entry(). The size is a multiple of
 * alignof(max_align_t).
 *
 * @return the size in bytes, 0 when libfuse is built without io-uring
 */
size_t fuse_app_uring_get_entry_size(void);

/**
 * Add one entry to a queue. An entry handles one FUSE request at a time.
 *
 * To be called once per entry, up to fuqp_max_entries times, from the thread
 * that handles the ring of the given queue, after
 * fuse_app_uring_prepare_queue().
 *
 * Takes one SQE from get_sqe(). The application has to submit it.
 *
 * With FUSE_URING_QUEUE_BUFPOOL, call fuse_app_uring_add_bufpool() first.
 * The first entry then takes one SQE to set up the queue, and a second one for
 * the pool when the first completes. The SQE of each entry is taken later, once
 * the kernel has accepted the pool.
 *
 * The application allocates the memory of the entry, for example as the last
 * member of its own struct:
 *
 *   struct my_entry {
 *           struct my_io_state state;
 *           alignas(max_align_t) char fuse_ent[];
 *   };
 *
 * One my_entry needs sizeof(struct my_entry) +
 * fuse_app_uring_get_entry_size() bytes. An array for many entries can be
 * allocated at once.
 *
 * libfuse uses the memory until fuse_session_destroy() has returned, all
 * requests have been replied to and fuse_app_uring_process_cqe() has
 * returned for every SQE from get_sqe(). The application can free it
 * after that, for example in session_released() of struct
 * fuse_uring_app_ops.
 *
 * @param se the session
 * @param qid the queue
 * @param ent memory of fuse_app_uring_get_entry_size() bytes, aligned to
 *        alignof(max_align_t)
 * @return 0 on success;
 *         -EAGAIN while FUSE_INIT is pending;
 *         -ENODEV when the application did not request to own the rings,
 *         when io-uring is not enabled, or after the session stopped;
 *         -EINVAL for @p qid out of range, @p ent NULL, a queue not
 *         prepared, or a FUSE_URING_QUEUE_BUFPOOL queue without a pool;
 *         -ENOSPC when the queue has fuqp_max_entries entries;
 *         -ENOMEM when allocation fails;
 *         -ENOTSUP when libfuse is built without io-uring
 */
int fuse_app_uring_register_entry(struct fuse_session *se, unsigned int qid,
				  struct fuse_ring_ent *ent);

/**
 * Handle the completion of one SQE that libfuse took from get_sqe().
 *
 * To be called for every such CQE, also for errors. If the CQE brings a FUSE
 * request, this calls its handler in fuse_lowlevel_ops.
 *
 * @param fuse_ring_ent the entry that was passed to get_sqe() for this SQE
 * @param cqe the completion of that SQE
 */
void fuse_app_uring_process_cqe(struct fuse_ring_ent *fuse_ring_ent,
				const struct io_uring_cqe *cqe);

#ifdef __cplusplus
}
#endif

#endif /* FUSE_URING_H_ */
