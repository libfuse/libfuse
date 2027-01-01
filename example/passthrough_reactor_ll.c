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
 * System calls without an io_uring opcode run in a worker thread, one per
 * reactor thread, which reports the result to its reactor thread.
 *
 * The reactor works like coroutines on one thread. A handler submits its
 * file operation and returns without waiting. Its request state stays in
 * struct app_io_req, and the complete callback there resumes the request
 * when the completion arrives. A blocking system call in a handler would stall
 * every request on the ring until it returns.
 *
 * libfuse threads receive the requests from /dev/fuse and assign each one to a
 * reactor thread by its nodeid. On a kernel without FUSE over io-uring these
 * are all requests.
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
#include <limits.h>
#include <unistd.h>
#include <time.h>
#include <sys/eventfd.h>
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

/* The session exit fd and dev_eventfd, each thread waits for both on its ring */
#define EVENTFDS_PER_THREAD 2

/* Bounds the iovec array one merged SQE carries */
#define PTRLL_MAX_MERGED_IOS 16

/* Splits a 1 MiB direct write into several FUSE writes for -o merge_io */
#define PTRLL_MAX_WRITE (128 * 1024)

struct dev_request;

/* A system call without an io_uring opcode, a worker thread runs it */
struct blocking_call {
	/* Selects the system call and its arguments in the union */
	enum fuse_opcode opcode;

	/* The parent directory for mknod */
	fuse_ino_t ino;

	/* 0, a number of bytes or a negative errno */
	int result;

	/* Arguments, and results that do not fit into the result member */
	union {
		struct {
			struct stat attr;
			int valid;

			/* The kernel sent no file handle if has_fi is false */
			bool has_fi;
			struct fuse_file_info fi;

			/* Result: the attributes after the change */
			struct stat new_attr;
		} setattr;
		struct {
			const char *name;
			mode_t mode;
			dev_t rdev;

			/* Result: the new inode */
			struct fuse_entry_param entry;
		} mknod;
		struct {
			/* Size of the payload buffer */
			size_t size;
		} readlink;
		struct {
			size_t size;
			off_t offset;
			struct fuse_file_info fi;
		} readdir; /* also for readdirplus */
		struct {
			struct fuse_file_info fi;
		} releasedir;
		struct {
			/* Result: the file system statistics */
			struct statvfs stbuf;
		} statfs;
		struct {
			size_t size;
		} listxattr;
		struct {
			const char *name;
		} removexattr;
		struct {
			int fd_in;
			off_t off_in;
			int fd_out;
			off_t off_out;
			size_t len;
			int flags;

			/* Result: bytes copied or a negative errno, might not fit an int */
			ssize_t copied;
		} copy_file_range;
		struct {
			int fd;
			off_t off;
			int whence;

			/* Result: the offset that was found */
			off_t new_off;
		} lseek;
	};
};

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

	/* FUSE buffer for copied reads and writes, xattrs, readlink and readdir */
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

	/* System call for the worker thread, with its result */
	struct blocking_call call;

	/* Entry in the queued or done list of a blocking_worker */
	STAILQ_ENTRY(app_io_req) worker_next;

	/* An SQE, the merge queue or the worker holds this request, no reply was sent yet */
	bool step_pending;

	/* Set for a request from /dev/fuse, NULL for one from a ring entry */
	struct dev_request *dev_req;
};

/* One entry of a FUSE queue: the state of its request and the libfuse part */
struct ptrll_entry {
	struct app_io_req io_req;
	alignas(max_align_t) char fuse_ent[]; /* struct fuse_ring_ent */
};

/*
 * Arguments of a handler that a libfuse thread called for a request from
 * /dev/fuse. The ring thread calls the same handler again with them.
 */
struct dev_handler_args {
	/* Selects the handler, which sets and reads only its own arguments */
	enum fuse_opcode opcode;

	/* The parent directory for an operation on a name */
	fuse_ino_t ino;

	/* NULL for a handler without a name or fi argument */
	const char *name;
	struct fuse_file_info *fi;

	union {
		struct {
			int flags;
			int mask;
		} statx;
		struct {
			mode_t mode;
			dev_t rdev;
		} mknod;
		struct {
			mode_t mode;
		} mkdir;
		struct {
			const char *target;
		} symlink;
		struct {
			fuse_ino_t newparent;
		} link;
		struct {
			fuse_ino_t newparent;
			const char *newname;
			unsigned int flags;
		} rename;
		struct {
			mode_t mode;
		} create;
		struct {
			mode_t mode;
		} tmpfile;
		struct {
			int datasync;
		} fsync;
		struct {
			size_t size;
			off_t offset;
		} read;
		struct {
			const char *buf;
			size_t size;
			off_t offset;
		} write;
		struct {
			int mode;
			off_t offset;
			off_t length;
		} fallocate;
		struct {
			struct stat *attr;
			int valid;
		} setattr;
		struct {
			size_t size;
		} getxattr;
		struct {
			const char *value;
			size_t size;
			int flags;
		} setxattr;
		struct {
			int op;
		} flock;
	};
};

/* A request from /dev/fuse that a libfuse thread assigned to a reactor thread */
struct dev_request {
	struct app_io_req dev_io_req;

	/*
	 * The libfuse thread reuses its buffer for the next request, so
	 * dev_args points to the copies below.
	 */
	struct dev_handler_args dev_args;
	char dev_name[PATH_MAX];
	struct stat dev_attr;
	struct fuse_file_info dev_fi;

	/*
	 * PTRLL_MAX_WRITE bytes, page aligned for O_DIRECT:
	 * WRITE, SETXATTR: data from the kernel, copied from the libfuse buffer
	 * SYMLINK, RENAME: link target or new name, copied from the libfuse buffer
	 * READ, GETXATTR:  data for the reply, filled by the ring
	 */
	char *dev_payload;

	STAILQ_ENTRY(dev_request) dev_next;
};

STAILQ_HEAD(dev_request_list, dev_request);
STAILQ_HEAD(io_req_list, app_io_req);

/* The thread that runs the blocking system calls of one reactor thread */
struct blocking_worker {
	pthread_t			thread;

	/* Protects the members below */
	pthread_mutex_t			lock;

	/* The worker waits here while the queued list is empty */
	pthread_cond_t			wakeup;

	/* Requests whose system call did not start yet */
	struct io_req_list		queued;

	/* Requests with a result, the reactor thread has to reply to them */
	struct io_req_list		done;

	/* The worker has to end */
	bool				stop;
};

enum sqe_type { SQE_FUSE, SQE_UNDERLYING_FS, SQE_TEARDOWN, SQE_DEV_EVENTFD, SQE_FREE };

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

	/* Threads that pthread_create() started, ptrll_join() joins only these */
	unsigned int			nr_started;

	/* qids of all threads, grouped by NUMA node */
	unsigned int			*qids;

	/* size of a struct ptrll_entry with its fuse_ent */
	size_t				entry_stride;

	/* All dev_requests, allocated at startup: depth * nr_threads */
	struct dev_request		*dev_reqs;
	unsigned int			nr_dev_reqs;

	/* One allocation with the dev_payload buffers of all dev_reqs */
	char				*dev_payloads;

	/* The dev_reqs that hold no request, protected by free_dev_reqs_lock */
	struct dev_request_list		free_dev_reqs;
	pthread_mutex_t			free_dev_reqs_lock;

	/* A libfuse thread waits here while free_dev_reqs is empty */
	pthread_cond_t			dev_req_freed;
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

	/* Requests that libfuse threads assigned to this thread, protected by dev_reqs_lock */
	struct dev_request_list		dev_reqs;
	pthread_mutex_t			dev_reqs_lock;

	/* Runs the system calls that would block this thread */
	struct blocking_worker		worker;

	/*
	 * Wakes up this thread: libfuse threads write it after adding to
	 * dev_reqs, the worker after adding to its done list.
	 */
	int				dev_eventfd;

	/* Buffer for the read of dev_eventfd on the ring, the value is not used */
	uint64_t			dev_eventfd_count;

	/* ptrll_event_loop() has to look at dev_reqs and the done list of the worker */
	bool				dev_eventfd_written;

	/* Request that ptrll_dev_req_handler() passes to a handler */
	struct dev_request		*current_dev_req;

	/* Reads and writes of one reaped batch, at most one per entry and dev_request */
	struct app_io_req		**pending;
	unsigned int			nr_pending;

	struct app_user_data		*user_data;
	SLIST_HEAD(, app_user_data)	free_user_data;
	void				*pools;
	size_t				pools_size;
	pthread_t			thread;
	int				error;
};

static struct reactor reactor = {
	.free_dev_reqs_lock	= PTHREAD_MUTEX_INITIALIZER,
	.dev_req_freed		= PTHREAD_COND_INITIALIZER,
	.free_dev_reqs		= STAILQ_HEAD_INITIALIZER(reactor.free_dev_reqs),
};

/* Per thread: set by ptrll_thread() for a ring thread, NULL in a libfuse thread */
static __thread struct reactor_thread *this_reactor;

static void ptrll_dev_req_handler(fuse_req_t req, const struct dev_handler_args *args);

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
		/* Cannot happen: ptrll_thread() allocates one per possible SQE. */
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

/* Get the app_io_req of a FUSE request. */
static struct app_io_req *ptrll_init_io_req(fuse_req_t req)
{
	struct fuse_ring_ent *ent = fuse_app_uring_get_entry(req);
	struct dev_request *dev_req = NULL;
	struct app_io_req *io_req;

	if (ent) {
		struct ptrll_entry *entry = (struct ptrll_entry *)
			((char *)ent - offsetof(struct ptrll_entry, fuse_ent));

		io_req = &entry->io_req;
	} else {
		dev_req = this_reactor->current_dev_req;
		io_req = &dev_req->dev_io_req;
	}
	*io_req = (struct app_io_req){ .req = req, .dev_req = dev_req };
	return io_req;
}

static struct io_uring_sqe *ptrll_underlying_fs_sqe(struct app_io_req *io_req,
						    void (*complete)(struct app_io_req *, int))
{
	struct io_uring_sqe *sqe = ptrll_sqe_get();

	io_req->complete = complete;
	io_req->step_pending = true;
	io_uring_sqe_set_data(sqe, ptrll_user_data_get(SQE_UNDERLYING_FS, io_req));
	this_reactor->underlying_fs_inflight++;
	return sqe;
}

/*
 * Picks the reactor thread for a /dev/fuse request. All requests of a file go
 * to one ring, where merge_io can merge them.
 *
 * getcpu() could pick the ring as well (core -> queue -> ring, like the kernel
 * does for FUSE over io_uring), but it returns the core of the libfuse
 * thread, not the core of the caller.
 */
static struct reactor_thread *ptrll_thread_for_nodeid(uint64_t nodeid)
{
	/* 2^64 / golden ratio; the low bits of a nodeid are 0, it is a pointer */
	uint64_t hash = nodeid * 0x9e3779b97f4a7c15ULL;
	uint32_t high_bits = hash >> 32;

	return &reactor.threads[high_bits % reactor.nr_threads];
}

/* A free request, waits for a reply if there is none. NULL after fuse_session_exit(). */
static struct dev_request *ptrll_get_free_dev_req(void)
{
	struct dev_request *dev_req = NULL;
	bool exited;

	pthread_mutex_lock(&reactor.free_dev_reqs_lock);
	exited = fuse_session_exited(reactor.se);
	while (!exited && STAILQ_EMPTY(&reactor.free_dev_reqs)) {
		pthread_cond_wait(&reactor.dev_req_freed, &reactor.free_dev_reqs_lock);
		exited = fuse_session_exited(reactor.se);
	}
	if (!exited) {
		dev_req = STAILQ_FIRST(&reactor.free_dev_reqs);
		STAILQ_REMOVE_HEAD(&reactor.free_dev_reqs, dev_next);
	}
	pthread_mutex_unlock(&reactor.free_dev_reqs_lock);
	return dev_req;
}

/* Makes a reactor thread look at the lists that other threads add requests to */
static void ptrll_wake_reactor(struct reactor_thread *thread)
{
	int ret = eventfd_write(thread->dev_eventfd, 1);

	if (ret) {
		/* Cannot happen: the fd is open until ptrll_join(). */
		fuse_log(FUSE_LOG_ERR, "eventfd_write(): %s\n", strerror(errno));
		abort();
	}
}

/* Lets a reactor thread run the handler for a request that a libfuse thread received */
static void ptrll_assign_to_reactor(fuse_req_t req, const struct dev_handler_args *args)
{
	struct reactor_thread *thread = ptrll_thread_for_nodeid(args->ino);
	struct dev_request *dev_req = ptrll_get_free_dev_req();
	size_t len;

	if (!dev_req) {
		fuse_reply_err(req, ENOTCONN);
		return;
	}

	dev_req->dev_io_req.req = req;
	dev_req->dev_args = *args;
	if (args->name) {
		/* the kernel refuses names of PATH_MAX or more */
		snprintf(dev_req->dev_name, sizeof(dev_req->dev_name), "%s", args->name);
		dev_req->dev_args.name = dev_req->dev_name;
	}
	if (args->fi) {
		dev_req->dev_fi = *args->fi;
		dev_req->dev_args.fi = &dev_req->dev_fi;
	}
	switch (args->opcode) {
	case FUSE_WRITE:
		if (args->write.buf) {
			memcpy(dev_req->dev_payload, args->write.buf, args->write.size);
			dev_req->dev_args.write.buf = dev_req->dev_payload;
		}
		break;
	case FUSE_SETXATTR:
		memcpy(dev_req->dev_payload, args->setxattr.value, args->setxattr.size);
		dev_req->dev_args.setxattr.value = dev_req->dev_payload;
		break;
	case FUSE_SYMLINK:
		len = strlen(args->symlink.target) + 1;
		memcpy(dev_req->dev_payload, args->symlink.target, len);
		dev_req->dev_args.symlink.target = dev_req->dev_payload;
		break;
	case FUSE_RENAME2:
		len = strlen(args->rename.newname) + 1;
		memcpy(dev_req->dev_payload, args->rename.newname, len);
		dev_req->dev_args.rename.newname = dev_req->dev_payload;
		break;
	case FUSE_SETATTR:
		dev_req->dev_attr = *args->setattr.attr;
		dev_req->dev_args.setattr.attr = &dev_req->dev_attr;
		break;
	default:
		break;
	}

	pthread_mutex_lock(&thread->dev_reqs_lock);
	STAILQ_INSERT_TAIL(&thread->dev_reqs, dev_req, dev_next);
	pthread_mutex_unlock(&thread->dev_reqs_lock);
	ptrll_wake_reactor(thread);
}

/* Gives a /dev/fuse request without a pending step back to the pool */
static void ptrll_free_finished_dev_req(struct app_io_req *io_req)
{
	struct dev_request *dev_req = io_req->dev_req;

	if (!dev_req || io_req->step_pending)
		return;
	pthread_mutex_lock(&reactor.free_dev_reqs_lock);
	STAILQ_INSERT_HEAD(&reactor.free_dev_reqs, dev_req, dev_next);
	pthread_cond_signal(&reactor.dev_req_freed);
	pthread_mutex_unlock(&reactor.free_dev_reqs_lock);
}

/* Runs the handlers of the requests that libfuse threads assigned to this thread */
static void ptrll_process_dev_requests(void)
{
	struct dev_request_list dev_reqs = STAILQ_HEAD_INITIALIZER(dev_reqs);

	pthread_mutex_lock(&this_reactor->dev_reqs_lock);
	STAILQ_CONCAT(&dev_reqs, &this_reactor->dev_reqs);
	pthread_mutex_unlock(&this_reactor->dev_reqs_lock);

	while (!STAILQ_EMPTY(&dev_reqs)) {
		struct dev_request *dev_req = STAILQ_FIRST(&dev_reqs);

		STAILQ_REMOVE_HEAD(&dev_reqs, dev_next);
		this_reactor->current_dev_req = dev_req;
		ptrll_dev_req_handler(dev_req->dev_io_req.req, &dev_req->dev_args);
		this_reactor->current_dev_req = NULL;
		ptrll_free_finished_dev_req(&dev_req->dev_io_req);
	}
}

/* Continues a request with the result of its SQE or of its blocking system call */
static void ptrll_complete_io_req(struct app_io_req *io_req, int result)
{
	this_reactor->underlying_fs_inflight--;
	io_req->step_pending = false;
	io_req->complete(io_req, result);
	ptrll_free_finished_dev_req(io_req);
}

/* Lets the worker run io_req->call, the ring thread then calls @complete with the result */
static void ptrll_queue_to_worker(struct app_io_req *io_req,
				  void (*complete)(struct app_io_req *, int))
{
	struct blocking_worker *worker = &this_reactor->worker;

	io_req->complete = complete;
	io_req->step_pending = true;
	this_reactor->underlying_fs_inflight++;

	pthread_mutex_lock(&worker->lock);
	STAILQ_INSERT_TAIL(&worker->queued, io_req, worker_next);
	pthread_cond_signal(&worker->wakeup);
	pthread_mutex_unlock(&worker->lock);
}

/* Replies to the requests whose system call the worker has finished */
static void ptrll_process_worker_done(void)
{
	struct blocking_worker *worker = &this_reactor->worker;
	struct io_req_list done = STAILQ_HEAD_INITIALIZER(done);

	pthread_mutex_lock(&worker->lock);
	STAILQ_CONCAT(&done, &worker->done);
	pthread_mutex_unlock(&worker->lock);

	while (!STAILQ_EMPTY(&done)) {
		struct app_io_req *io_req = STAILQ_FIRST(&done);

		STAILQ_REMOVE_HEAD(&done, worker_next);
		ptrll_complete_io_req(io_req, io_req->call.result);
	}
}

/* Wakes this thread up when another thread calls ptrll_wake_reactor() for it */
static void ptrll_arm_dev_eventfd(void)
{
	struct io_uring_sqe *sqe = ptrll_sqe_get();

	io_uring_prep_read(sqe, this_reactor->dev_eventfd, &this_reactor->dev_eventfd_count,
			   sizeof(this_reactor->dev_eventfd_count), 0);
	io_uring_sqe_set_data(sqe, ptrll_user_data_get(SQE_DEV_EVENTFD, NULL));
}

/*
 * Passes one CQE to its owner: libfuse for a FUSE command, the request's
 * complete callback for file I/O, the teardown flag for the exit poll, the
 * dev_eventfd_written flag for the eventfd.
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
	} else if (type == SQE_DEV_EVENTFD) {
		ptrll_arm_dev_eventfd();
		this_reactor->dev_eventfd_written = true;
	} else {
		ptrll_complete_io_req(userdata, cqe->res);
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
static char *ptrll_get_payload_buf(struct app_io_req *io_req, size_t *capacity)
{
	char *payload;
	int ret;

	if (io_req->dev_req) {
		*capacity = PTRLL_MAX_WRITE;
		return io_req->dev_req->dev_payload;
	}

	ret = fuse_req_get_payload(io_req->req, &payload, capacity, NULL);
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "fuse_req_get_payload(): %s\n", strerror(-ret));
		abort();
	}
	return payload;
}

static char *ptrll_request_buffer(struct app_io_req *io_req, size_t size)
{
	size_t capacity;
	char *payload = ptrll_get_payload_buf(io_req, &capacity);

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
	} else if (!io_req->write) {
		io_req->payload = ptrll_request_buffer(io_req, size);
	}
	io_req->step_pending = true;
	this_reactor->pending[this_reactor->nr_pending++] = io_req;
}

/* Tells a handler if it can use the ring, or has to assign the request to a ring thread. */
static bool ptrll_is_ring_thread(void)
{
	return this_reactor != NULL;
}

static void ptrll_read(fuse_req_t req, fuse_ino_t ino, size_t size,
		       off_t offset, struct fuse_file_info *fi)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_READ, .ino = ino, .fi = fi,
			.read = { .size = size, .offset = offset } });

	io_req = ptrll_init_io_req(req);
	ptrll_queue_for_merge(io_req, fi->fh, size, offset);
}

static void ptrll_write(fuse_req_t req, fuse_ino_t ino, const char *buf,
			size_t size, off_t offset, struct fuse_file_info *fi)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_WRITE, .ino = ino, .fi = fi,
			.write = { .buf = buf, .size = size, .offset = offset } });

	io_req = ptrll_init_io_req(req);
	io_req->payload = (char *)buf;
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

		/* ptrll_process_cqe() frees the leader, this loop still reads it */
		if (member != leader) {
			member->step_pending = false;
			ptrll_free_finished_dev_req(member);
		}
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
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_GETATTR, .ino = ino, .fi = fi });

	io_req = ptrll_init_io_req(req);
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
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_STATX, .ino = ino, .fi = fi,
			.statx = { .flags = flags, .mask = mask } });

	io_req = ptrll_init_io_req(req);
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
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_LOOKUP, .ino = parent, .name = name });

	io_req = ptrll_init_io_req(req);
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

static void ptrll_reply_mknod(struct app_io_req *io_req, int result)
{
	if (result < 0)
		return ptrll_reply_status(io_req, result);
	fuse_reply_entry(io_req->req, &io_req->call.mknod.entry);
}

/* Creates a fifo, socket or device node, io_uring can only create regular files */
static void ptrll_mknod_special(fuse_req_t req, fuse_ino_t parent, const char *name,
				mode_t mode, dev_t rdev)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_oper.mknod(req, parent, name, mode, rdev);

	io_req = ptrll_init_io_req(req);
	io_req->call.opcode = FUSE_MKNOD;
	io_req->call.ino = parent;
	io_req->call.mknod.name = name;
	io_req->call.mknod.mode = mode;
	io_req->call.mknod.rdev = rdev;
	ptrll_queue_to_worker(io_req, ptrll_reply_mknod);
}

static void ptrll_mknod(fuse_req_t req, fuse_ino_t parent, const char *name,
			mode_t mode, dev_t rdev)
{
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;

	if (!S_ISREG(mode))
		return ptrll_mknod_special(req, parent, name, mode, rdev);
	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_MKNOD, .ino = parent, .name = name,
			.mknod = { .mode = mode, .rdev = rdev } });

	io_req = ptrll_init_io_req(req);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_close_new_file);
	io_uring_prep_openat(sqe, io_req->parent_fd, name, O_CREAT | O_EXCL | O_WRONLY, mode);
}

static void ptrll_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name,
			mode_t mode)
{
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_MKDIR, .ino = parent, .name = name,
			.mkdir = { .mode = mode } });

	io_req = ptrll_init_io_req(req);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_lookup_entry);
	io_uring_prep_mkdirat(sqe, io_req->parent_fd, name, mode);
}

static void ptrll_symlink(fuse_req_t req, const char *target,
			  fuse_ino_t parent, const char *name)
{
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_SYMLINK, .ino = parent, .name = name,
			.symlink = { .target = target } });

	io_req = ptrll_init_io_req(req);
	io_req->parent_fd = lo_fd(req, parent);
	io_req->name = name;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_lookup_entry);
	io_uring_prep_symlinkat(sqe, target, io_req->parent_fd, name);
}

static void ptrll_link(fuse_req_t req, fuse_ino_t ino, fuse_ino_t parent,
		       const char *name)
{
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_LINK, .ino = ino, .name = name,
			.link = { .newparent = parent } });

	io_req = ptrll_init_io_req(req);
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
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int old_fd, new_fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_RENAME2, .ino = parent, .name = name,
			.rename = { .newparent = newparent, .newname = newname,
				    .flags = flags } });

	io_req = ptrll_init_io_req(req);
	old_fd = lo_fd(req, parent);
	new_fd = lo_fd(req, newparent);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_renameat(sqe, old_fd, name, new_fd, newname, flags);
}

static void ptrll_unlink(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_UNLINK, .ino = parent, .name = name });

	io_req = ptrll_init_io_req(req);
	fd = lo_fd(req, parent);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_unlinkat(sqe, fd, name, 0);
}

static void ptrll_rmdir(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_RMDIR, .ino = parent, .name = name });

	io_req = ptrll_init_io_req(req);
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
	struct app_io_req *io_req;
	struct lo_data *lo = lo_data(req);
	struct io_uring_sqe *sqe;
	int fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_OPEN, .ino = ino, .fi = fi });

	io_req = ptrll_init_io_req(req);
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
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_CREATE, .ino = parent, .name = name, .fi = fi,
			.create = { .mode = mode } });

	io_req = ptrll_init_io_req(req);
	ptrll_create_file(io_req, parent, name, mode, fi, O_CREAT);
}

static void ptrll_tmpfile(fuse_req_t req, fuse_ino_t parent, mode_t mode,
			  struct fuse_file_info *fi)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_TMPFILE, .ino = parent, .fi = fi,
			.tmpfile = { .mode = mode } });

	io_req = ptrll_init_io_req(req);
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
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_OPENDIR, .ino = ino, .fi = fi });

	io_req = ptrll_init_io_req(req);
	fd = lo_fd(req, ino);
	io_req->fi = *fi;
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_opendir);
	io_uring_prep_openat(sqe, fd, ".", O_RDONLY | O_DIRECTORY, 0);
}

static void ptrll_release(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_RELEASE, .ino = ino, .fi = fi });

	io_req = ptrll_init_io_req(req);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_close(sqe, fi->fh);
}

static void ptrll_flush(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct lo_data *lo = lo_data(req);
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;
	int fd;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_FLUSH, .ino = ino, .fi = fi });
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
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_FSYNC, .ino = ino, .fi = fi,
			.fsync = { .datasync = datasync } });

	io_req = ptrll_init_io_req(req);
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
	struct app_io_req *io_req;
	struct io_uring_sqe *sqe;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_FALLOCATE, .ino = ino, .fi = fi,
			.fallocate = { .mode = mode, .offset = offset, .length = length } });

	io_req = ptrll_init_io_req(req);
	sqe = ptrll_underlying_fs_sqe(io_req, ptrll_reply_status);
	io_uring_prep_fallocate(sqe, fi->fh, mode, offset, length);
}

static void ptrll_reply_setattr(struct app_io_req *io_req, int result)
{
	struct lo_data *lo = lo_data(io_req->req);

	if (result < 0)
		return ptrll_reply_status(io_req, result);
	fuse_reply_attr(io_req->req, &io_req->call.setattr.new_attr, lo->timeout);
}

/* Changes any attributes, for all changes that ptrll_setattr() cannot do on the ring */
static void ptrll_setattr_any(fuse_req_t req, fuse_ino_t ino, struct stat *attr,
			      int valid, struct fuse_file_info *fi)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_setattr(req, ino, attr, valid, fi);

	io_req = ptrll_init_io_req(req);
	io_req->call.opcode = FUSE_SETATTR;
	io_req->call.ino = ino;
	io_req->call.setattr.attr = *attr;
	io_req->call.setattr.valid = valid;
	if (fi) {
		io_req->call.setattr.has_fi = true;
		io_req->call.setattr.fi = *fi;
	}
	ptrll_queue_to_worker(io_req, ptrll_reply_setattr);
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

	if (!(valid & FUSE_SET_ATTR_SIZE) || (valid & other))
		return ptrll_setattr_any(req, ino, attr, valid, fi);

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_SETATTR, .ino = ino, .fi = fi,
			.setattr = { .attr = attr, .valid = valid } });

	io_req = ptrll_init_io_req(req);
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

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_GETXATTR, .ino = ino, .name = name,
			.getxattr = { .size = size } });

	io_req = ptrll_init_io_req(req);

	fd = lo_fd(req, ino);
	sprintf(io_req->procname, "/proc/self/fd/%d", fd);
	if (size) {
		size_t capacity;

		io_req->payload = ptrll_get_payload_buf(io_req, &capacity);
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

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_SETXATTR, .ino = ino, .name = name,
			.setxattr = { .value = value, .size = size, .flags = flags } });

	io_req = ptrll_init_io_req(req);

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
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return ptrll_assign_to_reactor(req, &(struct dev_handler_args) {
			.opcode = FUSE_SETLK, .ino = ino, .fi = fi,
			.flock = { .op = op } });

	io_req = ptrll_init_io_req(req);
	io_req->fd = fi->fh;
	io_req->lock_op = op;
	ptrll_retry_flock(io_req, 0);
}

static void ptrll_readlink(fuse_req_t req, fuse_ino_t ino)
{
	/* one more than the longest target, to detect a target that is too long */
	const size_t size = PATH_MAX + 1;
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_readlink(req, ino);

	io_req = ptrll_init_io_req(req);
	io_req->payload = ptrll_request_buffer(io_req, size);
	io_req->call.opcode = FUSE_READLINK;
	io_req->call.ino = ino;
	io_req->call.readlink.size = size;
	ptrll_queue_to_worker(io_req, ptrll_reply_bytes);
}

/* Common part of readdir and readdirplus, @opcode tells which one */
static void ptrll_queue_readdir(fuse_req_t req, enum fuse_opcode opcode, fuse_ino_t ino,
				size_t size, off_t offset, struct fuse_file_info *fi)
{
	struct app_io_req *io_req = ptrll_init_io_req(req);

	io_req->payload = ptrll_request_buffer(io_req, size);
	io_req->call.opcode = opcode;
	io_req->call.ino = ino;
	io_req->call.readdir.size = size;
	io_req->call.readdir.offset = offset;
	io_req->call.readdir.fi = *fi;
	ptrll_queue_to_worker(io_req, ptrll_reply_bytes);
}

static void ptrll_readdir(fuse_req_t req, fuse_ino_t ino, size_t size, off_t offset,
			  struct fuse_file_info *fi)
{
	if (!ptrll_is_ring_thread())
		return lo_readdir(req, ino, size, offset, fi);

	ptrll_queue_readdir(req, FUSE_READDIR, ino, size, offset, fi);
}

static void ptrll_readdirplus(fuse_req_t req, fuse_ino_t ino, size_t size, off_t offset,
			      struct fuse_file_info *fi)
{
	if (!ptrll_is_ring_thread())
		return lo_readdirplus(req, ino, size, offset, fi);

	ptrll_queue_readdir(req, FUSE_READDIRPLUS, ino, size, offset, fi);
}

static void ptrll_releasedir(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_releasedir(req, ino, fi);

	io_req = ptrll_init_io_req(req);
	io_req->call.opcode = FUSE_RELEASEDIR;
	io_req->call.releasedir.fi = *fi;
	ptrll_queue_to_worker(io_req, ptrll_reply_status);
}

static void ptrll_reply_statfs(struct app_io_req *io_req, int result)
{
	if (result < 0)
		return ptrll_reply_status(io_req, result);
	fuse_reply_statfs(io_req->req, &io_req->call.statfs.stbuf);
}

static void ptrll_statfs(fuse_req_t req, fuse_ino_t ino)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_statfs(req, ino);

	io_req = ptrll_init_io_req(req);
	io_req->call.opcode = FUSE_STATFS;
	io_req->call.ino = ino;
	ptrll_queue_to_worker(io_req, ptrll_reply_statfs);
}

static void ptrll_listxattr(fuse_req_t req, fuse_ino_t ino, size_t size)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_listxattr(req, ino, size);

	if (!lo_data(req)->xattr)
		return (void)fuse_reply_err(req, ENOSYS);

	io_req = ptrll_init_io_req(req);
	if (size) {
		size_t capacity;

		io_req->payload = ptrll_get_payload_buf(io_req, &capacity);
		if (size > capacity)
			size = capacity;
	}
	io_req->call.opcode = FUSE_LISTXATTR;
	io_req->call.ino = ino;
	io_req->call.listxattr.size = size;
	ptrll_queue_to_worker(io_req, ptrll_reply_xattr);
}

static void ptrll_removexattr(fuse_req_t req, fuse_ino_t ino, const char *name)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_removexattr(req, ino, name);

	if (!lo_data(req)->xattr)
		return (void)fuse_reply_err(req, ENOSYS);

	io_req = ptrll_init_io_req(req);
	io_req->call.opcode = FUSE_REMOVEXATTR;
	io_req->call.ino = ino;
	io_req->call.removexattr.name = name;
	ptrll_queue_to_worker(io_req, ptrll_reply_status);
}

#ifdef HAVE_COPY_FILE_RANGE
static void ptrll_reply_copied(struct app_io_req *io_req, int result)
{
	if (result < 0)
		return ptrll_reply_status(io_req, result);
	fuse_reply_write(io_req->req, io_req->call.copy_file_range.copied);
}

static void ptrll_copy_file_range(fuse_req_t req, fuse_ino_t ino_in, off_t off_in,
				  struct fuse_file_info *fi_in, fuse_ino_t ino_out,
				  off_t off_out, struct fuse_file_info *fi_out,
				  size_t len, int flags)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_copy_file_range(req, ino_in, off_in, fi_in, ino_out, off_out,
					  fi_out, len, flags);

	io_req = ptrll_init_io_req(req);
	io_req->call.opcode = FUSE_COPY_FILE_RANGE;
	io_req->call.copy_file_range.fd_in = fi_in->fh;
	io_req->call.copy_file_range.off_in = off_in;
	io_req->call.copy_file_range.fd_out = fi_out->fh;
	io_req->call.copy_file_range.off_out = off_out;
	io_req->call.copy_file_range.len = len;
	io_req->call.copy_file_range.flags = flags;
	ptrll_queue_to_worker(io_req, ptrll_reply_copied);
}
#endif

static void ptrll_reply_lseek(struct app_io_req *io_req, int result)
{
	if (result < 0)
		return ptrll_reply_status(io_req, result);
	fuse_reply_lseek(io_req->req, io_req->call.lseek.new_off);
}

static void ptrll_lseek(fuse_req_t req, fuse_ino_t ino, off_t off, int whence,
			struct fuse_file_info *fi)
{
	struct app_io_req *io_req;

	if (!ptrll_is_ring_thread())
		return lo_lseek(req, ino, off, whence, fi);

	io_req = ptrll_init_io_req(req);
	io_req->call.opcode = FUSE_LSEEK;
	io_req->call.lseek.fd = fi->fh;
	io_req->call.lseek.off = off;
	io_req->call.lseek.whence = whence;
	ptrll_queue_to_worker(io_req, ptrll_reply_lseek);
}

/*
 * Runs the system call that a handler stored in io_req->call and returns its
 * result. Called by the worker, which must not reply: a reply takes an SQE
 * of the ring, and only the ring thread may use the ring.
 */
static int ptrll_run_blocking_call(struct app_io_req *io_req)
{
	struct blocking_call *call = &io_req->call;
	fuse_req_t req = io_req->req;

	switch (call->opcode) {
	case FUSE_SETATTR:
		return lo_do_setattr(req, call->ino, &call->setattr.attr, call->setattr.valid,
				     call->setattr.has_fi ? &call->setattr.fi : NULL,
				     &call->setattr.new_attr);
	case FUSE_MKNOD:
		return lo_do_mknod(req, call->ino, call->mknod.name, call->mknod.mode,
				   call->mknod.rdev, NULL, &call->mknod.entry);
	case FUSE_READLINK:
		return lo_do_readlink(req, call->ino, io_req->payload, call->readlink.size);
	case FUSE_READDIR:
	case FUSE_READDIRPLUS:
		return lo_do_readdir(req, call->ino, io_req->payload, call->readdir.size,
				     call->readdir.offset, &call->readdir.fi,
				     call->opcode == FUSE_READDIRPLUS);
	case FUSE_RELEASEDIR:
		lo_do_releasedir(&call->releasedir.fi);
		return 0;
	case FUSE_STATFS:
		return lo_do_statfs(req, call->ino, &call->statfs.stbuf);
	case FUSE_LISTXATTR:
		return lo_do_listxattr(req, call->ino, io_req->payload, call->listxattr.size);
	case FUSE_REMOVEXATTR:
		return lo_do_removexattr(req, call->ino, call->removexattr.name);
#ifdef HAVE_COPY_FILE_RANGE
	case FUSE_COPY_FILE_RANGE:
		call->copy_file_range.copied =
			lo_do_copy_file_range(call->copy_file_range.fd_in,
					      call->copy_file_range.off_in,
					      call->copy_file_range.fd_out,
					      call->copy_file_range.off_out,
					      call->copy_file_range.len,
					      call->copy_file_range.flags);
		return call->copy_file_range.copied < 0 ? call->copy_file_range.copied : 0;
#endif
	case FUSE_LSEEK:
		return lo_do_lseek(call->lseek.fd, call->lseek.off, call->lseek.whence,
				   &call->lseek.new_off);
	default:
		/* Cannot happen: only the handlers above queue a request to the worker. */
		abort();
	}
}

/* The next request for the worker, waits for one. NULL after ptrll_stop_worker(). */
static struct app_io_req *ptrll_get_queued_io_req(struct blocking_worker *worker)
{
	struct app_io_req *io_req;

	pthread_mutex_lock(&worker->lock);
	while (!worker->stop && STAILQ_EMPTY(&worker->queued))
		pthread_cond_wait(&worker->wakeup, &worker->lock);
	io_req = STAILQ_FIRST(&worker->queued);
	if (io_req)
		STAILQ_REMOVE_HEAD(&worker->queued, worker_next);
	pthread_mutex_unlock(&worker->lock);
	return io_req;
}

/* Main function of the worker thread, @arg is the reactor thread it works for */
static void *ptrll_worker_thread(void *arg)
{
	struct reactor_thread *thread = arg;
	struct blocking_worker *worker = &thread->worker;
	struct app_io_req *io_req = ptrll_get_queued_io_req(worker);

	while (io_req) {
		io_req->call.result = ptrll_run_blocking_call(io_req);

		pthread_mutex_lock(&worker->lock);
		STAILQ_INSERT_TAIL(&worker->done, io_req, worker_next);
		pthread_mutex_unlock(&worker->lock);
		ptrll_wake_reactor(thread);

		io_req = ptrll_get_queued_io_req(worker);
	}
	return NULL;
}

/* Ends the worker of this ring thread, which has no requests anymore */
static void ptrll_stop_worker(void)
{
	struct blocking_worker *worker = &this_reactor->worker;
	int ret;

	pthread_mutex_lock(&worker->lock);
	worker->stop = true;
	pthread_cond_signal(&worker->wakeup);
	pthread_mutex_unlock(&worker->lock);

	ret = pthread_join(worker->thread, NULL);
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "pthread_join(): %s\n", strerror(ret));
		abort();
	}
}

/*
 * Runs the handler of a /dev/fuse request in the ring thread, with the
 * arguments that the libfuse thread saved in dev_args.
 */
static void ptrll_dev_req_handler(fuse_req_t req, const struct dev_handler_args *args)
{
	switch (args->opcode) {
	case FUSE_GETATTR:
		return ptrll_getattr(req, args->ino, args->fi);
#ifdef HAVE_STATX
	case FUSE_STATX:
		return ptrll_statx(req, args->ino, args->statx.flags, args->statx.mask,
				   args->fi);
#endif
	case FUSE_LOOKUP:
		return ptrll_lookup(req, args->ino, args->name);
	case FUSE_MKNOD:
		return ptrll_mknod(req, args->ino, args->name, args->mknod.mode,
				   args->mknod.rdev);
	case FUSE_MKDIR:
		return ptrll_mkdir(req, args->ino, args->name, args->mkdir.mode);
	case FUSE_SYMLINK:
		return ptrll_symlink(req, args->symlink.target, args->ino, args->name);
	case FUSE_LINK:
		return ptrll_link(req, args->ino, args->link.newparent, args->name);
	case FUSE_RENAME2:
		return ptrll_rename(req, args->ino, args->name, args->rename.newparent,
				    args->rename.newname, args->rename.flags);
	case FUSE_UNLINK:
		return ptrll_unlink(req, args->ino, args->name);
	case FUSE_RMDIR:
		return ptrll_rmdir(req, args->ino, args->name);
	case FUSE_OPEN:
		return ptrll_open(req, args->ino, args->fi);
	case FUSE_CREATE:
		return ptrll_create(req, args->ino, args->name, args->create.mode, args->fi);
	case FUSE_TMPFILE:
		return ptrll_tmpfile(req, args->ino, args->tmpfile.mode, args->fi);
	case FUSE_OPENDIR:
		return ptrll_opendir(req, args->ino, args->fi);
	case FUSE_RELEASE:
		return ptrll_release(req, args->ino, args->fi);
	case FUSE_FLUSH:
		return ptrll_flush(req, args->ino, args->fi);
	case FUSE_FSYNC:
		return ptrll_fsync(req, args->ino, args->fsync.datasync, args->fi);
	case FUSE_READ:
		return ptrll_read(req, args->ino, args->read.size, args->read.offset, args->fi);
	case FUSE_WRITE:
		return ptrll_write(req, args->ino, args->write.buf, args->write.size,
				   args->write.offset, args->fi);
	case FUSE_FALLOCATE:
		return ptrll_fallocate(req, args->ino, args->fallocate.mode,
				       args->fallocate.offset, args->fallocate.length, args->fi);
#ifdef HAVE_URING_FTRUNCATE
	case FUSE_SETATTR:
		return ptrll_setattr(req, args->ino, args->setattr.attr, args->setattr.valid,
				     args->fi);
#endif
	case FUSE_GETXATTR:
		return ptrll_getxattr(req, args->ino, args->name, args->getxattr.size);
	case FUSE_SETXATTR:
		return ptrll_setxattr(req, args->ino, args->name, args->setxattr.value,
				      args->setxattr.size, args->setxattr.flags);
	case FUSE_SETLK:
		return ptrll_flock(req, args->ino, args->fi, args->flock.op);
	default:
		/* Cannot happen: only the handlers above assign a request. */
		abort();
	}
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
	.setattr	= ptrll_setattr_any,
#endif
	.readlink	= ptrll_readlink,
	.opendir	= ptrll_opendir,
	.readdir	= ptrll_readdir,
	.readdirplus	= ptrll_readdirplus,
	.releasedir	= ptrll_releasedir,
	.fsyncdir	= ptrll_fsyncdir,
	.create		= ptrll_create,
	.tmpfile	= ptrll_tmpfile,
	.open		= ptrll_open,
	.release	= ptrll_release,
	.flush		= ptrll_flush,
	.fsync		= ptrll_fsync,
	.read		= ptrll_read,
	.write		= ptrll_write,
	.statfs		= ptrll_statfs,
	.fallocate	= ptrll_fallocate,
	.flock		= ptrll_flock,
	.getxattr	= ptrll_getxattr,
	.listxattr	= ptrll_listxattr,
	.setxattr	= ptrll_setxattr,
	.removexattr	= ptrll_removexattr,
#ifdef HAVE_COPY_FILE_RANGE
	.copy_file_range = ptrll_copy_file_range,
#endif
	.lseek		= ptrll_lseek,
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

	/*
	 * With synchronous FUSE_INIT the mount might wait for a request that
	 * needs a reactor thread, but these start after the mount.
	 */
	fuse_session_set_sync_init(se, false);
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
	if (ret == -ENODEV)
		return ret;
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
 * fuse_session_exit() and the file I/O still in flight has completed, on the
 * ring and in the worker.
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
		if (this_reactor->dev_eventfd_written) {
			this_reactor->dev_eventfd_written = false;
			ptrll_process_worker_done();
			ptrll_process_dev_requests();
		}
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

		/* no FUSE over io_uring, all requests arrive on /dev/fuse */
		if (ret == -ENODEV)
			return 0;
		if (ret)
			return ret;
	}
	return 0;
}

static void *ptrll_thread(void *arg)
{
	unsigned int entries;
	unsigned int nr_pending;
	unsigned int nr_user_data;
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

	/* the hash can pick this thread for all /dev/fuse requests */
	nr_pending = entries + reactor.nr_dev_reqs;

	/* a ring entry or dev_request waits for one CQE at a time */
	nr_user_data = entries + reactor.nr_dev_reqs + EVENTFDS_PER_THREAD;

	this_reactor->entries = calloc(entries, reactor.entry_stride);
	this_reactor->pending = calloc(nr_pending, sizeof(*this_reactor->pending));
	this_reactor->user_data = calloc(nr_user_data, sizeof(*this_reactor->user_data));
	if (!this_reactor->entries || !this_reactor->pending || !this_reactor->user_data) {
		this_reactor->error = -ENOMEM;
		fuse_session_exit(reactor.se);
		goto out;
	}
	SLIST_INIT(&this_reactor->free_user_data);
	for (unsigned int idx = 0; idx < nr_user_data; idx++) {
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

	/* before the queues are registered, no request can need the worker yet */
	ret = pthread_create(&this_reactor->worker.thread, NULL, ptrll_worker_thread,
			     this_reactor);
	if (ret) {
		fuse_log(FUSE_LOG_ERR, "pthread_create(): %s\n", strerror(ret));
		this_reactor->error = -ret;
		io_uring_queue_exit(&this_reactor->ring);
		fuse_session_exit(reactor.se);
		goto out;
	}

	sqe = ptrll_sqe_get();
	io_uring_prep_poll_add(sqe, fuse_get_session_exit_fd(reactor.se), POLLIN);
	io_uring_sqe_set_data(sqe, ptrll_user_data_get(SQE_TEARDOWN, NULL));
	ptrll_arm_dev_eventfd();

	ret = ptrll_register_files_and_buffers(entries);
	if (ret) {
		this_reactor->error = ret;
		fuse_session_exit(reactor.se);
	}
	ptrll_event_loop();
	ptrll_stop_worker();

	/* commits from the last reaped batch are still in the SQ */
	io_uring_submit(&this_reactor->ring);
	io_uring_queue_exit(&this_reactor->ring);

	/* Ring exit cancels idle fetches; their -ENOTCONN goes to the unmapped CQ ring */
	for (unsigned int idx = 0; idx < nr_user_data; idx++) {
		struct app_user_data *ud = &this_reactor->user_data[idx];

		if (ud->type != SQE_FUSE)
			continue;
		cqe.user_data = (uintptr_t)ud;
		ptrll_process_cqe(&cqe);
	}
	if (this_reactor->pools && this_reactor->pools != MAP_FAILED)
		munmap(this_reactor->pools, this_reactor->pools_size);
out:
	/* a libfuse thread might wait for a dev_request that no reactor thread frees anymore */
	pthread_mutex_lock(&reactor.free_dev_reqs_lock);
	pthread_cond_broadcast(&reactor.dev_req_freed);
	pthread_mutex_unlock(&reactor.free_dev_reqs_lock);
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
	for (unsigned int thread_idx = 0; thread_idx < reactor.nr_started; thread_idx++) {
		struct reactor_thread *thread = &reactor.threads[thread_idx];

		ret = pthread_join(thread->thread, NULL);
		if (ret) {
			fuse_log(FUSE_LOG_ERR, "pthread_join(): %s\n", strerror(ret));
			abort();
		}
		if (!error)
			error = thread->error;
	}
	for (unsigned int thread_idx = 0; thread_idx < reactor.nr_threads; thread_idx++) {
		struct reactor_thread *thread = &reactor.threads[thread_idx];
		struct dev_request *dev_req;

		/* assigned after the thread ended, only a reply frees the fuse_req_t */
		STAILQ_FOREACH(dev_req, &thread->dev_reqs, dev_next)
			fuse_reply_err(dev_req->dev_io_req.req, ENOTCONN);
		close(thread->dev_eventfd);
	}
	free(reactor.dev_reqs);
	munmap(reactor.dev_payloads, (size_t)reactor.nr_dev_reqs * PTRLL_MAX_WRITE);
	free(reactor.qids);
	return error;
}

/* Allocates all dev_requests and their payload buffers, and fills free_dev_reqs */
static int ptrll_alloc_dev_requests(void)
{
	size_t payloads_size = (size_t)reactor.nr_dev_reqs * PTRLL_MAX_WRITE;

	reactor.dev_reqs = calloc(reactor.nr_dev_reqs, sizeof(*reactor.dev_reqs));

	/* valgrind would report the data that io_uring reads into aligned_alloc() memory */
	reactor.dev_payloads = mmap(NULL, payloads_size, PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (!reactor.dev_reqs || reactor.dev_payloads == MAP_FAILED)
		return -ENOMEM;

	for (unsigned int idx = 0; idx < reactor.nr_dev_reqs; idx++) {
		struct dev_request *dev_req = &reactor.dev_reqs[idx];

		dev_req->dev_io_req.dev_req = dev_req;
		dev_req->dev_payload = reactor.dev_payloads + (size_t)idx * PTRLL_MAX_WRITE;
		STAILQ_INSERT_TAIL(&reactor.free_dev_reqs, dev_req, dev_next);
	}
	return 0;
}

static int ptrll_start(struct fuse_session *se)
{
	uint64_t entries = (uint64_t)reactor.nr_queues * reactor.depth;
	unsigned int nr_queues = reactor.nr_queues;
	unsigned int *nodes = NULL;
	cpu_set_t runnable;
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
			struct reactor_thread *thread = &reactor.threads[reactor.nr_threads];
			unsigned int start = nr_node_qids * group / nr_node_threads;
			unsigned int end = nr_node_qids * (group + 1) / nr_node_threads;

			thread->qids = &reactor.qids[node_start + start];
			thread->nr_qids = end - start;
			pthread_mutex_init(&thread->dev_reqs_lock, NULL);
			STAILQ_INIT(&thread->dev_reqs);
			pthread_mutex_init(&thread->worker.lock, NULL);
			pthread_cond_init(&thread->worker.wakeup, NULL);
			STAILQ_INIT(&thread->worker.queued);
			STAILQ_INIT(&thread->worker.done);
			thread->dev_eventfd = eventfd(0, EFD_CLOEXEC);
			if (thread->dev_eventfd == -1) {
				ret = -errno;
				fuse_log(FUSE_LOG_ERR, "eventfd(): %s\n", strerror(-ret));
				goto out;
			}
			reactor.nr_threads++;
		}
	}
	reactor.nr_dev_reqs = reactor.depth * reactor.nr_threads;
	ret = ptrll_alloc_dev_requests();
	if (ret)
		goto out;

	for (unsigned int thread_idx = 0; thread_idx < reactor.nr_threads; thread_idx++) {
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
		reactor.nr_started++;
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
		/* lo_loop() returns the signal number after SIGTERM, which is no error */
		if (ret > 0)
			ret = 0;
		reactor_error = ptrll_join();
		if (reactor_error)
			ret = reactor_error;
	}
	fuse_session_unmount(lo.se);
out:
	lo_cleanup(&lo);
	return ret ? 1 : 0;
}
