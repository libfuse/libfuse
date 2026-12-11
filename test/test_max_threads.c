/*
 * FUSE: Filesystem in Userspace
 *
 * Low-level filesystem for the max-threads test cases. A lookup of a name
 * that starts with "wait" does not return until the name "release" is looked
 * up, so every such lookup keeps one worker thread busy. Each one prints the
 * number of lookups held at that moment, "blocked: N". With enough worker
 * threads N reaches the number of lookups the client has started.
 *
 * It is built twice. test_max_threads uses the current loop configuration.
 * test_max_threads_v1 (TEST_LOOP_CONFIG_V1) uses struct fuse_loop_config as
 * it was from libfuse 3.2 to 3.11 and fills it from fuse_parse_cmdline(), as
 * the examples of those releases did.
 *
 * This program can be distributed under the terms of the GNU GPLv2.
 * See the file GPL2.txt.
 */

#ifdef TEST_LOOP_CONFIG_V1
#define FUSE_USE_VERSION 34
#else
#define FUSE_USE_VERSION FUSE_MAKE_VERSION(3, 19)
#endif

#include <fuse_lowlevel.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

/* A lookup that is never released must not outlive a failed test. */
#define HOLD_SECONDS 20

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t released_cond = PTHREAD_COND_INITIALIZER;
static int released;
static int held;

static void tmt_init(void *userdata, struct fuse_conn_info *conn)
{
	(void) userdata;

	/* Without it the kernel runs the lookups of one directory in turn. */
	fuse_set_feature_flag(conn, FUSE_CAP_PARALLEL_DIROPS);

	/*
	 * The cases are about the worker threads of the session loop. Over
	 * io-uring the requests are served by one thread per queue instead.
	 */
	fuse_unset_feature_flag(conn, FUSE_CAP_OVER_IO_URING);
}

static void tmt_getattr(fuse_req_t req, fuse_ino_t ino,
			struct fuse_file_info *fi)
{
	struct stat stbuf;

	(void) fi;

	if (ino != FUSE_ROOT_ID) {
		fuse_reply_err(req, ENOENT);
		return;
	}

	memset(&stbuf, 0, sizeof(stbuf));
	stbuf.st_ino = ino;
	stbuf.st_mode = S_IFDIR | 0755;
	stbuf.st_nlink = 2;
	fuse_reply_attr(req, &stbuf, 1.0);
}

static void tmt_lookup(fuse_req_t req, fuse_ino_t parent, const char *name)
{
	struct timespec deadline;

	if (parent == FUSE_ROOT_ID && strcmp(name, "release") == 0) {
		pthread_mutex_lock(&lock);
		released = 1;
		pthread_cond_broadcast(&released_cond);
		pthread_mutex_unlock(&lock);
	} else if (parent == FUSE_ROOT_ID && strncmp(name, "wait", 4) == 0) {
		clock_gettime(CLOCK_REALTIME, &deadline);
		deadline.tv_sec += HOLD_SECONDS;

		pthread_mutex_lock(&lock);
		held++;
		printf("blocked: %d\n", held);
		fflush(stdout);
		while (!released) {
			if (pthread_cond_timedwait(&released_cond, &lock,
						   &deadline) == ETIMEDOUT)
				break;
		}
		held--;
		pthread_mutex_unlock(&lock);
	}

	fuse_reply_err(req, ENOENT);
}

static const struct fuse_lowlevel_ops tmt_oper = {
	.init		= tmt_init,
	.lookup		= tmt_lookup,
	.getattr	= tmt_getattr,
};

#ifdef TEST_LOOP_CONFIG_V1
static int tmt_loop(struct fuse_session *se,
		    const struct fuse_cmdline_opts *opts)
{
	struct fuse_loop_config config;

	config.clone_fd = opts->clone_fd;
	config.max_idle_threads = opts->max_idle_threads;
	return fuse_session_loop_mt(se, &config);
}
#else
static int tmt_loop(struct fuse_session *se,
		    const struct fuse_cmdline_opts *opts)
{
	struct fuse_loop_config *config = fuse_loop_cfg_create();
	int ret;

	if (config == NULL)
		return -ENOMEM;

	fuse_loop_cfg_set_clone_fd(config, opts->clone_fd);
	fuse_loop_cfg_set_max_threads(config, opts->max_threads);
	ret = fuse_session_loop_mt(se, config);
	fuse_loop_cfg_destroy(config);
	return ret;
}
#endif

/* The test runner starts it with -f, so it always stays in the foreground. */
int main(int argc, char *argv[])
{
	struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
	struct fuse_session *se;
	struct fuse_cmdline_opts opts;
	int ret = -1;

	if (fuse_parse_cmdline(&args, &opts) != 0)
		return 1;
	if (opts.mountpoint == NULL) {
		printf("usage: %s [options] <mountpoint>\n", argv[0]);
		goto err_out1;
	}

	se = fuse_session_new(&args, &tmt_oper, sizeof(tmt_oper), NULL);
	if (se == NULL)
		goto err_out1;

	if (fuse_set_signal_handlers(se) != 0)
		goto err_out2;

	if (fuse_session_mount(se, opts.mountpoint) != 0)
		goto err_out3;

	ret = tmt_loop(se, &opts);

	fuse_session_unmount(se);
err_out3:
	fuse_remove_signal_handlers(se);
err_out2:
	fuse_session_destroy(se);
err_out1:
	free(opts.mountpoint);
	fuse_opt_free_args(&args);

	return ret ? 1 : 0;
}
