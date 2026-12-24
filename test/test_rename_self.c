/*
 * FUSE: Filesystem in Userspace
 *
 * Check that the high-level API answers a RENAME of a name onto itself
 * (issue #1686) instead of waiting forever for its own path lock, and that
 * it does not pass such a rename to the filesystem.
 *
 * Requests go over a socket pair, without a mount.
 *
 * This program can be distributed under the terms of the GNU GPLv2.
 * See the file GPL2.txt.
 */

#define FUSE_USE_VERSION FUSE_MAKE_VERSION(3, 19)

#include <fuse.h>
#include <fuse_lowlevel.h>
#include <fuse_kernel.h>

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

static uint64_t unique;
static int peer_fd;
static int renames;

static int t_getattr(const char *path, struct stat *st,
		     struct fuse_file_info *fi)
{
	(void)fi;
	memset(st, 0, sizeof(*st));
	st->st_mode = strcmp(path, "/") == 0 ? S_IFDIR | 0755 : S_IFREG | 0644;
	st->st_nlink = 1;
	return 0;
}

static int t_rename(const char *from, const char *to, unsigned int flags)
{
	(void)from;
	(void)to;
	(void)flags;
	renames++;
	return 0;
}

static const struct fuse_operations t_ops = {
	.getattr = t_getattr,
	.rename = t_rename,
};

static void hung(int sig)
{
	static const char msg[] = "a rename of \"f\" onto itself got no reply\n";

	(void)sig;
	if (write(STDERR_FILENO, msg, sizeof(msg) - 1) == -1)
		_exit(2);
	_exit(1);
}

/* Return the error of the reply */
static int request(struct fuse_session *se, uint32_t opcode, uint64_t nodeid,
		   const void *body, size_t size)
{
	union {
		struct fuse_in_header h;
		unsigned char b[256];
	} in;
	union {
		struct fuse_out_header h;
		unsigned char b[4096];
	} out;
	struct fuse_buf buf;
	ssize_t res;

	if (size > sizeof(in.b) - sizeof(in.h)) {
		fprintf(stderr, "%s: opcode %u: %zu bytes do not fit\n", __func__,
			opcode, size);
		exit(1);
	}
	memset(&in.h, 0, sizeof(in.h));
	in.h.len = sizeof(in.h) + size;
	in.h.opcode = opcode;
	in.h.unique = ++unique;
	in.h.nodeid = nodeid;
	in.h.uid = getuid();
	in.h.gid = getgid();
	in.h.pid = getpid();
	memcpy(in.b + sizeof(in.h), body, size);
	buf = (struct fuse_buf){ .size = in.h.len, .mem = in.b };
	fuse_session_process_buf(se, &buf);

	res = recv(peer_fd, out.b, sizeof(out.b), MSG_DONTWAIT);
	if (res < (ssize_t)sizeof(out.h) || out.h.len != (uint32_t)res) {
		fprintf(stderr, "opcode %u: the reply is missing or incomplete\n",
			opcode);
		exit(1);
	}
	return out.h.error;
}

/* RENAME of "f" in the root to newname there */
static int rename_f(struct fuse_session *se, const char *newname)
{
	struct fuse_rename_in arg = { .newdir = FUSE_ROOT_ID };
	unsigned char in[sizeof(arg) + 8];
	size_t len = strlen(newname) + 1;

	if (len > sizeof(in) - sizeof(arg) - 2) {
		fprintf(stderr, "%s: \"%s\" is too long\n", __func__, newname);
		exit(1);
	}
	memcpy(in, &arg, sizeof(arg));
	memcpy(in + sizeof(arg), "f", 2);
	memcpy(in + sizeof(arg) + 2, newname, len);
	return request(se, FUSE_RENAME, FUSE_ROOT_ID, in, sizeof(arg) + 2 + len);
}

/* RENAME2 of "f" in the root onto itself */
static int rename2_self(struct fuse_session *se, uint32_t flags)
{
	struct fuse_rename2_in arg = { .newdir = FUSE_ROOT_ID, .flags = flags };
	unsigned char in[sizeof(arg) + sizeof("f\0f")];

	memcpy(in, &arg, sizeof(arg));
	memcpy(in + sizeof(arg), "f\0f", sizeof("f\0f"));
	return request(se, FUSE_RENAME2, FUSE_ROOT_ID, in, sizeof(in));
}

static int check(const char *what, int res, int want)
{
	if (res == want)
		return 0;
	printf("%s: got %d, want %d\n", what, res, want);
	return 1;
}

int main(int argc, char *argv[])
{
	struct fuse_args args = FUSE_ARGS_INIT(1, argv);
	struct fuse_init_in init = {
		.major = FUSE_KERNEL_VERSION,
		.minor = 31,
	};
	struct fuse_session *se;
	char mountpoint[32];
	struct fuse *f;
	int err = 0;
	int sv[2];

	(void)argc;
	/*
	 * Nothing here can offer io-uring, so leave this session out of the
	 * runner's check that io-uring runs got a ring
	 */
	unsetenv("FUSE_INIT_STATUS");

	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == -1) {
		perror("socketpair");
		return 1;
	}
	peer_fd = sv[1];
	f = fuse_new(&args, &t_ops, sizeof(t_ops), NULL);
	if (f == NULL) {
		fprintf(stderr, "fuse_new failed\n");
		return 1;
	}
	snprintf(mountpoint, sizeof(mountpoint), "/dev/fd/%d", sv[0]);
	if (fuse_mount(f, mountpoint) != 0) {
		fprintf(stderr, "fuse_mount(%s) failed\n", mountpoint);
		return 1;
	}
	se = fuse_get_session(f);

	if (request(se, FUSE_INIT, 0, &init, sizeof(init)) != 0 ||
	    request(se, FUSE_LOOKUP, FUSE_ROOT_ID, "f", sizeof("f")) != 0) {
		fprintf(stderr, "INIT or LOOKUP of \"f\" failed\n");
		return 1;
	}

	/* Without a fix, the first rename below never returns */
	signal(SIGALRM, hung);
	alarm(10);
	err |= check("RENAME f f", rename_f(se, "f"), 0);
	err |= check("RENAME2 f f", rename2_self(se, 0), 0);
	err |= check("RENAME2 f f RENAME_NOREPLACE",
		     rename2_self(se, RENAME_NOREPLACE), -EEXIST);
	err |= check("filesystem renames for f onto itself", renames, 0);
	/* another name still goes to the filesystem */
	err |= check("RENAME f g", rename_f(se, "g"), 0);
	err |= check("filesystem renames for f to g", renames, 1);
	alarm(0);

	fuse_destroy(f);
	fuse_opt_free_args(&args);
	close(sv[1]);
	return err;
}
