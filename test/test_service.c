/*
 * FUSE: Filesystem in Userspace
 *
 * This program can be distributed under the terms of the GNU GPLv2.
 * See the file GPL2.txt.
 *
 * A fuse service server for the service mount tests. Each mode takes one
 * step against fuservicemount3 and prints the name of the errno that came
 * back, 0 for success.
 *
 *   test_service socket-path <subtype>
 *   test_service open <path>
 *   test_service open-bdev <path>
 *   test_service open-bdev-size <path>
 *   test_service open-after-mount <path>
 *   test_service mount dir|file
 *   test_service mount-elsewhere <mountpoint>
 *   test_service mount-bind <mountpoint>
 *   test_service mount-long-options <mountpoint>
 *   test_service mount-options-fsopen <mountpoint> <options>
 *   test_service caps
 *   test_service exit-early
 *   test_service bye <code>
 */

#define FUSE_USE_VERSION FUSE_MAKE_VERSION(3, 19)

/* strerrorname_np() */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "fuse_config.h"
#include <fuse_lowlevel.h>
#include <fuse_service.h>
#include "fuse_service_priv.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <systemd/sd-daemon.h>

static const struct fuse_lowlevel_ops test_service_oper = { };

/* @return "EPERM" and so on, "0" for no error */
static const char *errno_name(int error)
{
	const char *name;

	if (!error)
		return "0";

	name = strerrorname_np(error);
	return name ? name : "unknown errno";
}

/* The first non-option argument is the mount source, not the mountpoint */
static int skip_source(void *data, const char *arg, int key,
		       struct fuse_args *outargs)
{
	bool *source_seen = data;

	(void)arg;
	(void)outargs;

	if (key == FUSE_OPT_KEY_NONOPT && !*source_seen) {
		*source_seen = true;
		return 0;
	}
	return 1;
}

/*
 * Mount through the helper. On success *sep is the mounted session, which
 * keeps /dev/fuse open until it is destroyed.
 *
 * @param fmt         mount point type the helper has to find
 * @param mountpoint  sent in place of the one on the command line, or NULL
 * @return 0 when the result was printed, -1 otherwise
 */
static int mount_printed(struct fuse_service *service, const char *argv0,
			 mode_t fmt, const char *mountpoint,
			 struct fuse_session **sep)
{
	struct fuse_args args = FUSE_ARGS_INIT(0, NULL);
	struct fuse_cmdline_opts opts = { };
	struct fuse_session *se;
	bool source_seen = false;
	int printed = -1;
	int ret;

	*sep = NULL;

	if (fuse_opt_add_arg(&args, argv0) ||
	    fuse_service_append_args(service, &args) ||
	    fuse_opt_parse(&args, &source_seen, NULL, skip_source) ||
	    fuse_service_parse_cmdline_opts(&args, &opts))
		goto out;

	if (mountpoint) {
		free(opts.mountpoint);
		opts.mountpoint = strdup(mountpoint);
		if (!opts.mountpoint)
			goto out;
	}

	se = fuse_session_new(&args, &test_service_oper,
			      sizeof(test_service_oper), NULL);
	if (!se)
		goto out;

	ret = fuse_service_session_mount(service, se, fmt, &opts);
	if (ret)
		fuse_session_destroy(se);
	else
		*sep = se;

	printf("mount result: %s\n", errno_name(-ret));
	printed = 0;
out:
	free(opts.mountpoint);
	fuse_opt_free_args(&args);
	return printed;
}

/* @return 0 when the result was printed, negative errno otherwise */
static int request_printed(const struct fuse_service *service,
			   const char *path, bool blockdev,
			   unsigned int block_size)
{
	int fd;
	int ret;

	if (blockdev)
		ret = fuse_service_request_blockdev(service, path, O_RDONLY,
						    0, 0, block_size);
	else
		ret = fuse_service_request_file(service, path, O_RDONLY, 0, 0);
	if (ret)
		return ret;

	/* A refusal by the helper is a success return, with -errno in fd */
	ret = fuse_service_receive_file(service, path, &fd);
	if (ret)
		return ret;

	if (fd >= 0) {
		close(fd);
		printf("request result: 0\n");
	} else {
		printf("request result: %s\n", errno_name(-fd));
	}
	fflush(stdout);
	return 0;
}

/*
 * Get fuservicemount3's answer to one command, sent over the service socket.
 *
 * @return errno in the reply, 0 for success, -1 without a valid reply
 */
static int request_fuservicemount(const void *cmd, size_t cmdsz)
{
	struct fuse_service_simple_reply reply = { };
	ssize_t size;

	size = send(SD_LISTEN_FDS_START, cmd, cmdsz, MSG_NOSIGNAL);
	if (size < 0)
		return -1;

	size = recv(SD_LISTEN_FDS_START, &reply, sizeof(reply), 0);
	if (size != sizeof(reply) ||
	    ntohl(reply.p.magic) != FUSE_SERVICE_SIMPLE_REPLY)
		return -1;

	return ntohl(reply.error);
}

/*
 * Send the helper a command that carries a string, such as the mount source.
 *
 * @return errno in the helper's reply, -1 without a valid reply
 */
static int request_fuservicemount_str(uint32_t magic, const char *value)
{
	const size_t cmdsz = sizeof_fuse_service_string_command(strlen(value));
	struct fuse_service_string_command *cmd;
	int error;

	cmd = calloc(1, cmdsz);
	if (!cmd)
		return -1;

	cmd->p.magic = htonl(magic);
	strcpy(cmd->value, value);
	error = request_fuservicemount(cmd, cmdsz);
	free(cmd);
	return error;
}

/*
 * Send the fsopen command without flags, so the helper mounts through
 * fsopen/fsconfig instead of mount().
 *
 * @return errno in the helper's reply, -1 without a valid reply
 */
static int request_fuservicemount_fsopen(void)
{
	struct fuse_service_fsopen_command cmd = {
		.p.magic = htonl(FUSE_SERVICE_FSOPEN_CMD),
	};
	int error;

	error = request_fuservicemount(&cmd, sizeof(cmd));
	return error;
}

/*
 * Ask the helper to mount / on @mountpoint with flags or options that libfuse
 * never sends, so the commands are written to the socket directly. Without an
 * fsopen command the helper uses mount().
 *
 * @param mntopts  mount options, or NULL
 * @return 0 when the result was printed, -1 otherwise
 */
static int request_fuservicemount_mount(const char *mountpoint,
					uint32_t ms_flags, const char *mntopts)
{
	const size_t mntpt_size =
		sizeof_fuse_service_mountpoint_command(strlen(mountpoint));
	struct fuse_service_mountpoint_command *mntpt;
	struct fuse_service_mount_command mount_cmd = {
		.p.magic = htonl(FUSE_SERVICE_MOUNT_CMD),
		.ms_flags = htonl(ms_flags),
	};
	int printed = -1;
	int error;

	mntpt = calloc(1, mntpt_size);
	if (!mntpt)
		goto out;

	error = request_fuservicemount_str(FUSE_SERVICE_SOURCE_CMD, "/");
	if (error)
		goto out;

	if (mntopts) {
		error = request_fuservicemount_str(FUSE_SERVICE_MNTOPTS_CMD,
						   mntopts);
		if (error > 0)
			goto out_print;
		if (error)
			goto out;
	}

	mntpt->p.magic = htonl(FUSE_SERVICE_MNTPT_CMD);
	mntpt->expected_fmt = htons(S_IFDIR);
	strcpy(mntpt->value, mountpoint);
	error = request_fuservicemount(mntpt, mntpt_size);
	if (error)
		goto out;

	error = request_fuservicemount(&mount_cmd, sizeof(mount_cmd));
	if (error < 0)
		goto out;

out_print:
	printf("mount result: %s\n", errno_name(error));
	printed = 0;
out:
	free(mntpt);
	return printed;
}

/*
 * Ask the helper to mount / on @mountpoint through fsopen, with the source
 * and the mount options sent before the fsopen command. The commands are
 * written to the socket directly, in an order libfuse never sends.
 *
 * @param mntopts  mount options, or NULL
 * @return 0 when the result was printed, -1 otherwise
 */
static int request_fuservicemount_fsopen_mount(const char *mountpoint,
					       const char *mntopts)
{
	const size_t mntpt_size =
		sizeof_fuse_service_mountpoint_command(strlen(mountpoint));
	struct fuse_service_mountpoint_command *mntpt;
	struct fuse_service_mount_command mount_cmd = {
		.p.magic = htonl(FUSE_SERVICE_MOUNT_CMD),
		.ms_flags = htonl(0),
	};
	int printed = -1;
	int error;

	mntpt = calloc(1, mntpt_size);
	if (!mntpt)
		goto out;

	error = request_fuservicemount_str(FUSE_SERVICE_SOURCE_CMD, "/");
	if (error)
		goto out;

	if (mntopts) {
		error = request_fuservicemount_str(FUSE_SERVICE_MNTOPTS_CMD,
						   mntopts);
		if (error > 0)
			goto out_print;
		if (error)
			goto out;
	}

	error = request_fuservicemount_fsopen();
	if (error)
		goto out;

	mntpt->p.magic = htonl(FUSE_SERVICE_MNTPT_CMD);
	mntpt->expected_fmt = htons(S_IFDIR);
	strcpy(mntpt->value, mountpoint);
	error = request_fuservicemount(mntpt, mntpt_size);
	if (error)
		goto out;

	error = request_fuservicemount(&mount_cmd, sizeof(mount_cmd));
	if (error < 0)
		goto out;

out_print:
	printf("mount result: %s\n", errno_name(error));
	printed = 0;
out:
	free(mntpt);
	return printed;
}

/*
 * Ask the helper for a bind mount of /, which it has to refuse.
 *
 * @return 0 when the result was printed, -1 otherwise
 */
static int try_bind_mount(const char *mountpoint)
{
	return request_fuservicemount_mount(mountpoint, MS_BIND, NULL);
}

/*
 * Mount with options that exceed a page once the helper has appended its own.
 * The kernel reads one page: it still sees the helper's fd and rootmode, but
 * not its user_id and group_id. With fd cut off as well, the kernel itself
 * would refuse the mount and hide a missing check in the helper.
 *
 * @return 0 when the result was printed, -1 otherwise
 */
static int try_long_options_mount(const char *mountpoint)
{
	static const char owner[] = "user_id=0,group_id=0";
	static const char helper_part[] = ",fd=6,rootmode=40000";
	const size_t optlen = sysconf(_SC_PAGESIZE) - sizeof(helper_part);
	char *mntopts;
	int ret;

	mntopts = calloc(1, optlen + 1);
	if (!mntopts)
		return -1;

	/* The kernel skips empty options */
	memset(mntopts, ',', optlen);
	memcpy(mntopts, owner, strlen(owner));

	ret = request_fuservicemount_mount(mountpoint, 0, mntopts);
	free(mntopts);
	return ret;
}

/* @return S_IFDIR or S_IFREG, 0 for an unknown name */
static mode_t mount_format(const char *name)
{
	if (!strcmp(name, "dir"))
		return S_IFDIR;
	if (!strcmp(name, "file"))
		return S_IFREG;
	return 0;
}

int main(int argc, char *argv[])
{
	struct fuse_service *service = NULL;
	struct fuse_session *se = NULL;
	const char *mode;
	const char *arg;
	int ret = 1;

	if (argc < 2 || argc > 4) {
		fprintf(stderr, "usage: %s socket-path <subtype>\n", argv[0]);
		fprintf(stderr, "       %s open|open-bdev|open-after-mount <path>\n",
			argv[0]);
		fprintf(stderr, "       %s open-bdev-size <path>\n", argv[0]);
		fprintf(stderr, "       %s mount dir|file\n", argv[0]);
		fprintf(stderr, "       %s mount-elsewhere|mount-bind <mountpoint>\n",
			argv[0]);
		fprintf(stderr, "       %s mount-long-options <mountpoint>\n",
			argv[0]);
		fprintf(stderr, "       %s mount-options <mountpoint> <options>\n",
			argv[0]);
		fprintf(stderr, "       %s mount-options-fsopen <mountpoint> <options>\n",
			argv[0]);
		fprintf(stderr, "       %s caps|exit-early\n", argv[0]);
		fprintf(stderr, "       %s bye <code>\n", argv[0]);
		return 1;
	}
	mode = argv[1];
	/* argv[argc] is NULL */
	arg = argv[2];

	if (!strcmp(mode, "socket-path") && arg) {
		printf("%s/%s\n", FUSE_SERVICE_SOCKET_DIR, arg);
		return 0;
	}

	if (fuse_service_accept(&service) || !fuse_service_accepted(service)) {
		fprintf(stderr, "%s: not started as a fuse service\n", argv[0]);
		return 1;
	}

	if (!strcmp(mode, "exit-early")) {
		/* No goodbye, the helper only sees the connection close */
		fuse_service_destroy(&service);
		return 0;
	}

	if (!strcmp(mode, "caps")) {
		printf("caps result: allow_other=%d fuseblk=%d\n",
		       fuse_service_can_allow_other(service),
		       fuse_service_can_fuseblk(service));
	} else if (!strcmp(mode, "mount") && arg && mount_format(arg)) {
		if (mount_printed(service, argv[0], mount_format(arg), NULL,
				  &se))
			goto out;
	} else if (!strcmp(mode, "mount-elsewhere") && arg) {
		if (mount_printed(service, argv[0], S_IFDIR, arg, &se))
			goto out;
	} else if (!strcmp(mode, "mount-bind") && arg) {
		if (try_bind_mount(arg))
			goto out;
	} else if (!strcmp(mode, "mount-options") && argc == 4) {
		if (request_fuservicemount_mount(arg, 0, argv[3]))
			goto out;
	} else if (!strcmp(mode, "mount-options-fsopen") && argc == 4) {
		if (request_fuservicemount_fsopen_mount(arg, argv[3]))
			goto out;
	} else if (!strcmp(mode, "mount-long-options") && arg) {
		if (try_long_options_mount(arg))
			goto out;
	} else if (!strcmp(mode, "open-after-mount") && arg) {
		if (mount_printed(service, argv[0], S_IFDIR, NULL, &se) || !se)
			goto out;
		if (request_printed(service, arg, false, 0))
			goto out;
	} else if ((!strcmp(mode, "open") || !strcmp(mode, "open-bdev")) &&
		   arg) {
		if (request_printed(service, arg, !strcmp(mode, "open-bdev"), 0))
			goto out;
	} else if (!strcmp(mode, "open-bdev-size") && arg) {
		if (request_printed(service, arg, true, 4096))
			goto out;
	} else if (!strcmp(mode, "bye") && arg) {
		/* Without a mount, goodbye status 0 must not report success */
		char *end = NULL;
		long code = strtol(arg, &end, 10);

		if (end == arg || *end || code < 0 || code > 255) {
			fprintf(stderr, "%s: invalid bye code '%s'\n",
				argv[0], arg);
			goto out;
		}
		ret = (int)code;
		goto out;
	} else {
		fprintf(stderr, "%s: unknown case %s\n", argv[0], mode);
		goto out;
	}

	ret = 0;
out:
	fuse_service_send_goodbye(service, ret);
	fuse_service_destroy(&service);
	/* Closes /dev/fuse; the test script unmounts */
	if (se)
		fuse_session_destroy(se);
	return ret;
}
