/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2001-2007  Miklos Szeredi <miklos@szeredi.hu>
 *
 * This program can be distributed under the terms of the GNU GPLv2.
 * See the file GPL2.txt.
 */

#ifndef PASSTHROUGH_LL_COMMON_H
#define PASSTHROUGH_LL_COMMON_H

#include <dirent.h>
#include <fuse_lowlevel.h>
#include <pthread.h>
#include <stdbool.h>

struct lo_inode {
	struct lo_inode *next; /* protected by lo->mutex */
	struct lo_inode *prev; /* protected by lo->mutex */
	int fd;
	ino_t ino;
	dev_t dev;
	uint64_t refcount; /* protected by lo->mutex */
};

enum {
	CACHE_NEVER,
	CACHE_NORMAL,
	CACHE_ALWAYS,
};

struct lo_data {
	struct fuse_args args;
	struct fuse_cmdline_opts opts;
	struct fuse_session *se;
	bool signal_handlers_installed;
	pthread_mutex_t mutex;
	int debug;
	int writeback;
	int flock;
	int xattr;
	char *source;
	double timeout;
	int cache;
	int timeout_set;
	struct lo_inode root; /* protected by lo->mutex */
};

static inline struct lo_data *lo_data(fuse_req_t req)
{
	return (struct lo_data *) fuse_req_userdata(req);
}

static inline struct lo_inode *lo_inode(fuse_req_t req, fuse_ino_t ino)
{
	if (ino == FUSE_ROOT_ID)
		return &lo_data(req)->root;
	else
		return (struct lo_inode *) (uintptr_t) ino;
}

static inline int lo_fd(fuse_req_t req, fuse_ino_t ino)
{
	struct lo_data *lo = lo_data(req);
	int fd;

	pthread_mutex_lock(&lo->mutex);
	fd = lo_inode(req, ino)->fd;
	pthread_mutex_unlock(&lo->mutex);
	return fd;
}

struct lo_dirp {
	DIR *dp;
	struct dirent *entry;
	off_t offset;
};

static inline struct lo_dirp *lo_dirp(struct fuse_file_info *fi)
{
	return (struct lo_dirp *) (uintptr_t) fi->fh;
}

extern const struct fuse_lowlevel_ops lo_oper;

void lo_init(void *userdata, struct fuse_conn_info *conn);
void lo_destroy(void *userdata);
void lo_setattr(fuse_req_t req, fuse_ino_t ino, struct stat *attr, int valid,
		struct fuse_file_info *fi);
void lo_forget(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup);
void lo_forget_multi(fuse_req_t req, size_t count,
		     struct fuse_forget_data *forgets);
void lo_readlink(fuse_req_t req, fuse_ino_t ino);
void lo_readdir(fuse_req_t req, fuse_ino_t ino, size_t size, off_t offset,
		struct fuse_file_info *fi);
void lo_readdirplus(fuse_req_t req, fuse_ino_t ino, size_t size, off_t offset,
		    struct fuse_file_info *fi);
void lo_releasedir(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi);
void lo_statfs(fuse_req_t req, fuse_ino_t ino);
void lo_listxattr(fuse_req_t req, fuse_ino_t ino, size_t size);
void lo_removexattr(fuse_req_t req, fuse_ino_t ino, const char *name);
#ifdef HAVE_COPY_FILE_RANGE
void lo_copy_file_range(fuse_req_t req, fuse_ino_t ino_in, off_t off_in,
			struct fuse_file_info *fi_in, fuse_ino_t ino_out,
			off_t off_out, struct fuse_file_info *fi_out,
			size_t len, int flags);
#endif
void lo_lseek(fuse_req_t req, fuse_ino_t ino, off_t off, int whence,
	      struct fuse_file_info *fi);

int lo_lookup_inode(struct lo_data *lo, int fd, struct fuse_entry_param *entry);
void lo_open_flags(struct lo_data *lo, struct fuse_file_info *fi);
void lo_open_dir(fuse_req_t req, int fd, struct fuse_file_info *fi);

int lo_setup(struct lo_data *lo);
int lo_mount(struct lo_data *lo);
int lo_loop(struct lo_data *lo);
void lo_cleanup(struct lo_data *lo);

#endif
