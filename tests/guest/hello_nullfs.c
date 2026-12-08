// hello_nullfs.c - a nullfs mount shows a directory read-only under /Volumes and unmount removes it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#define LOWER "/private/tmp/nullfs-lower"
#define POINT "/Volumes/nulltest"

struct null_mount_conf {
	uint64_t flags;
	char path[sizeof(LOWER)];
};

int main(void)
{
	int failed = 0;
	if (mkdir(LOWER, 0755) != 0 && errno != EEXIST) {
		perror(LOWER);
		return 1;
	}
	int fd = open(LOWER "/hello", O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0 || write(fd, "nullfs", 6) != 6) {
		perror(LOWER "/hello");
		return 1;
	}
	close(fd);

	struct null_mount_conf conf = { 0 };
	strcpy(conf.path, LOWER);
	if (mount("nullfs", POINT, MNT_RDONLY, &conf) != 0) {
		perror("mount");
		return 1;
	}

	char text[16] = { 0 };
	fd = open(POINT "/hello", O_RDONLY);
	if (fd < 0 || read(fd, text, sizeof(text) - 1) != 6 || strcmp(text, "nullfs") != 0) {
		fprintf(stderr, "read through %s failed\n", POINT);
		failed = 1;
	}
	if (fd >= 0)
		close(fd);

	fd = open(POINT "/denied", O_CREAT | O_WRONLY, 0644);
	if (fd >= 0) {
		fprintf(stderr, "created a file in a read-only nullfs\n");
		close(fd);
		failed = 1;
	} else if (errno != EROFS) {
		fprintf(stderr, "create: errno %d, want EROFS\n", errno);
		failed = 1;
	}

	struct statfs fs;
	if (statfs(POINT, &fs) != 0) {
		perror("statfs");
		failed = 1;
	} else if (strcmp(fs.f_mntonname, POINT) != 0) {
		fprintf(stderr, "mounted on %s\n", fs.f_mntonname);
		failed = 1;
	}

	if (unmount(POINT, 0) != 0) {
		perror("unmount");
		return 1;
	}
	if (access(POINT "/hello", F_OK) == 0) {
		fprintf(stderr, "file still visible after unmount\n");
		failed = 1;
	}
	unlink(LOWER "/hello");
	rmdir(LOWER);
	if (!failed)
		puts("PASS");
	return failed;
}
