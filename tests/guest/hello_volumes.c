// hello_volumes.c - volumes accept writes, honour read-only and show up as their own mount
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

static int write_and_read(const char *dir)
{
	char path[1024];
	snprintf(path, sizeof(path), "%s/guest-file", dir);
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0) {
		fprintf(stderr, "%s: create: %s\n", path, strerror(errno));
		return 1;
	}
	if (write(fd, "volume", 6) != 6) {
		fprintf(stderr, "%s: write: %s\n", path, strerror(errno));
		close(fd);
		return 1;
	}
	close(fd);
	char text[16] = { 0 };
	fd = open(path, O_RDONLY);
	if (fd < 0 || read(fd, text, sizeof(text) - 1) != 6 || strcmp(text, "volume") != 0) {
		fprintf(stderr, "%s: read back failed\n", path);
		return 1;
	}
	close(fd);
	return 0;
}

static int check_mount(const char *dir)
{
	struct statfs fs;
	if (statfs(dir, &fs) != 0) {
		perror(dir);
		return 1;
	}
	if (strcmp(fs.f_mntonname, dir) != 0) {
		fprintf(stderr, "%s: mounted on %s\n", dir, fs.f_mntonname);
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 4) {
		fprintf(stderr, "usage: hello_volumes <rw dir> <ro dir> <named dir>\n");
		return 2;
	}
	int failed = 0;
	for (int index = 1; index < 4; index++)
		failed |= check_mount(argv[index]);
	failed |= write_and_read(argv[1]);
	failed |= write_and_read(argv[3]);
	char path[1024];
	snprintf(path, sizeof(path), "%s/denied", argv[2]);
	int fd = open(path, O_CREAT | O_WRONLY, 0644);
	if (fd >= 0) {
		fprintf(stderr, "%s: created in a read-only volume\n", path);
		close(fd);
		failed = 1;
	} else if (errno != EROFS) {
		fprintf(stderr, "%s: errno %d, want EROFS\n", path, errno);
		failed = 1;
	}
	if (!failed)
		puts("PASS");
	return failed;
}
