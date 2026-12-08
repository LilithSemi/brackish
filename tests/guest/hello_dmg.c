// hello_dmg.c - hdiutil attaches a disk image under /Volumes, the files read back, writes fail and detach removes it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failed;

static void check(int ok, const char *what)
{
	if (!ok) {
		fprintf(stderr, "FAIL %s (errno %d)\n", what, errno);
		failed = 1;
	}
}

static int readFile(const char *dir, const char *name, char *out, size_t len)
{
	char path[PATH_MAX];
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	ssize_t n = read(fd, out, len - 1);
	close(fd);
	if (n < 0)
		return -1;
	out[n] = 0;
	return (int)n;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: hello_dmg image\n");
		return 2;
	}
	char cmd[PATH_MAX + 64], line[PATH_MAX + 128], mnt[PATH_MAX] = "";
	snprintf(cmd, sizeof(cmd), "/usr/bin/hdiutil attach '%s' 2>&1", argv[1]);
	FILE *p = popen(cmd, "r");
	if (p == NULL) {
		perror("popen");
		return 1;
	}
	while (fgets(line, sizeof(line), p) != NULL) {
		fputs(line, stdout);
		char *at = strstr(line, "\t/Volumes/");
		if (at != NULL) {
			at[strcspn(at, "\n")] = 0;
			snprintf(mnt, sizeof(mnt), "%s", at + 1);
		}
	}
	check(pclose(p) == 0, "hdiutil attach exit status");
	if (mnt[0] == 0) {
		fprintf(stderr, "FAIL no mount point printed\n");
		return 1;
	}
	printf("mounted at %s\n", mnt);

	char text[128];
	check(readFile(mnt, "hello.txt", text, sizeof(text)) > 0 && strcmp(text, "hello from the image\n") == 0, "hello.txt");
	check(readFile(mnt, "numbers.txt", text, sizeof(text)) > 0 && strncmp(text, "1\n2\n3\n", 6) == 0, "numbers.txt");
	check(readFile(mnt, "sub/nested.txt", text, sizeof(text)) > 0 && strcmp(text, "nested\n") == 0, "sub/nested.txt");
	check(readFile(mnt, "App.app/Contents/Info.plist", text, sizeof(text)) > 0 && strstr(text, "CFBundleName") != NULL,
	    "App.app/Contents/Info.plist");

	// a symlink on APFS, a copy of the file on the HFS+ image
	check(readFile(mnt, "link", text, sizeof(text)) > 0 && strcmp(text, "hello from the image\n") == 0, "link");

	char path[PATH_MAX];

	snprintf(path, sizeof(path), "%s/denied", mnt);
	int fd = open(path, O_CREAT | O_WRONLY, 0644);
	if (fd >= 0)
		close(fd);
	check(fd < 0 && errno == EROFS, "create in the volume fails with EROFS");
	snprintf(path, sizeof(path), "%s/hello.txt", mnt);
	fd = open(path, O_WRONLY);
	if (fd >= 0)
		close(fd);
	check(fd < 0 && errno == EROFS, "write to hello.txt fails with EROFS");

	snprintf(cmd, sizeof(cmd), "/usr/bin/hdiutil detach '%s'", mnt);
	check(system(cmd) == 0, "hdiutil detach exit status");
	snprintf(path, sizeof(path), "%s/hello.txt", mnt);
	check(access(path, F_OK) != 0, "volume gone after detach");
	if (!failed)
		printf("PASS\n");
	return failed;
}
