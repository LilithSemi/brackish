// hello_dmg.c - hdiutil attaches a disk image under /Volumes, the files read back, writes fail and detach removes it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PIDFILE "/private/tmp/diskimagesd.pid"

static int failed;

// launchd skips the daemon plist when the system tree is not owned by root, as in a Brackish rootfs,
// so "start" runs the daemon here and "stop" ends it
static int startDaemon(void)
{
	pid_t pid = fork();
	if (pid < 0)
		return 1;
	if (pid == 0) {
		setsid();
		// the test user cannot write below /private/var/db
		setenv("DISKIMAGESD_CACHE", "/private/tmp/diskimages", 1);
		int null = open("/dev/null", O_RDWR);
		int log = open("/private/tmp/diskimagesd.log", O_WRONLY | O_CREAT | O_TRUNC, 0644);
		dup2(null, 0);
		dup2(null, 1);
		dup2(log >= 0 ? log : null, 2);
		execl("/usr/libexec/diskimagesd", "diskimagesd", (char *)NULL);
		_exit(127);
	}
	FILE *f = fopen(PIDFILE, "w");
	if (f != NULL) {
		fprintf(f, "%d\n", (int)pid);
		fclose(f);
	}
	for (int i = 0; i < 40; i++) {
		if (system("/usr/bin/hdiutil info > /dev/null 2>&1") == 0)
			return 0;
		usleep(250000);
	}
	fprintf(stderr, "diskimagesd did not come up\n");
	return 1;
}

static int stopDaemon(void)
{
	int pid = 0;
	FILE *f = fopen(PIDFILE, "r");
	if (f != NULL) {
		if (fscanf(f, "%d", &pid) != 1)
			pid = 0;
		fclose(f);
	}
	if (pid > 1)
		kill(pid, SIGTERM);
	unlink(PIDFILE);
	return 0;
}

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
		fprintf(stderr, "usage: hello_dmg start|stop|image\n");
		return 2;
	}
	if (strcmp(argv[1], "start") == 0)
		return startDaemon();
	if (strcmp(argv[1], "stop") == 0)
		return stopDaemon();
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
