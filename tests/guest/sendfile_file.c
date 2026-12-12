// sendfile_file.c - sendfile to a regular file fails with ENOTSOCK, so libuv falls back to read and write
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

int main(void)
{
	char path[] = "/tmp/sendfile_file.XXXXXX";
	int in = mkstemp(path);
	int out = open("/tmp/sendfile_file.out", O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (in < 0 || out < 0 || write(in, "hello", 5) != 5)
		return 2;
	off_t length = 5;
	int result = sendfile(in, out, 0, &length, 0, 0);
	printf("sendfile to a file: result %d, errno %d (want -1, %d)\n", result, errno, ENOTSOCK);
	unlink(path);
	unlink("/tmp/sendfile_file.out");
	return result == -1 && errno == ENOTSOCK ? 0 : 1;
}
