// hello_restart.c - a blocking read and a signal: an ignored signal and an SA_RESTART handler restart the read,
// a handler without SA_RESTART ends it with EINTR
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int handled;

static void on_signal(int sig)
{
	(void)sig;
	handled++;
}

// Read one byte while a child sends SIGWINCH, then writes the byte.
static ssize_t interrupted_read(int *error)
{
	int fds[2];
	char byte;

	if (pipe(fds) != 0)
		return -2;
	pid_t parent = getpid();
	pid_t child = fork();
	if (child == 0) {
		close(fds[0]);
		usleep(300000);
		kill(parent, SIGWINCH);
		usleep(300000);
		(void)write(fds[1], "x", 1);
		_exit(0);
	}
	close(fds[1]);
	ssize_t count = read(fds[0], &byte, 1);
	*error = errno;
	close(fds[0]);
	waitpid(child, NULL, 0);
	return count;
}

int main(void)
{
	struct sigaction action;
	int error, ok = 1;

	signal(SIGWINCH, SIG_DFL);
	ssize_t count = interrupted_read(&error);
	printf("default action: read %zd (%s)\n", count, count < 0 ? strerror(error) : "ok");
	ok &= count == 1;

	memset(&action, 0, sizeof(action));
	action.sa_handler = on_signal;
	action.sa_flags = SA_RESTART;
	sigaction(SIGWINCH, &action, NULL);
	count = interrupted_read(&error);
	printf("SA_RESTART handler: read %zd (%s) handled %d\n", count, count < 0 ? strerror(error) : "ok", handled);
	ok &= count == 1 && handled == 1;

	action.sa_flags = 0;
	sigaction(SIGWINCH, &action, NULL);
	count = interrupted_read(&error);
	printf("handler without SA_RESTART: read %zd (%s) handled %d\n", count, count < 0 ? strerror(error) : "ok", handled);
	ok &= count == -1 && error == EINTR && handled == 2;

	printf("%s\n", ok ? "restart ok" : "restart FAILED");
	return ok ? 0 : 1;
}
