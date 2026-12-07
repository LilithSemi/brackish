// hello_spawn_session.c - posix_spawn with POSIX_SPAWN_SETSID starts the child in a new session
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "child") == 0) {
		pid_t self = getpid();
		// The child leads its own session and process group.
		return getsid(0) == self && getpgrp() == self ? 0 : 1;
	}

	posix_spawnattr_t attributes;
	posix_spawnattr_init(&attributes);
	posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID);
	char *child_argv[] = { argv[0], "child", NULL };
	pid_t child;
	int error = posix_spawn(&child, argv[0], NULL, &attributes, child_argv, environ);
	posix_spawnattr_destroy(&attributes);
	if (error != 0) {
		printf("posix_spawn: %s\n", strerror(error));
		printf("spawn session FAILED\n");
		return 1;
	}
	int status = 0;
	waitpid(child, &status, 0);
	int child_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
	int parent_ok = getsid(0) != child;
	printf("child new session %d, parent kept session %d\n", child_ok, parent_ok);
	printf("%s\n", child_ok && parent_ok ? "spawn session ok" : "spawn session FAILED");
	return child_ok && parent_ok ? 0 : 1;
}
