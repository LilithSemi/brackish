// hello_exec_args.c - exec and posix_spawn with an argument list near ARG_MAX, like find -exec {} +
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int check(int pid, const char *what) {
	int status = 0;
	if (pid <= 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "%s failed: pid %d status 0x%x\n", what, pid, status);
		return 1;
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc > 1) return strcmp(argv[1], "child") == 0 && strcmp(argv[argc - 1], "end") == 0 ? 0 : 3;
	long limit = sysconf(_SC_ARG_MAX);
	long budget = limit - 4096;
	for (char **env = environ; *env; env++) budget -= (long)strlen(*env) + 1 + (long)sizeof(char *);
	// Each argument costs its string and its pointer, the same count GNU find uses.
	long count = budget / (8 + (long)sizeof(char *));
	char **args = calloc((size_t)count + 1, sizeof(char *));
	char *strings = malloc((size_t)count * 8);
	if (!args || !strings || count < 1000) return 2;
	args[0] = argv[0];
	args[1] = "child";
	for (long i = 2; i < count - 1; i++) {
		args[i] = strings + i * 8;
		snprintf(args[i], 8, "a%06ld", i);
	}
	args[count - 1] = "end";
	int pid = fork();
	if (pid == 0) {
		execv(argv[0], args);
		_exit(127);
	}
	if (check(pid, "fork and exec")) return 1;
	if (posix_spawn(&pid, argv[0], NULL, NULL, args, environ) != 0) pid = -1;
	if (check(pid, "posix_spawn")) return 1;
	printf("exec with %ld arguments (ARG_MAX %ld) ok\n", count, limit);
	return 0;
}
