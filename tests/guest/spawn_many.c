// spawn_many.c - time many short process and thread exits, optionally beside idle processes
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// usage: spawn_many [count [idle [ports]]]
// Each idle process holds that many ports with a dead name request.

#include <mach/mach.h>
#include <mach/notify.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void *thread_body(void *arg)
{
	return arg;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "idle") == 0) {
		int held = argc > 2 ? atoi(argv[2]) : 0;
		mach_port_t notify;
		mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &notify);
		for (int i = 0; i < held; i++) {
			mach_port_t port, previous;
			mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
			mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
			mach_port_request_notification(mach_task_self(), port, MACH_NOTIFY_DEAD_NAME, 0, notify,
			                               MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);
		}
		sleep(600);
		return 0;
	}
	int count = argc > 1 ? atoi(argv[1]) : 200;
	int idle = argc > 2 ? atoi(argv[2]) : 0;
	char ports[16] = "0";
	if (argc > 3) snprintf(ports, sizeof ports, "%d", atoi(argv[3]));
	if (count < 1 || idle < 0 || idle > 400)
		return 2;

	pid_t sleepers[400];
	for (int i = 0; i < idle; i++) {
		char *child_argv[] = { argv[0], "idle", ports, NULL };
		if (posix_spawn(&sleepers[i], argv[0], NULL, NULL, child_argv, environ) != 0) {
			printf("spawn idle %d FAILED\n", i);
			return 1;
		}
	}
	// Let the idle processes start before the timed part.
	usleep(500000);

	int failures = 0;
	double start = now();
	for (int i = 0; i < count; i++) {
		pid_t child;
		char *child_argv[] = { "/usr/bin/true", NULL };
		int status = 0;
		if (posix_spawn(&child, "/usr/bin/true", NULL, NULL, child_argv, environ) != 0 ||
		    waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
			failures++;
	}
	double spawn_time = now() - start;

	start = now();
	for (int i = 0; i < count; i++) {
		pthread_t thread;
		if (pthread_create(&thread, NULL, thread_body, NULL) != 0 || pthread_join(thread, NULL) != 0)
			failures++;
	}
	double thread_time = now() - start;

	for (int i = 0; i < idle; i++) {
		kill(sleepers[i], SIGKILL);
		waitpid(sleepers[i], NULL, 0);
	}
	printf("count %d idle %d: spawn %.3f s (%.0f us each), threads %.3f s (%.0f us each), failures %d\n", count, idle,
	       spawn_time, spawn_time / count * 1e6, thread_time, thread_time / count * 1e6, failures);
	return failures == 0 ? 0 : 1;
}
