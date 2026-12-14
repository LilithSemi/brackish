// proc_info_speed.c - proc_pidinfo cost while many other processes are alive
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// usage: proc_info_speed [calls [idle]]

#include <libproc.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static double time_baseline(pid_t pid, int calls)
{
	char buffer[256];
	double start = now();
	for (int i = 0; i < calls; i++)
		proc_pidinfo(pid, 9999, 0, buffer, sizeof buffer);
	return (now() - start) / calls * 1e6;
}

static double time_bsdinfo(pid_t pid, pid_t parent, int calls)
{
	struct proc_bsdinfo info;
	double start = now();
	for (int i = 0; i < calls; i++) {
		memset(&info, 0, sizeof info);
		if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) != (int)sizeof info ||
		    (pid_t)info.pbi_pid != pid || (pid_t)info.pbi_ppid != parent) {
			check(0, "bsdinfo values");
			break;
		}
	}
	return (now() - start) / calls * 1e6;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "idle") == 0) {
		sleep(600);
		return 0;
	}
	int calls = argc > 1 ? atoi(argv[1]) : 10000;
	int idle = argc > 2 ? atoi(argv[2]) : 100;
	if (calls < 1 || idle < 1 || idle > 400)
		return 2;

	pid_t sleepers[400];
	for (int i = 0; i < idle; i++) {
		char *child_argv[] = { argv[0], "idle", NULL };
		if (posix_spawn(&sleepers[i], argv[0], NULL, NULL, child_argv, environ) != 0) {
			printf("spawn idle %d FAILED\n", i);
			return 1;
		}
	}
	usleep(500000);

	struct proc_bsdinfo info;
	check(proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &info, sizeof info) == (int)sizeof info &&
	      (pid_t)info.pbi_pid == getpid() && (pid_t)info.pbi_ppid == getppid(), "own bsdinfo");
	check(proc_pidinfo(sleepers[0], PROC_PIDTBSDINFO, 0, &info, sizeof info) == (int)sizeof info &&
	      (pid_t)info.pbi_pid == sleepers[0] && (pid_t)info.pbi_ppid == getpid(), "child bsdinfo");
	check(proc_pidinfo(sleepers[idle - 1], PROC_PIDTBSDINFO, 0, &info, sizeof info) == (int)sizeof info &&
	      (pid_t)info.pbi_ppid == getpid(), "last child bsdinfo");
	check(proc_pidinfo(2000000, PROC_PIDTBSDINFO, 0, &info, sizeof info) <= 0, "missing pid");
	struct proc_bsdshortinfo shortinfo;
	check(proc_pidinfo(sleepers[0], PROC_PIDT_SHORTBSDINFO, 0, &shortinfo, sizeof shortinfo) == (int)sizeof shortinfo &&
	      (pid_t)shortinfo.pbsi_pid == sleepers[0] && (pid_t)shortinfo.pbsi_ppid == getpid(), "child short bsdinfo");
	char path[1024];
	check(proc_pidpath(sleepers[0], path, sizeof path) > 0 && strstr(path, "proc_info_speed") != NULL, "child path");

	double own = time_bsdinfo(getpid(), getppid(), calls);
	double child = time_bsdinfo(sleepers[0], getpid(), calls);
	double base = time_baseline(getpid(), calls);

	for (int i = 0; i < idle; i++) {
		kill(sleepers[i], SIGKILL);
		waitpid(sleepers[i], NULL, 0);
	}
	printf("calls %d idle %d: own %.0f us each, child %.0f us each, rejected flavor %.0f us each, failures %d\n", calls, idle, own, child, base,
	       failures);
	return failures == 0 ? 0 : 1;
}
