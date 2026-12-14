// msgstall.c - mach_msg cost while a sender waits on a full queue and many tasks hold watched ports
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// usage: msgstall [calls [idle [ports]]]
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

union buf {
	mach_msg_header_t h;
	uint8_t raw[512];
};

static mach_port_t newport(void)
{
	mach_port_t p = MACH_PORT_NULL;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
	return p;
}

static mach_msg_return_t send_to(mach_port_t port, int id)
{
	mach_msg_header_t h = { 0 };

	h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	h.msgh_size = sizeof h;
	h.msgh_remote_port = port;
	h.msgh_id = id;
	return mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

static mach_msg_return_t receive_from(mach_port_t port, union buf *b, int timeout)
{
	memset(b, 0, sizeof *b);
	return mach_msg(&b->h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof *b, port, timeout, MACH_PORT_NULL);
}

static mach_port_t full_queue;

static void *blocked_sender(void *arg)
{
	*(mach_msg_return_t *)arg = send_to(full_queue, 99);
	return NULL;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "idle") == 0) {
		int held = argc > 2 ? atoi(argv[2]) : 0;
		mach_port_t notify = newport();
		for (int i = 0; i < held; i++) {
			mach_port_t port = newport(), previous;
			mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
			mach_port_request_notification(mach_task_self(), port, MACH_NOTIFY_DEAD_NAME, 0, notify,
			                               MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);
		}
		sleep(600);
		return 0;
	}
	int calls = argc > 1 ? atoi(argv[1]) : 2000;
	int idle = argc > 2 ? atoi(argv[2]) : 0;
	int held = argc > 3 ? atoi(argv[3]) : 0;
	if (calls < 1 || idle < 0 || idle > 400)
		return 2;

	pid_t sleepers[400];
	char ports[16];
	snprintf(ports, sizeof ports, "%d", held);
	for (int i = 0; i < idle; i++) {
		char *child_argv[] = { argv[0], "idle", ports, NULL };
		if (posix_spawn(&sleepers[i], argv[0], NULL, NULL, child_argv, environ) != 0) {
			printf("spawn idle %d FAILED\n", i);
			return 1;
		}
	}
	usleep(500000);

	union buf b;
	mach_port_t idle_port = newport();
	full_queue = newport();
	mach_port_limits_t limits = { .mpl_qlimit = 2 };
	mach_port_set_attributes(mach_task_self(), full_queue, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&limits,
	                         MACH_PORT_LIMITS_INFO_COUNT);
	mach_port_insert_right(mach_task_self(), full_queue, full_queue, MACH_MSG_TYPE_MAKE_SEND);
	check(send_to(full_queue, 1) == MACH_MSG_SUCCESS, "first send");
	check(send_to(full_queue, 2) == MACH_MSG_SUCCESS, "second send");

	// The third send waits until a receive makes room.
	pthread_t thread;
	mach_msg_return_t blocked_result = -1;
	pthread_create(&thread, NULL, blocked_sender, &blocked_result);
	usleep(200000);

	double start = now();
	for (int i = 0; i < calls; i++)
		check(receive_from(idle_port, &b, 0) == MACH_RCV_TIMED_OUT, "empty receive times out");
	double elapsed = now() - start;

	check(receive_from(full_queue, &b, 1000) == MACH_MSG_SUCCESS && b.h.msgh_id == 1, "first message");
	pthread_join(thread, NULL);
	check(blocked_result == MACH_MSG_SUCCESS, "waiting sender finishes");
	check(receive_from(full_queue, &b, 1000) == MACH_MSG_SUCCESS && b.h.msgh_id == 2, "second message");
	check(receive_from(full_queue, &b, 1000) == MACH_MSG_SUCCESS && b.h.msgh_id == 99, "third message");

	// The notifications still arrive with many watchers around.
	mach_port_t dead = newport(), notify = newport(), previous;
	mach_port_t room = newport();
	limits.mpl_qlimit = 1;
	mach_port_set_attributes(mach_task_self(), room, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&limits,
	                         MACH_PORT_LIMITS_INFO_COUNT);
	mach_port_insert_right(mach_task_self(), room, room, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_request_notification(mach_task_self(), room, MACH_NOTIFY_SEND_POSSIBLE, 0, notify,
	                               MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);
	check(send_to(room, 1) == MACH_MSG_SUCCESS, "send to the empty queue");
	mach_msg_header_t h = { 0 };
	h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	h.msgh_size = sizeof h;
	h.msgh_remote_port = room;
	check(mach_msg(&h, MACH_SEND_MSG | MACH_SEND_TIMEOUT | MACH_SEND_NOTIFY, sizeof h, 0, MACH_PORT_NULL, 0,
	               MACH_PORT_NULL) == MACH_SEND_TIMED_OUT,
	      "send to the full queue times out");
	check(receive_from(room, &b, 1000) == MACH_MSG_SUCCESS, "make room");
	check(receive_from(notify, &b, 2000) == MACH_MSG_SUCCESS && b.h.msgh_id == MACH_NOTIFY_SEND_POSSIBLE,
	      "send possible notice arrives");
	mach_port_insert_right(mach_task_self(), dead, dead, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_request_notification(mach_task_self(), dead, MACH_NOTIFY_DEAD_NAME, 0, notify,
	                               MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);
	mach_port_mod_refs(mach_task_self(), dead, MACH_PORT_RIGHT_RECEIVE, -1);
	check(receive_from(notify, &b, 2000) == MACH_MSG_SUCCESS && b.h.msgh_id == MACH_NOTIFY_DEAD_NAME,
	      "dead name notice arrives");
	mach_port_t watched = newport();
	mach_port_insert_right(mach_task_self(), watched, watched, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_request_notification(mach_task_self(), watched, MACH_NOTIFY_NO_SENDERS, 0, notify,
	                               MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);
	mach_port_mod_refs(mach_task_self(), watched, MACH_PORT_RIGHT_SEND, -1);
	check(receive_from(notify, &b, 2000) == MACH_MSG_SUCCESS && b.h.msgh_id == MACH_NOTIFY_NO_SENDERS,
	      "no senders notice arrives");

	// A notice that finds the notify queue full goes out when a receive makes room.
	mach_port_t crowded = newport(), doomed = newport();
	int filled = 0;
	for (; filled < 65534; filled++) {
		mach_msg_header_t once = { 0 };
		once.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND_ONCE, 0);
		once.msgh_size = sizeof once;
		once.msgh_remote_port = crowded;
		once.msgh_id = 7;
		if (mach_msg(&once, MACH_SEND_MSG, sizeof once, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) !=
		    MACH_MSG_SUCCESS)
			break;
	}
	check(filled == 65534, "fill the notify queue");
	mach_port_insert_right(mach_task_self(), doomed, doomed, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_request_notification(mach_task_self(), doomed, MACH_NOTIFY_DEAD_NAME, 0, crowded,
	                               MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);
	mach_port_mod_refs(mach_task_self(), doomed, MACH_PORT_RIGHT_RECEIVE, -1);
	check(receive_from(crowded, &b, 1000) == MACH_MSG_SUCCESS && b.h.msgh_id == 7, "oldest filler message");
	mach_port_status_t status;
	mach_msg_type_number_t status_count = MACH_PORT_RECEIVE_STATUS_COUNT;
	check(mach_port_get_attributes(mach_task_self(), crowded, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&status,
	                               &status_count) == KERN_SUCCESS && status.mps_msgcount == 65534,
	      "waiting dead name notice joins the full queue");

	for (int i = 0; i < idle; i++) {
		kill(sleepers[i], SIGKILL);
		waitpid(sleepers[i], NULL, 0);
	}
	printf("calls %d idle %d ports %d: %.3f s (%.0f us each), failures %d\n", calls, idle, held, elapsed,
	       elapsed / calls * 1e6, failures);
	return failures == 0 ? 0 : 1;
}
