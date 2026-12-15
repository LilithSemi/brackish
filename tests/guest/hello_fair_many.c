// hello_fair_many.c - with many threads a busy thread must not take many turns while another thread waits for one
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// usage: hello_fair_many [idle threads [busy threads [calls [pause in us]]]]

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

enum { max_hot = 16, turn_limit = 10, late_divisor = 100 };

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t never = PTHREAD_COND_INITIALIZER;
static int started;
static volatile int stop;
static volatile unsigned long turns[max_hot];

static void *idle_thread(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&lock);
	started++;
	for (;;)
		pthread_cond_wait(&never, &lock);
	return NULL;
}

static void *hot_thread(void *arg)
{
	volatile unsigned long *count = &turns[(long)arg];

	while (!stop) {
		getppid();
		(*count)++;
	}
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_attr_t attr;
	pthread_t thread;
	int idle = argc > 1 ? atoi(argv[1]) : 300;
	int hot = argc > 2 ? atoi(argv[2]) : 2;
	int calls = argc > 3 ? atoi(argv[3]) : 5000;
	int pause = argc > 4 ? atoi(argv[4]) : 1000;
	unsigned long before[max_hot], worst = 0, late = 0, allowed = calls / late_divisor;

	if (hot < 1 || hot > max_hot)
		return 1;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, 64 * 1024);
	for (int i = 0; i < idle; i++)
		if (pthread_create(&thread, &attr, idle_thread, NULL) != 0)
			return 1;
	for (int i = 0; i < 1000; i++) {
		pthread_mutex_lock(&lock);
		int count = started;
		pthread_mutex_unlock(&lock);
		if (count == idle)
			break;
		usleep(10000);
	}
	for (long i = 0; i < hot; i++)
		if (pthread_create(&thread, &attr, hot_thread, (void *)i) != 0)
			return 1;
	for (int i = 0; i < hot; i++)
		while (turns[i] < 100)
			;
	// The pauses let the tracer see many stops that all have a hint, so the next full wait comes late.
	for (int call = 0; call < calls; call++) {
		usleep(pause);
		for (int i = 0; i < hot; i++)
			before[i] = turns[i];
		getppid();
		unsigned long most = 0;
		for (int i = 0; i < hot; i++)
			if (turns[i] - before[i] > most)
				most = turns[i] - before[i];
		if (most > worst)
			worst = most;
		if (most > turn_limit)
			late++;
	}
	stop = 1;
	printf("calls that waited for more than %d turns of a busy thread: %lu of %d (allowed %lu), most %lu\n", turn_limit, late, calls,
	       allowed, worst);
	return late <= allowed ? 0 : 3;
}
