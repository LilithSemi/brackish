// condmix.c - one condition variable waits with an error checking mutex, then with a default mutex
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static pthread_mutex_t checked, plain;
static pthread_cond_t ready;
static int stage;

static void *worker(void *arg)
{
	pthread_mutex_t *lock = arg;
	usleep(20000);
	pthread_mutex_lock(lock);
	stage++;
	pthread_cond_broadcast(&ready);
	pthread_mutex_unlock(lock);
	return 0;
}

static void wait_for(pthread_mutex_t *lock, int want)
{
	pthread_t thread;
	pthread_mutex_lock(lock);
	pthread_create(&thread, 0, worker, lock);
	while (stage < want)
		pthread_cond_wait(&ready, lock);
	pthread_mutex_unlock(lock);
	pthread_join(thread, 0);
}

int main(void)
{
	pthread_mutexattr_t attr;
	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
	pthread_mutex_init(&checked, &attr);
	pthread_mutex_init(&plain, 0);
	pthread_cond_init(&ready, 0);
	wait_for(&checked, 1);
	wait_for(&plain, 2);
	printf("condmix ok, stage %d\n", stage);
	return stage == 2 ? 0 : 2;
}
