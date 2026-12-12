// threads that register descriptors on one kqueue at the same time: every registration must succeed and stay in place
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <unistd.h>

#define THREADS 16
#define MAX_THREADS 64
#define PER_THREAD 6
#define ROUNDS 30

static int kq;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
static int arrived, threads = THREADS;
static volatile int failures;

static void *worker(void *arg)
{
	int fds[PER_THREAD][2];
	int made = 0;

	(void)arg;
	while (made < PER_THREAD && pipe(fds[made]) == 0)
		made++;
	if (made < PER_THREAD)
		__sync_fetch_and_add(&failures, 1);
	pthread_mutex_lock(&lock);
	if (++arrived == threads)
		pthread_cond_broadcast(&ready);
	while (arrived < threads)
		pthread_cond_wait(&ready, &lock);
	pthread_mutex_unlock(&lock);
	for (int i = 0; i < made; i++) {
		struct kevent change;
		EV_SET(&change, fds[i][0], EVFILT_READ, EV_ADD, 0, 0, NULL);
		if (kevent(kq, &change, 1, NULL, 0, NULL) < 0)
			__sync_fetch_and_add(&failures, 1);
	}
	for (int i = 0; i < made; i++) {
		struct kevent change;
		EV_SET(&change, fds[i][0], EVFILT_READ, EV_DELETE, 0, 0, NULL);
		if (kevent(kq, &change, 1, NULL, 0, NULL) < 0)
			__sync_fetch_and_add(&failures, 1);
		close(fds[i][0]);
		close(fds[i][1]);
	}
	return NULL;
}

// A new process has empty tables, so each round starts with little spare room.
static int round_run(void)
{
	pthread_t ids[MAX_THREADS];

	kq = kqueue();
	if (kq < 0)
		return 1;
	for (int i = 0; i < threads; i++)
		if (pthread_create(&ids[i], NULL, worker, NULL))
			return 1;
	for (int i = 0; i < threads; i++)
		pthread_join(ids[i], NULL);
	return failures != 0;
}

int main(int argc, char **argv)
{
	int bad = 0;
	int rounds = argc > 1 ? atoi(argv[1]) : ROUNDS;

	if (argc > 2 && atoi(argv[2]) > 0 && atoi(argv[2]) <= MAX_THREADS)
		threads = atoi(argv[2]);

	for (int i = 0; i < rounds; i++) {
		pid_t child = fork();
		if (child < 0)
			return perror("fork"), 1;
		if (child == 0)
			_exit(round_run());
		int status;
		waitpid(child, &status, 0);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			bad++;
	}
	printf("kevent_threads: %d bad rounds\n", bad);
	return bad != 0;
}
