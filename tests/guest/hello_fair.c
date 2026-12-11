// hello_fair.c - threads that fault on an instruction the host lacks must not delay the system calls of an older thread
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef struct _opaque_pthread_t *pthread_t;
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
int getentropy(void *, unsigned long);
unsigned long long clock_gettime_nsec_np(int);
int printf(const char *, ...);

enum { hot_threads = 16, calls = 20, limit_ms = 500, clock_monotonic_raw = 4 };

static volatile int hot_go, stop;
static volatile unsigned long faults[hot_threads];
static unsigned long long worst, begin, span;
static unsigned long total;

// fjcvtzs w0, d0 faults on a host without the JavaScript conversion instruction
static void *spin(void *arg)
{
	volatile unsigned long *count = &faults[(long)arg];

	while (!stop) {
		__asm__ volatile(".inst 0x1e7e0000" ::: "x0", "cc");
		(*count)++;
	}
	return 0;
}

static unsigned long sum(void)
{
	unsigned long n = 0;

	for (int i = 0; i < hot_threads; i++)
		n += faults[i];
	return n;
}

// The probe thread is older than the hot threads, so the host lists its stops after theirs.
static void *probe(void *arg)
{
	(void)arg;
	hot_go = 1;
	for (int i = 0; i < hot_threads; i++)
		while (faults[i] < 100)
			;
	begin = clock_gettime_nsec_np(clock_monotonic_raw);
	unsigned long first = sum();

	for (int i = 0; i < calls; i++) {
		unsigned char buffer[8];
		unsigned long long start = clock_gettime_nsec_np(clock_monotonic_raw);

		if (getentropy(buffer, sizeof buffer) != 0)
			return (void *)2;
		unsigned long long took = clock_gettime_nsec_np(clock_monotonic_raw) - start;
		if (took > worst)
			worst = took;
	}
	total = sum() - first;
	span = (clock_gettime_nsec_np(clock_monotonic_raw) - begin) / 1000000 + 1;
	return 0;
}

int main(void)
{
	pthread_t watcher, t[hot_threads];
	void *result;

	if (pthread_create(&watcher, 0, probe, 0) != 0)
		return 1;
	while (!hot_go)
		;
	for (long i = 0; i < hot_threads; i++)
		if (pthread_create(&t[i], 0, spin, (void *)i) != 0)
			return 1;
	pthread_join(watcher, &result);
	stop = 1;
	for (int i = 0; i < hot_threads; i++)
		pthread_join(t[i], 0);
	if (result)
		return 2;
	printf("worst system call wait %llu ms (limit %d), %lu emulated stops per second\n", worst / 1000000, limit_ms,
	       total * 1000 / span);
	return worst / 1000000 < limit_ms ? 0 : 3;
}
