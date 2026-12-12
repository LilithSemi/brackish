// hello_busy.c - a busy tracer must still serve dispatch timers and the system calls of an idle thread on time
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef struct _opaque_pthread_t *pthread_t;
typedef void *dispatch_queue_t, *dispatch_semaphore_t, *dispatch_source_t, *dispatch_object_t;
typedef unsigned long long dispatch_time_t;
typedef void (*dispatch_function_t)(void *);
extern const struct dispatch_source_type_s _dispatch_source_type_timer;
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
dispatch_queue_t dispatch_get_global_queue(long, unsigned long);
dispatch_semaphore_t dispatch_semaphore_create(long);
long dispatch_semaphore_signal(dispatch_semaphore_t);
long dispatch_semaphore_wait(dispatch_semaphore_t, dispatch_time_t);
dispatch_time_t dispatch_time(dispatch_time_t, long long);
void dispatch_after_f(dispatch_time_t, dispatch_queue_t, void *, dispatch_function_t);
dispatch_source_t dispatch_source_create(const void *, unsigned long, unsigned long, dispatch_queue_t);
void dispatch_source_set_timer(dispatch_source_t, dispatch_time_t, unsigned long long, unsigned long long);
void dispatch_source_set_event_handler_f(dispatch_source_t, dispatch_function_t);
void dispatch_source_cancel(dispatch_source_t);
void dispatch_resume(dispatch_object_t);
unsigned long long clock_gettime_nsec_np(int);
int printf(const char *, ...);

enum { hot_threads = 12, ticks_wanted = 20, period_ms = 10, after_ms = 50, late_limit_ms = 250, ticks_limit_ms = 1000, clock_monotonic_raw = 4 };

static volatile int stop;
static volatile unsigned long faults[hot_threads];
static dispatch_semaphore_t after_sem, tick_sem;
static unsigned long long after_at, tick_first, tick_last;
static int ticks;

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

static void after(void *ctx)
{
	(void)ctx;
	after_at = clock_gettime_nsec_np(clock_monotonic_raw);
	dispatch_semaphore_signal(after_sem);
}

static void tick(void *ctx)
{
	(void)ctx;
	unsigned long long now = clock_gettime_nsec_np(clock_monotonic_raw);

	if (ticks == 0)
		tick_first = now;
	tick_last = now;
	if (++ticks == ticks_wanted)
		dispatch_semaphore_signal(tick_sem);
}

int main(void)
{
	pthread_t t[hot_threads];
	dispatch_queue_t q = dispatch_get_global_queue(0, 0);

	after_sem = dispatch_semaphore_create(0);
	tick_sem = dispatch_semaphore_create(0);
	for (long i = 0; i < hot_threads; i++)
		if (pthread_create(&t[i], 0, spin, (void *)i) != 0)
			return 1;
	for (int i = 0; i < hot_threads; i++)
		while (faults[i] < 100)
			;

	unsigned long long start = clock_gettime_nsec_np(clock_monotonic_raw);
	dispatch_after_f(dispatch_time(0, after_ms * 1000000ll), q, 0, after);
	long a = dispatch_semaphore_wait(after_sem, dispatch_time(0, 5000000000ll));
	unsigned long long late = a == 0 ? (after_at - start) / 1000000 : 5000;

	dispatch_source_t source = dispatch_source_create(&_dispatch_source_type_timer, 0, 0, q);
	dispatch_source_set_event_handler_f(source, tick);
	dispatch_source_set_timer(source, dispatch_time(0, 0), period_ms * 1000000ull, 0);
	dispatch_resume(source);
	long b = dispatch_semaphore_wait(tick_sem, dispatch_time(0, 10000000000ll));
	dispatch_source_cancel(source);
	unsigned long long span = b == 0 ? (tick_last - tick_first) / 1000000 : 10000;

	stop = 1;
	for (int i = 0; i < hot_threads; i++)
		pthread_join(t[i], 0);
	printf("dispatch_after took %llu ms for %d ms (limit %d), %d timer ticks of %d ms took %llu ms (limit %d)\n", late, after_ms,
	       late_limit_ms, ticks_wanted, period_ms, span, ticks_limit_ms);
	return a == 0 && b == 0 && late < late_limit_ms && span < ticks_limit_ms ? 0 : 2;
}
