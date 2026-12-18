// threads that set one-shot EVFILT_TIMER changes with kevent64 and no event list, under signals and Mach traffic:
// every change must return 0, also when x8 holds the number of the descriptor notification call
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <unistd.h>

#ifdef __aarch64__

#define THREADS 8
#define ROUNDS 4000
#define NOTIFY_NUMBER 8193

static volatile int failures;
static volatile long progress;
static volatile int done;
static volatile int handled;
static volatile int finished;

struct result {
	long value;
	long failed;
};

// A Darwin trap with x8 set by the caller. XNU ignores x8, so the result must not depend on it.
static struct result trap(long number, long a0, long a1, long a2, long a3, long a4, long a5, long a6, long x8)
{
	register long r0 __asm__("x0") = a0;
	register long r1 __asm__("x1") = a1;
	register long r2 __asm__("x2") = a2;
	register long r3 __asm__("x3") = a3;
	register long r4 __asm__("x4") = a4;
	register long r5 __asm__("x5") = a5;
	register long r6 __asm__("x6") = a6;
	register long r8 __asm__("x8") = x8;
	register long r16 __asm__("x16") = number;
	long failed;
	__asm__ volatile("svc #0x80\n cset %[failed], cs"
			 : "+r"(r0), "+r"(r1), [failed] "=r"(failed)
			 : "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r6), "r"(r8), "r"(r16)
			 : "memory", "cc");
	return (struct result){ r0, failed };
}

static struct result set_timer(int kq, long microseconds, long x8)
{
	struct kevent64_s timer = {
		.ident = 0,
		.filter = EVFILT_TIMER,
		.flags = EV_ADD | EV_ONESHOT,
		.fflags = NOTE_USECONDS,
		.data = microseconds,
	};
	return trap(369, kq, (long)&timer, 1, 0, 0, 0, 0, x8);
}

static void on_signal(int sig)
{
	(void)sig;
	handled++;
}

static void *watchdog(void *arg)
{
	(void)arg;
	long seen = progress;
	while (!done) {
		sleep(5);
		if (!done && progress == seen) {
			printf("FAIL: no progress in 5 s at %ld changes\n", progress);
			fflush(stdout);
			_exit(1);
		}
		seen = progress;
	}
	return NULL;
}

struct worker {
	pthread_t thread;
	mach_port_t port;
	int index;
};

static void *sender(void *arg)
{
	struct worker *workers = arg;
	mach_msg_header_t message;
	for (int i = 0; !done; i++) {
		struct worker *target = &workers[i % THREADS];
		message = (mach_msg_header_t){
			.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0),
			.msgh_size = sizeof(message),
			.msgh_remote_port = target->port,
			.msgh_id = i,
		};
		mach_msg(&message, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(message), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
		pthread_kill(target->thread, SIGUSR1);
		usleep(200);
	}
	return NULL;
}

static void drain(int kq, mach_port_t port)
{
	struct kevent64_s events[4];
	const struct timespec zero = { 0, 0 };
	int count = kevent64(kq, NULL, 0, events, 4, 0, &zero);
	for (int i = 0; i < count; i++) {
		if (events[i].filter != EVFILT_MACHPORT)
			continue;
		struct {
			mach_msg_header_t header;
			mach_msg_trailer_t trailer;
		} received;
		while (mach_msg(&received.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(received), port, 0, MACH_PORT_NULL) == MACH_MSG_SUCCESS)
			;
	}
}

static void *worker(void *arg)
{
	struct worker *self = arg;
	int kq = kqueue();
	if (kq < 0) {
		__sync_fetch_and_add(&failures, 1);
		__sync_fetch_and_add(&finished, 1);
		return NULL;
	}
	struct kevent64_s watch = {
		.ident = self->port,
		.filter = EVFILT_MACHPORT,
		.flags = EV_ADD | EV_CLEAR,
	};
	if (kevent64(kq, &watch, 1, NULL, 0, 0, NULL) != 0)
		__sync_fetch_and_add(&failures, 1);
	for (int i = 0; i < ROUNDS; i++) {
		// Chrome sets the delay in microseconds and it can be 0 or negative.
		long microseconds = (i * 7 + self->index * 1031) % 16384 - 16;
		long x8 = (i % 64 == 0) ? NOTIFY_NUMBER : microseconds;
		struct result result = set_timer(kq, microseconds, x8);
		if (result.failed || result.value != 0) {
			printf("FAIL: thread %d round %d delay %ld x8 %ld: value %ld carry %ld\n", self->index, i, microseconds, x8,
			       result.value, result.failed);
			__sync_fetch_and_add(&failures, 1);
		}
		__sync_fetch_and_add(&progress, 1);
		if (i % 16 == 0)
			drain(kq, self->port);
	}
	close(kq);
	__sync_fetch_and_add(&finished, 1);
	return NULL;
}

int main(void)
{
	struct sigaction action = { .sa_handler = on_signal };
	sigaction(SIGUSR1, &action, NULL);
	pthread_t guard, feeder;
	pthread_create(&guard, NULL, watchdog, NULL);

	// A trap with x8 equal to the notification number must reach the tracer.
	struct result pid = trap(20, 0, 0, 0, 0, 0, 0, 0, NOTIFY_NUMBER);
	if (pid.failed || pid.value != getpid()) {
		printf("FAIL: getpid with x8 %d: value %ld carry %ld\n", NOTIFY_NUMBER, pid.value, pid.failed);
		return 1;
	}
	int kq = kqueue();
	if (kq < 0) {
		printf("FAIL: kqueue\n");
		return 1;
	}
	struct result single = set_timer(kq, NOTIFY_NUMBER, NOTIFY_NUMBER);
	close(kq);
	if (single.failed || single.value != 0) {
		printf("FAIL: timer of %d us with the same x8: value %ld carry %ld\n", NOTIFY_NUMBER, single.value, single.failed);
		return 1;
	}

	struct worker workers[THREADS];
	for (int i = 0; i < THREADS; i++) {
		workers[i].index = i;
		if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &workers[i].port) != KERN_SUCCESS)
			return 1;
		mach_port_limits_t limits = { .mpl_qlimit = 8 };
		mach_port_set_attributes(mach_task_self(), workers[i].port, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&limits,
					 MACH_PORT_LIMITS_INFO_COUNT);
	}
	for (int i = 0; i < THREADS; i++)
		pthread_create(&workers[i].thread, NULL, worker, &workers[i]);
	pthread_create(&feeder, NULL, sender, workers);
	while (finished < THREADS)
		usleep(1000);
	done = 1;
	pthread_join(feeder, NULL);
	for (int i = 0; i < THREADS; i++)
		pthread_join(workers[i].thread, NULL);
	printf("%ld changes, %d signals, %d failures\n", progress, handled, failures);
	return failures != 0;
}

#else

int main(void)
{
	printf("SKIP: the test uses arm64 traps\n");
	return 0;
}

#endif
