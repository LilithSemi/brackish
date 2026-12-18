// hello_fastpath2.c - ulock_wait2, signal masks, thread ids, time and the clock port through the syscall gate, each compared with the trap path
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <dlfcn.h>
#include <errno.h>
#include <mach/clock.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

extern int __ulock_wait2(uint32_t, void *, uint64_t, uint64_t, uint64_t);
extern int __ulock_wake(uint32_t, void *, uint64_t);
extern uint64_t __thread_selfid(void);
extern int __disable_threadsignal(int);
extern int __pthread_canceled(int);
extern int __bsdthread_ctl(uintptr_t, uintptr_t, uintptr_t, uintptr_t);
extern int __pthread_sigmask(int, const uint32_t *, uint32_t *);
extern int __gettimeofday(struct timeval *, struct timezone *);
extern const unsigned int brackish_shim_version;

#define COMMPAGE_GATE ((volatile uint64_t *)(0x0000000fffffc000ULL + 0xff0))
#define COMMPAGE_CLOCK ((volatile uint32_t *)(0x0000000fffffc000ULL + 0xff8))

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

// The Darwin trap with a fifth argument. A failure returns the negative errno.
static long trap(long number, long a, long b, long c, long d, long e)
{
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	register long x16 __asm__("x16") = number;
	long failed;
	__asm__ volatile("svc #0x80\n cset %1, cs"
			 : "+r"(x0), "=r"(failed)
			 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x16)
			 : "memory", "cc");
	return failed ? -x0 : x0;
}

// The libc style result of a wrapper that sets errno.
static long result(long value)
{
	return value == -1 ? -(long)errno : value;
}

static uint32_t word;

static void *waiter(void *arg)
{
	long (*wait)(void) = arg;
	return (void *)wait();
}

static long fast_wait(void)
{
	return result(__ulock_wait2(1, &word, 0, 0, 0));
}

static long trap_wait(void)
{
	return trap(544, 1, (long)&word, 0, 0, 0);
}

static void wait_and_wake(long (*wait)(void), const char *what)
{
	pthread_t thread;
	word = 0;
	pthread_create(&thread, NULL, waiter, wait);
	usleep(50000);
	word = 1;
	__ulock_wake(1 | 0x01000000, &word, 0);
	void *status;
	pthread_join(thread, &status);
	check((long)status == 0, what);
}

static void ulock_cases(void)
{
	wait_and_wake(fast_wait, "ulock_wait2 woken");
	wait_and_wake(trap_wait, "trapped ulock_wait2 woken");
	const uint32_t quiet = 0x01000000;
	word = 5;
	long timeout = __ulock_wait2(1 | quiet, &word, 5, 2000000, 0);
	check(timeout == -ETIMEDOUT && timeout == trap(544, 1 | quiet, (long)&word, 5, 2000000, 0), "ulock_wait2 timeout");
	errno = 0;
	check(__ulock_wait2(1, &word, 5, 2000000, 0) == -1 && errno == ETIMEDOUT, "ulock_wait2 timeout errno");
	check(__ulock_wait2(1, &word, 6, 2000000, 0) == 0 && trap(544, 1, (long)&word, 6, 2000000, 0) == 0, "ulock_wait2 value differs");
	check(__ulock_wait2(1, &word, 0x100000005ULL, 2000000, 0) == 0 && trap(544, 1, (long)&word, 0x100000005LL, 2000000, 0) == 0, "ulock_wait2 wide value");
	time_t start = time(NULL);
	check(__ulock_wait2(1 | quiet, &word, 5, 1100000000ULL, 0) == -ETIMEDOUT && time(NULL) - start >= 1, "ulock_wait2 timeout above one second");
	long bad = __ulock_wait2(0x7f | quiet, &word, 5, 0, 0);
	check(bad == trap(544, 0x7f | quiet, (long)&word, 5, 0, 0) && bad < 0, "ulock_wait2 bad operation");
	long unaligned = __ulock_wait2(1 | quiet, (char *)&word + 1, 5, 0, 0);
	check(unaligned == trap(544, 1 | quiet, (long)&word + 1, 5, 0, 0) && unaligned < 0, "ulock_wait2 unaligned");
	check(__ulock_wake(1 | quiet, &word, 0) == trap(516, 1 | quiet, (long)&word, 0, 0, 0), "ulock_wake without waiters");
}

static volatile int delivered;

static void handler(int number)
{
	(void)number;
	delivered++;
}

static void sigmask_cases(void)
{
	const uint32_t usr1 = 1u << (SIGUSR1 - 1), usr2 = 1u << (SIGUSR2 - 1);
	uint32_t before = 0, mid = 0, after = 0, slow = 0;
	check(__pthread_sigmask(1, NULL, &before) == 0, "query mask");
	check(trap(329, 1, 0, (long)&slow, 0, 0) == 0 && slow == before, "trap query matches");
	uint32_t both = usr1 | usr2;
	check(__pthread_sigmask(1, &both, NULL) == 0, "block");
	check(__pthread_sigmask(1, NULL, &mid) == 0 && mid == (before | both), "blocked bits set");
	check(trap(329, 1, 0, (long)&slow, 0, 0) == 0 && slow == mid, "trap sees fast block");
	check(sigprocmask(SIG_UNBLOCK, (sigset_t *)&usr2, (sigset_t *)&after) == 0 && after == mid, "unblock reports old mask");
	check(__pthread_sigmask(1, NULL, &after) == 0 && after == (before | usr1), "one bit unblocked");
	uint32_t fast_old = 0, slow_old = 0;
	check(__pthread_sigmask(3, &before, &fast_old) == 0, "set mask");
	check(trap(329, 3, (long)&before, (long)&slow_old, 0, 0) == 0 && fast_old == (before | usr1) && slow_old == before, "trap set mask matches");
	check(sigprocmask(SIG_SETMASK, (sigset_t *)&before, NULL) == 0 && trap(48, 1, 0, (long)&after, 0, 0) == 0 && after == before, "sigprocmask restore");
	errno = 0;
	check(__pthread_sigmask(99, &both, NULL) == -1 && errno == EINVAL && trap(329, 99, (long)&both, 0, 0, 0) == -EINVAL, "bad how");
	check(__pthread_sigmask(99, NULL, &after) == 0 && after == before, "bad how without a set");
	uint32_t kill_stop = (1u << (SIGKILL - 1)) | (1u << (SIGSTOP - 1));
	check(__pthread_sigmask(1, &kill_stop, NULL) == 0 && __pthread_sigmask(1, NULL, &after) == 0 && after == before, "kill and stop stay unblocked");

	struct sigaction action;
	memset(&action, 0, sizeof action);
	action.sa_handler = handler;
	sigaction(SIGUSR1, &action, NULL);
	sigaction(SIGUSR2, &action, NULL);
	uint32_t one = usr1;
	delivered = 0;
	__pthread_sigmask(1, &one, NULL);
	kill(getpid(), SIGUSR1);
	check(delivered == 0, "blocked signal waits");
	__pthread_sigmask(2, &one, NULL);
	check(delivered == 1, "unblock delivers the signal");
	uint32_t two = usr2;
	sigprocmask(SIG_BLOCK, (sigset_t *)&two, NULL);
	kill(getpid(), SIGUSR2);
	check(delivered == 1, "second signal waits");
	sigprocmask(SIG_UNBLOCK, (sigset_t *)&two, NULL);
	check(delivered == 2, "sigprocmask unblock delivers the signal");
	__pthread_sigmask(1, NULL, &after);
	check(after == before, "mask after delivery");
}

static void *report_id(void *arg)
{
	*(uint64_t *)arg = __thread_selfid();
	return NULL;
}

static void identity_cases(void)
{
	uint64_t self = __thread_selfid(), pthread_id = 0, other = 0;
	pthread_threadid_np(NULL, &pthread_id);
	check(self == pthread_id && self != 0, "thread_selfid equals pthread_threadid_np");
	check((uint64_t)trap(372, 0, 0, 0, 0, 0) == self, "trap thread_selfid matches");
	pthread_t thread;
	pthread_create(&thread, NULL, report_id, &other);
	pthread_join(thread, NULL);
	check(other != 0 && other != self, "thread_selfid differs between threads");
	check(__disable_threadsignal(1) == 0 && trap(331, 1, 0, 0, 0, 0) == 0, "disable_threadsignal");
	for (int action = 0; action < 5; action++) {
		errno = 0;
		long fast = result(__pthread_canceled(action));
		check(fast == trap(333, action, 0, 0, 0, 0), "pthread_canceled matches the trap");
		check((action == 1 || action == 2) ? fast == 0 : fast == -EINVAL, "pthread_canceled result");
	}
}

static void ctl_cases(void)
{
	const long set_self = 0x100;
	struct {
		long command, qos, voucher, flags;
	} cases[] = {
		{ set_self, 0, 0, 0 },
		{ set_self, 0x2000, 0, 1 },
		{ set_self, 0x1000, 0, 1 },
		{ set_self, 0x3000, 0, 1 },
		{ set_self, 0x1100, 0, 1 },
		{ set_self, 0, 0, 4 },
		{ set_self, 0, 0, 3 },
		{ set_self, 0, 0x1234, 2 },
		{ set_self, 0, 0x1234, 0 },
		{ 0x800, 1, 1, 0 },
		{ 0x1234, 0, 0, 0 },
	};
	for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
		long fast = result(__bsdthread_ctl(cases[i].command, cases[i].qos, cases[i].voucher, cases[i].flags));
		long slow = trap(478, cases[i].command, cases[i].qos, cases[i].voucher, cases[i].flags, 0);
		if (fast != slow) printf("case %u fast %ld trap %ld\n", i, fast, slow);
		check(fast == slow, "bsdthread_ctl matches the trap");
	}
	check(__bsdthread_ctl(set_self, 0x1000, 0, 1) == 0, "SET_SELF accepted");
	errno = 0;
	check(__bsdthread_ctl(set_self, 0x3000, 0, 1) == -1 && errno == EINVAL, "SET_SELF bad qos");
}

static void time_cases(void)
{
	struct timeval fast = {0}, slow = {0}, wall;
	struct timezone zone = {-1, -1}, slow_zone = {-2, -2};
	long now = time(NULL);
	check(__gettimeofday(&fast, NULL) == 0, "gettimeofday");
	check(trap(116, (long)&slow, 0, 0, 0, 0) == 0, "trap gettimeofday");
	check(fast.tv_sec >= now && fast.tv_sec <= now + 1 && fast.tv_usec >= 0 && fast.tv_usec < 1000000, "gettimeofday close to time");
	check(slow.tv_sec - fast.tv_sec <= 1 && slow.tv_sec >= fast.tv_sec, "trap time close to fast time");
	check(__gettimeofday(&fast, &zone) == 0 && trap(116, (long)&slow, (long)&slow_zone, 0, 0, 0) == 0, "gettimeofday with a zone");
	check(zone.tz_minuteswest == slow_zone.tz_minuteswest && zone.tz_dsttime == slow_zone.tz_dsttime, "zone matches the trap");
	check(__gettimeofday(NULL, &zone) == 0 && __gettimeofday(NULL, NULL) == 0, "null time");
	gettimeofday(&wall, NULL);
	check(wall.tv_sec - fast.tv_sec <= 1, "libc gettimeofday agrees");
	errno = 0;
	check(__gettimeofday((struct timeval *)1, NULL) == -1 && errno == EFAULT && trap(116, 1, 0, 0, 0, 0) == -EFAULT, "bad time pointer");
}

static long gate_clock(long clock, struct timespec *out)
{
	register long x0 __asm__("x0") = clock;
	register long x1 __asm__("x1") = (long)out;
	register long x8 __asm__("x8") = 113;
	register long x16 __asm__("x16") = 20;
	__asm__ volatile("blr %4" : "+r"(x0) : "r"(x1), "r"(x8), "r"(x16), "r"(*COMMPAGE_GATE) : "x30", "memory", "cc");
	return x0;
}

static int later(mach_timespec_t a, mach_timespec_t b)
{
	return a.tv_sec > b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec >= b.tv_nsec);
}

static void clock_cases(void)
{
	Dl_info shim_image, clock_image;
	int found = dladdr((const void *)&brackish_shim_version, &shim_image) && dladdr((const void *)clock_get_time, &clock_image);
	if (!found || strcmp(shim_image.dli_fname, clock_image.dli_fname) != 0)
		printf("clock_get_time is in %s, expected %s\n", found ? clock_image.dli_fname : "?", found ? shim_image.dli_fname : "?");
	check(found && strcmp(shim_image.dli_fname, clock_image.dli_fname) == 0, "clock_get_time comes from the shim image");
	struct timespec raw = {0};
	check(*COMMPAGE_GATE == 0x0000000ffff00000ULL, "gate published");
	check(gate_clock(1, &raw) == 0 && raw.tv_sec > 0, "clock_gettime runs at the gate");
	clock_serv_t clock;
	check(host_get_clock_service(mach_host_self(), SYSTEM_CLOCK, &clock) == KERN_SUCCESS, "clock service");
	check(*COMMPAGE_CLOCK == clock, "clock port in the commpage");
	mach_timespec_t first, second = {0};
	check(clock_get_time(clock, &first) == KERN_SUCCESS, "first clock_get_time");
	int ordered = 1, valid = 1;
	for (int i = 0; i < 1000; i++) {
		mach_timespec_t now;
		if (clock_get_time(clock, &now) != KERN_SUCCESS) valid = 0;
		if (!later(now, i ? second : first)) ordered = 0;
		if (now.tv_nsec < 0 || now.tv_nsec >= 1000000000) valid = 0;
		second = now;
	}
	check(valid, "1000 clock_get_time calls succeed");
	check(ordered, "clock_get_time never goes back");
	mach_timespec_t slow;
	mach_msg_header_t request = {0};
	struct {
		mach_msg_header_t head;
		char body[64];
	} reply;
	request.msgh_bits = MACH_MSGH_BITS(19, MACH_MSG_TYPE_MAKE_SEND_ONCE);
	request.msgh_size = sizeof request;
	request.msgh_remote_port = clock;
	request.msgh_local_port = mig_get_reply_port();
	request.msgh_id = 1000;
	memcpy(&reply, &request, sizeof request);
	check(mach_msg(&reply.head, MACH_SEND_MSG | MACH_RCV_MSG, sizeof request, sizeof reply, request.msgh_local_port, 0, 0) == 0 && reply.head.msgh_id == 1100, "message path");
	memcpy(&slow, reply.body + 12, sizeof slow);
	check(later(slow, second) && slow.tv_sec - second.tv_sec <= 1, "message time agrees with the fast time");
	check(clock_get_time(MACH_PORT_NULL, &slow) != KERN_SUCCESS, "null clock fails");
	check(clock_get_time(clock + 4, &slow) != KERN_SUCCESS, "unknown clock fails");
	int released = 0;
	while (released < 4 && mach_port_deallocate(mach_task_self(), clock) == KERN_SUCCESS) released++;
	check(released > 0 && released < 4, "clock deallocate");
	check(clock_get_time(clock, &slow) != KERN_SUCCESS, "removed clock fails");
	check(*COMMPAGE_CLOCK == 0, "commpage clears the removed clock port");
}

int main(void)
{
	if (brackish_shim_version != 10) {
		printf("FAIL shim not loaded\n");
		return 1;
	}
	ulock_cases();
	sigmask_cases();
	identity_cases();
	ctl_cases();
	time_cases();
	clock_cases();
	if (failures) return 1;
	printf("PASS\n");
	return 0;
}
