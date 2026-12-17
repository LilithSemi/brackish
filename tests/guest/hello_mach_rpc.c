// hello_mach_rpc.c - port calls through the Mach server thread, which answers "use the trap" for now
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <dlfcn.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern const unsigned int brackish_shim_version;

#define AREA_BASE 0x0000000fffd00000ULL
#define TSD_SLOT 6

static int failures;

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL %s\n", what);
		failures++;
	}
}

static uint64_t tsd_slot(void)
{
	return ((uint64_t *)__builtin_arm_rsr64("tpidr_el0"))[TSD_SLOT];
}

// The offsets are the ones of lib/brackish/mach_server/Area.zig.
static volatile uint32_t *area_word(uint64_t slot, unsigned offset)
{
	return (volatile uint32_t *)(AREA_BASE + (slot - 1) * 4096 + offset);
}

static void check_area(const char *who)
{
	char text[64];
	uint64_t slot = tsd_slot();
	snprintf(text, sizeof text, "%s has a slot", who);
	check(slot != 0 && slot != UINT64_MAX, text);
	if (slot == 0 || slot == UINT64_MAX) return;
	snprintf(text, sizeof text, "%s request is set", who);
	check(*area_word(slot, 0) != 0, text);
	snprintf(text, sizeof text, "%s reply equals request", who);
	check(*area_word(slot, 64) == *area_word(slot, 0), text);
	snprintf(text, sizeof text, "%s status says use the trap", who);
	check(*area_word(slot, 68) == 1, text);
}

static void port_cases(const char *who)
{
	mach_port_t task = mach_task_self(), receive = 0, set = 0, other = 0, constructed = 0;
	check(mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &receive) == KERN_SUCCESS, "allocate receive");
	check(mach_port_allocate(task, MACH_PORT_RIGHT_PORT_SET, &set) == KERN_SUCCESS, "allocate set");
	check(mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &other) == KERN_SUCCESS, "allocate other");
	check(receive != 0 && set != 0 && receive != set, who);
	check(mach_port_insert_member(task, receive, set) == KERN_SUCCESS, "insert member");
	check(mach_port_insert_member(task, 0x7fff03, set) == KERN_INVALID_NAME, "insert unknown name");
	check(mach_port_extract_member(task, receive, set) == KERN_SUCCESS, "extract member");
	check(mach_port_extract_member(task, receive, set) == KERN_NOT_IN_SET, "extract a port that is not in the set");
	check(mach_port_move_member(task, other, set) == KERN_SUCCESS, "move member into the set");
	check(mach_port_move_member(task, other, MACH_PORT_NULL) == KERN_SUCCESS, "move member out of the set");
	check(mach_port_insert_right(task, receive, receive, MACH_MSG_TYPE_MAKE_SEND) == KERN_SUCCESS, "make send");
	check(mach_port_mod_refs(task, receive, MACH_PORT_RIGHT_SEND, 1) == KERN_SUCCESS, "mod refs up");
	check(mach_port_mod_refs(task, receive, MACH_PORT_RIGHT_SEND, -1) == KERN_SUCCESS, "mod refs down");
	check(mach_port_mod_refs(task, 0x7fff03, MACH_PORT_RIGHT_SEND, 1) == KERN_INVALID_NAME, "mod refs unknown name");
	check(mach_port_deallocate(task, receive) == KERN_SUCCESS, "deallocate send right");
	check(mach_port_deallocate(task, 0x7fff03) == KERN_INVALID_NAME, "deallocate unknown name");
	mach_port_options_t options;
	memset(&options, 0, sizeof options);
	check(mach_port_construct(task, &options, 0, &constructed) == KERN_SUCCESS && constructed != 0, "construct");
	check(mach_port_destruct(task, constructed, 0, 0) == KERN_SUCCESS, "destruct");
	check(mach_port_destruct(task, constructed, 0, 0) == KERN_INVALID_NAME, "destruct again");
	check(mach_port_destroy(task, receive) == KERN_SUCCESS, "destroy receive");
	check(mach_port_destroy(task, set) == KERN_SUCCESS, "destroy set");
	check(mach_port_destroy(task, other) == KERN_SUCCESS, "destroy other");
}

static uint64_t thread_slot;
static int thread_failures;

static void *thread_main(void *unused)
{
	(void)unused;
	int before = failures;
	port_cases("thread");
	check_area("thread");
	thread_slot = tsd_slot();
	thread_failures = failures - before;
	return NULL;
}

int main(void)
{
	if (brackish_shim_version != 7) {
		printf("FAIL shim version %u\n", brackish_shim_version);
		return 1;
	}
	Dl_info shim_image, port_image;
	int found = dladdr((const void *)&brackish_shim_version, &shim_image) && dladdr((const void *)mach_port_insert_member, &port_image);
	check(found && strcmp(shim_image.dli_fname, port_image.dli_fname) == 0, "mach_port_insert_member comes from the shim image");

	mach_port_t probe = 0;
	check(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &probe) == KERN_SUCCESS, "first allocate");
	mach_port_destroy(mach_task_self(), probe);
	check_area("main");
	port_cases("main");
	uint64_t main_slot = tsd_slot();

	pthread_t thread;
	check(pthread_create(&thread, NULL, thread_main, NULL) == 0, "create thread");
	pthread_join(thread, NULL);
	check(thread_failures == 0, "thread results");
	check(thread_slot != 0 && thread_slot != UINT64_MAX && thread_slot != main_slot, "thread has its own slot");

	pid_t child = fork();
	if (child == 0) {
		int before = failures;
		port_cases("child");
		check_area("child");
		check(tsd_slot() != main_slot, "child registers again");
		_exit(failures != before);
	}
	int status = 0;
	check(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "child results");

	// A task port that is not mach_task_self(). The trap path decides the result, so the MIG fallback runs only if it returns MACH_SEND_INVALID_DEST.
	pid_t sleeper = fork();
	if (sleeper == 0) {
		sleep(3);
		_exit(0);
	}
	mach_port_t foreign = MACH_PORT_NULL;
	kern_return_t tfp = task_for_pid(mach_task_self(), sleeper, &foreign);
	if (tfp == KERN_SUCCESS && foreign != MACH_PORT_NULL) {
		kern_return_t other = mach_port_deallocate(foreign, 0x7fff03);
		printf("foreign task port %#x: deallocate result %d\n", foreign, other);
		check(other != KERN_SUCCESS, "foreign task port deallocate fails");
		mach_port_t foreign_name = 0;
		other = mach_port_allocate(foreign, MACH_PORT_RIGHT_RECEIVE, &foreign_name);
		printf("foreign task port allocate result %d\n", other);
	} else {
		printf("task_for_pid result %d, no foreign task port\n", tfp);
	}
	kill(sleeper, SIGKILL);
	waitpid(sleeper, &status, 0);

	if (failures) return 1;
	printf("hello_mach_rpc: ok\n");
	return 0;
}
