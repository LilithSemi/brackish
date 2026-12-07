// hello_mach_exception.c - Mach exception ports: a thread handler resumes a breakpoint and a bad access with
// a new thread state, a declined exception goes to the task handler, and then becomes a signal
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#pragma pack(4)
// mach_exception_raise_state, as the MIG server sees it.
typedef struct {
	mach_msg_header_t head;
	NDR_record_t ndr;
	exception_type_t exception;
	mach_msg_type_number_t code_count;
	int64_t code[2];
	int flavor;
	mach_msg_type_number_t state_count;
	natural_t state[ARM_THREAD_STATE64_COUNT];
	mach_msg_trailer_t trailer;
} exception_request;

typedef struct {
	mach_msg_header_t head;
	NDR_record_t ndr;
	kern_return_t code;
	int flavor;
	mach_msg_type_number_t state_count;
	natural_t state[ARM_THREAD_STATE64_COUNT];
} exception_reply;
#pragma pack()

// ARM_THREAD_STATE64 words: x0 is at 0 and pc is at 64.
enum { state_x0 = 0, state_pc = 64 };

struct handler {
	mach_port_t port;
	int decline;		// reply with KERN_FAILURE
	uint64_t result;	// the value for x0
	volatile int seen;
	volatile exception_type_t exception;
	volatile int64_t code[2];
};

static void *serve(void *argument)
{
	struct handler *h = argument;

	for (;;) {
		exception_request request;
		exception_reply reply;

		memset(&request, 0, sizeof(request));
		if (mach_msg(&request.head, MACH_RCV_MSG, 0, sizeof(request), h->port, MACH_MSG_TIMEOUT_NONE,
			     MACH_PORT_NULL) != MACH_MSG_SUCCESS)
			return NULL;
		h->seen++;
		h->exception = request.exception;
		h->code[0] = request.code[0];
		h->code[1] = request.code[1];
		memset(&reply, 0, sizeof(reply));
		reply.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
		reply.head.msgh_remote_port = request.head.msgh_remote_port;
		reply.head.msgh_id = request.head.msgh_id + 100;
		reply.ndr = NDR_record;
		if (request.head.msgh_id != 2406 || request.flavor != ARM_THREAD_STATE64 ||
		    request.state_count != ARM_THREAD_STATE64_COUNT || h->decline) {
			reply.code = KERN_FAILURE;
			reply.head.msgh_size = offsetof(exception_reply, flavor);
		} else {
			uint64_t *state = (uint64_t *)reply.state;

			memcpy(reply.state, request.state, sizeof(reply.state));
			state[state_x0 / 2] = h->result;
			state[state_pc / 2] += 4; // continue after the faulting instruction
			reply.code = KERN_SUCCESS;
			reply.flavor = ARM_THREAD_STATE64;
			reply.state_count = ARM_THREAD_STATE64_COUNT;
			reply.head.msgh_size = sizeof(reply);
		}
		mach_msg(&reply.head, MACH_SEND_MSG, reply.head.msgh_size, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE,
			 MACH_PORT_NULL);
	}
}

static mach_port_t start_handler(struct handler *h)
{
	pthread_t thread;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &h->port);
	mach_port_insert_right(mach_task_self(), h->port, h->port, MACH_MSG_TYPE_MAKE_SEND);
	pthread_create(&thread, NULL, serve, h);
	pthread_detach(thread);
	return h->port;
}

static uint64_t breakpoint(void)
{
	register uint64_t x0 __asm__("x0") = 0;
	__asm__ volatile("brk #0x1234" : "+r"(x0) : : "memory");
	return x0;
}

static uint64_t load(uintptr_t address)
{
	register uint64_t x0 __asm__("x0") = address;
	__asm__ volatile("ldr x0, [x0]" : "+r"(x0) : : "memory");
	return x0;
}

static sigjmp_buf recovery;
static volatile int signal_seen;

static void on_segv(int sig)
{
	(void)sig;
	signal_seen = 1;
	siglongjmp(recovery, 1);
}

int main(void)
{
	static struct handler thread_handler = { .result = 42 }, task_handler = { .result = 43 };
	const exception_behavior_t behavior = EXCEPTION_STATE | MACH_EXCEPTION_CODES;
	const exception_mask_t mask = EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION | EXC_MASK_BREAKPOINT;
	int ok = 1;

	kern_return_t kr = thread_set_exception_ports(mach_thread_self(), mask, start_handler(&thread_handler), behavior,
						      ARM_THREAD_STATE64);
	printf("thread_set_exception_ports %d\n", kr);
	ok &= kr == KERN_SUCCESS;

	uint64_t value = breakpoint();
	printf("breakpoint: x0 %llu exception %d code %llx %llx\n", value, thread_handler.exception, thread_handler.code[0],
	       thread_handler.code[1]);
	// BRK #0x1234 is 0xd4224680.
	ok &= value == 42 && thread_handler.exception == EXC_BREAKPOINT && thread_handler.code[0] == 1 &&
	      thread_handler.code[1] == 0xd4224680;

	value = load(0x10);
	printf("bad access: x0 %llu exception %d code %llx %llx\n", value, thread_handler.exception, thread_handler.code[0],
	       thread_handler.code[1]);
	ok &= value == 42 && thread_handler.exception == EXC_BAD_ACCESS && thread_handler.code[1] == 0x10;

	// The thread handler declines. The task handler gets the same exception.
	kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, start_handler(&task_handler), behavior,
				      ARM_THREAD_STATE64);
	printf("task_set_exception_ports %d\n", kr);
	ok &= kr == KERN_SUCCESS;
	thread_handler.decline = 1;
	int thread_seen = thread_handler.seen;
	value = load(0x20);
	printf("task handler: x0 %llu thread %d task %d code %llx\n", value, thread_handler.seen - thread_seen,
	       task_handler.seen, task_handler.code[1]);
	ok &= value == 43 && thread_handler.seen == thread_seen + 1 && task_handler.seen == 1 && task_handler.code[1] == 0x20;

	// Both handlers decline. The fault becomes SIGSEGV.
	task_handler.decline = 1;
	signal(SIGSEGV, on_segv);
	if (sigsetjmp(recovery, 1) == 0)
		(void)load(0x30);
	printf("signal after decline: %d task %d\n", signal_seen, task_handler.seen);
	ok &= signal_seen && task_handler.seen == 2;

	printf("%s\n", ok ? "mach exceptions ok" : "mach exceptions FAILED");
	return ok ? 0 : 1;
}
