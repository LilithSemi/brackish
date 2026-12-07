// hello_mach_exception_identity.c - Mach exception ports with the identity behaviors: the handler gets the thread
// and task rights, and replies with a new thread state or with a plain return code
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#pragma pack(4)
// mach_exception_raise_state_identity and mach_exception_raise, as the MIG server sees them.
typedef struct {
	mach_msg_header_t head;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t thread;
	mach_msg_port_descriptor_t task;
	NDR_record_t ndr;
	exception_type_t exception;
	mach_msg_type_number_t code_count;
	int64_t code[2];
	int flavor;
	mach_msg_type_number_t state_count;
	natural_t state[ARM_THREAD_STATE64_COUNT + 2];
	mach_msg_trailer_t trailer;
} exception_request;

typedef struct {
	mach_msg_header_t head;
	NDR_record_t ndr;
	kern_return_t code;
	int flavor;
	mach_msg_type_number_t state_count;
	natural_t state[ARM_THREAD_STATE64_COUNT + 2];
} exception_reply;
#pragma pack()

// ARM_THREAD_STATE64 words: x0 is at 0 and pc is at 64.
enum { state_x0 = 0, state_pc = 64 };

struct handler {
	mach_port_t port;
	volatile int seen;
	volatile mach_msg_id_t id;
	volatile int complex;
	volatile int descriptors;
	volatile mach_port_t thread;
	volatile mach_port_t task;
	volatile int flavor;
	volatile int ok;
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
		h->id = request.head.msgh_id;
		h->complex = (request.head.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0;
		h->descriptors = request.body.msgh_descriptor_count;
		h->thread = request.thread.name;
		h->task = request.task.name;
		h->flavor = request.flavor;

		memset(&reply, 0, sizeof(reply));
		reply.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
		reply.head.msgh_remote_port = request.head.msgh_remote_port;
		reply.head.msgh_id = request.head.msgh_id + 100;
		reply.ndr = NDR_record;
		reply.code = KERN_SUCCESS;
		if (request.head.msgh_id == 2407) {
			// The unified state starts with its own flavor and count, then the ARM_THREAD_STATE64 words.
			uint64_t *state = (uint64_t *)reply.state + (request.flavor == ARM_THREAD_STATE ? 1 : 0);

			memcpy(reply.state, request.state, sizeof(reply.state));
			state[state_x0 / 2] = 77;
			state[state_pc / 2] += 4; // continue after the faulting instruction
			reply.flavor = request.flavor;
			reply.state_count = request.state_count;
			reply.head.msgh_size = sizeof(reply);
		} else {
			// exception_raise: move the program counter with the thread right.
			uint64_t state[ARM_THREAD_STATE64_COUNT / 2];
			mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;

			if (thread_get_state(request.thread.name, ARM_THREAD_STATE64, (thread_state_t)state, &count) ==
			    KERN_SUCCESS) {
				state[state_pc / 2] += 4;
				state[state_x0 / 2] = 78;
				h->ok = thread_set_state(request.thread.name, ARM_THREAD_STATE64, (thread_state_t)state,							 count) == KERN_SUCCESS;
			}
			reply.head.msgh_size = offsetof(exception_reply, flavor);
		}
		h->seen++;
		mach_msg(&reply.head, MACH_SEND_MSG, reply.head.msgh_size, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE,
			 MACH_PORT_NULL);
	}
}

static uint64_t load(uintptr_t address)
{
	register uint64_t x0 __asm__("x0") = address;
	__asm__ volatile("ldr x0, [x0]" : "+r"(x0) : : "memory");
	return x0;
}

struct fault {
	uintptr_t address;
	uint64_t value;
};

static void *fault(void *argument)
{
	struct fault *f = argument;

	f->value = load(f->address);
	return NULL;
}

// Raise the fault on a second thread, so the thread right differs from the handler's own.
static uint64_t fault_on_thread(uintptr_t address)
{
	struct fault f = { address, 0 };
	pthread_t thread;

	pthread_create(&thread, NULL, fault, &f);
	pthread_join(thread, NULL);
	return f.value;
}

int main(void)
{
	static struct handler identity_handler, default_handler;
	int ok = 1;
	pthread_t thread;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &identity_handler.port);
	mach_port_insert_right(mach_task_self(), identity_handler.port, identity_handler.port, MACH_MSG_TYPE_MAKE_SEND);
	pthread_create(&thread, NULL, serve, &identity_handler);
	pthread_detach(thread);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &default_handler.port);
	mach_port_insert_right(mach_task_self(), default_handler.port, default_handler.port, MACH_MSG_TYPE_MAKE_SEND);
	pthread_create(&thread, NULL, serve, &default_handler);
	pthread_detach(thread);

	// Chromium's crash handler asks for this: state and identity, wide codes, the machine flavor.
	kern_return_t kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, identity_handler.port,
						    EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES,
						    MACHINE_THREAD_STATE);
	printf("task_set_exception_ports state identity %d\n", kr);
	ok &= kr == KERN_SUCCESS;

	exception_mask_t masks[EXC_TYPES_COUNT];
	mach_msg_type_number_t count = EXC_TYPES_COUNT;
	exception_handler_t ports[EXC_TYPES_COUNT];
	exception_behavior_t behaviors[EXC_TYPES_COUNT];
	thread_state_flavor_t flavors[EXC_TYPES_COUNT];
	kr = task_get_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, masks, &count, ports, behaviors, flavors);
	printf("task_get_exception_ports %d count %u behavior %x flavor %d\n", kr, count, count ? behaviors[0] : 0,
	       count ? flavors[0] : 0);
	ok &= kr == KERN_SUCCESS && count == 1 && behaviors[0] == (EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES) &&
	      flavors[0] == MACHINE_THREAD_STATE;

	uint64_t value = fault_on_thread(0x10);
	printf("identity: x0 %llu id %d complex %d descriptors %d task %s flavor %d\n", value, identity_handler.id,
	       identity_handler.complex, identity_handler.descriptors,
	       identity_handler.task == mach_task_self() ? "self" : "other", identity_handler.flavor);
	ok &= value == 77 && identity_handler.id == 2407 && identity_handler.complex &&
	      identity_handler.descriptors == 2 && identity_handler.task == mach_task_self() &&
	      identity_handler.thread != MACH_PORT_NULL && identity_handler.flavor == MACHINE_THREAD_STATE;

	// EXCEPTION_DEFAULT: the handler fixes the thread through its right and replies without a state.
	kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, default_handler.port,
				      EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
	printf("task_set_exception_ports default %d\n", kr);
	ok &= kr == KERN_SUCCESS;
	value = fault_on_thread(0x20);
	printf("default: x0 %llu id %d complex %d descriptors %d set_state %d\n", value, default_handler.id,
	       default_handler.complex, default_handler.descriptors, default_handler.ok);
	ok &= value == 78 && default_handler.id == 2405 && default_handler.complex && default_handler.descriptors == 2 &&
	      default_handler.ok;

	printf("%s\n", ok ? "mach identity exceptions ok" : "mach identity exceptions FAILED");
	return ok ? 0 : 1;
}
