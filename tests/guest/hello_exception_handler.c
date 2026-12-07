// hello_exception_handler.c - a crash handler process, started the way Crashpad starts one: the handler hands its
// port to the client, the client installs it as the task exception port and drops its own right, and the handler
// must stay alive until the client clears the exception port
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

extern kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *port);
extern kern_return_t bootstrap_check_in(mach_port_t bootstrap, const char *name, mach_port_t *port);


#define SERVICE "org.puredarwin.test.exception-handler"

#pragma pack(4)
typedef struct {
	mach_msg_header_t head;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
	mach_msg_trailer_t trailer;
} handshake_message;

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

// The unified state starts with its own flavor and count, then the ARM_THREAD_STATE64 words. pc is word 64.
enum { state_x0 = 2, state_pc = 64 + 2 };

// The handler: serves exceptions until the last send right goes away.
static int handler(void)
{
	mach_port_t service, port, previous;

	if (bootstrap_look_up(bootstrap_port, SERVICE, &service) != KERN_SUCCESS)
		return 2;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	// A notification request that waits for the first send right to be made and then released.
	mach_port_request_notification(mach_task_self(), port, MACH_NOTIFY_NO_SENDERS, 1, port,
				       MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);

	handshake_message hello;
	memset(&hello, 0, sizeof(hello));
	hello.head.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	hello.head.msgh_remote_port = service;
	hello.head.msgh_size = offsetof(handshake_message, trailer);
	hello.body.msgh_descriptor_count = 1;
	hello.port.name = port;
	hello.port.disposition = MACH_MSG_TYPE_MAKE_SEND;
	hello.port.type = MACH_MSG_PORT_DESCRIPTOR;
	if (mach_msg(&hello.head, MACH_SEND_MSG, hello.head.msgh_size, 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE,
		     MACH_PORT_NULL) != MACH_MSG_SUCCESS)
		return 3;

	for (;;) {
		exception_request request;
		exception_reply reply;

		memset(&request, 0, sizeof(request));
		if (mach_msg(&request.head, MACH_RCV_MSG, 0, sizeof(request), port, MACH_MSG_TIMEOUT_NONE,
			     MACH_PORT_NULL) != MACH_MSG_SUCCESS)
			return 4;
		if (request.head.msgh_id == MACH_NOTIFY_NO_SENDERS)
			return 0;
		if (request.head.msgh_id != 2407)
			return 5;
		memset(&reply, 0, sizeof(reply));
		reply.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
		reply.head.msgh_remote_port = request.head.msgh_remote_port;
		reply.head.msgh_id = request.head.msgh_id + 100;
		reply.head.msgh_size = sizeof(reply);
		reply.ndr = NDR_record;
		memcpy(reply.state, request.state, sizeof(reply.state));
		reply.state[state_x0] = 99;
		reply.state[state_x0 + 1] = 0;
		reply.state[state_pc] += 4;
		reply.flavor = request.flavor;
		reply.state_count = request.state_count;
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
	uint64_t value;
};

static void *fault(void *argument)
{
	((struct fault *)argument)->value = load(0x10);
	return NULL;
}

static int running(pid_t child)
{
	int status;

	return waitpid(child, &status, WNOHANG) == 0;
}

int main(int argc, char **argv)
{
	int ok = 1;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc > 1 && strcmp(argv[1], "handler") == 0)
		return handler();

	mach_port_t service, notify, previous;
	kern_return_t kr = bootstrap_check_in(bootstrap_port, SERVICE, &service);
	printf("bootstrap_check_in %d\n", kr);
	ok &= kr == KERN_SUCCESS;

	char path[1024];
	uint32_t size = sizeof(path);
	_NSGetExecutablePath(path, &size);
	pid_t child;
	char *child_argv[] = { path, "handler", NULL };
	ok &= posix_spawn(&child, path, NULL, NULL, child_argv, environ) == 0;

	handshake_message hello;
	memset(&hello, 0, sizeof(hello));
	kr = mach_msg(&hello.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(hello), service, 10000, MACH_PORT_NULL);
	mach_port_t exception_port = hello.port.name;
	printf("handshake %d disposition %d\n", kr, hello.port.disposition);
	ok &= kr == MACH_MSG_SUCCESS && hello.port.disposition == MACH_MSG_TYPE_PORT_SEND;

	// Ask to hear when the handler port dies, as the Crashpad restarter does.
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &notify);
	kr = mach_port_request_notification(mach_task_self(), exception_port, MACH_NOTIFY_DEAD_NAME, 0, notify,
					    MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous);
	ok &= kr == KERN_SUCCESS;

	kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, exception_port,
				      EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES, MACHINE_THREAD_STATE);
	printf("task_set_exception_ports %d\n", kr);
	ok &= kr == KERN_SUCCESS;

	// The client keeps no right of its own. The exception port holds the handler up.
	mach_port_deallocate(mach_task_self(), exception_port);
	sleep(5);
	int alive = running(child);
	printf("handler alive after the client dropped its right: %d\n", alive);
	ok &= alive;

	// Dropping the name ends the request with a port-deleted notice. A dead-name notice would mean the handler died.
	struct { mach_msg_header_t head; char body[128]; } notice;
	int dead_names = 0;
	while (mach_msg(&notice.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(notice), notify, 100, MACH_PORT_NULL) ==
	       MACH_MSG_SUCCESS) {
		printf("notification %d\n", notice.head.msgh_id);
		dead_names += notice.head.msgh_id == MACH_NOTIFY_DEAD_NAME;
	}
	ok &= dead_names == 0;

	// The handler runs the exception for a fault in this task.
	struct fault f = { 0 };
	pthread_t thread;
	pthread_create(&thread, NULL, fault, &f);
	pthread_join(thread, NULL);
	printf("fault: x0 %llu\n", f.value);
	ok &= f.value == 99;

	// Clearing the exception port drops the last right, so the handler leaves.
	kr = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, MACH_PORT_NULL, EXCEPTION_DEFAULT,
				      THREAD_STATE_NONE);
	printf("clear exception port %d\n", kr);
	ok &= kr == KERN_SUCCESS;
	int status = -1;
	for (int i = 0; i < 50; i++) {
		if (waitpid(child, &status, WNOHANG) == child)
			break;
		usleep(100000);
	}
	printf("handler exit status %d\n", status);
	ok &= WIFEXITED(status) && WEXITSTATUS(status) == 0;

	printf("%s\n", ok ? "exception handler ok" : "exception handler FAILED");
	return ok ? 0 : 1;
}
