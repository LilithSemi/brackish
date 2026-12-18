// hello_mach_rpc.c - port calls through the Mach server thread, which answers them
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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
	snprintf(text, sizeof text, "%s status says answered", who);
	check(*area_word(slot, 68) == 0, text);
}

typedef struct {
	mach_msg_header_t header;
	uint64_t body;
} simple_message_t;

typedef struct {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t port;
} port_message_t;

typedef union {
	mach_msg_header_t header;
	simple_message_t simple;
	port_message_t complex;
	uint8_t bytes[256];
} receive_buffer_t;

// A call that does not post a request leaves the area as it was.
#define NOT_POSTED 2u

static uint32_t request_number(void)
{
	uint64_t slot = tsd_slot();
	return slot == 0 || slot == UINT64_MAX ? 0 : *area_word(slot, 0);
}

static uint32_t call_status(uint32_t before)
{
	uint64_t slot = tsd_slot();
	if (slot == 0 || slot == UINT64_MAX || *area_word(slot, 0) == before) return NOT_POSTED;
	return *area_word(slot, 68);
}

static kern_return_t send_only(mach_msg_header_t *header, mach_msg_size_t size, uint32_t *status)
{
	uint32_t before = request_number();
	kern_return_t kr = mach_msg(header, MACH_SEND_MSG | MACH_SEND_TIMEOUT, size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
	*status = call_status(before);
	return kr;
}

static kern_return_t receive_now(receive_buffer_t *buffer, mach_port_t port)
{
	memset(buffer, 0, sizeof *buffer);
	return mach_msg(&buffer->header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof *buffer, port, 0, MACH_PORT_NULL);
}

static void report(const char *who, const char *what, int ok)
{
	char text[96];
	snprintf(text, sizeof text, "%s %s", who, what);
	check(ok, text);
}

// Sends on a receive right of the own task. The server answers simple sends (status 0), the trap path does the rest (status 1).
static void send_cases(const char *who)
{
	mach_port_t task = mach_task_self(), port = 0;
	mach_port_options_t options;
	memset(&options, 0, sizeof options);
	options.flags = MPO_INSERT_SEND_RIGHT | MPO_QLIMIT;
	options.mpl.mpl_qlimit = 1;
	report(who, "construct a port with a queue limit of 1", mach_port_construct(task, &options, 0, &port) == KERN_SUCCESS);

	simple_message_t message;
	memset(&message, 0, sizeof message);
	message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	message.header.msgh_size = sizeof message;
	message.header.msgh_remote_port = port;
	message.header.msgh_id = 4141;
	message.body = 0x1122334455667788ULL;
	uint32_t status;
	kern_return_t kr = send_only(&message.header, sizeof message, &status);
	report(who, "send with room in the queue succeeds", kr == KERN_SUCCESS);
	report(who, "server answers the send", status == 0);

	message.body = 2;
	kr = send_only(&message.header, sizeof message, &status);
	report(who, "send to a full queue times out", kr == MACH_SEND_TIMED_OUT);
	report(who, "server answers the timed out send", status == 0);

	receive_buffer_t in;
	kr = receive_now(&in, port);
	report(who, "receive the sent message", kr == KERN_SUCCESS && in.header.msgh_id == 4141 &&
	    in.header.msgh_size == sizeof message && in.simple.body == 0x1122334455667788ULL);
	report(who, "queue is empty after the receive", receive_now(&in, port) == MACH_RCV_TIMED_OUT);

	message.header.msgh_remote_port = MACH_PORT_NULL;
	kr = send_only(&message.header, sizeof message, &status);
	printf("%s: send to MACH_PORT_NULL gives %#x, status %u\n", who, kr, status);
	report(who, "send to MACH_PORT_NULL fails with an invalid destination", kr == MACH_SEND_INVALID_DEST);

	mach_port_t dead = 0;
	report(who, "allocate a port to kill", mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &dead) == KERN_SUCCESS);
	report(who, "make a send right to it", mach_port_insert_right(task, dead, dead, MACH_MSG_TYPE_MAKE_SEND) == KERN_SUCCESS);
	report(who, "destroy its receive right", mach_port_mod_refs(task, dead, MACH_PORT_RIGHT_RECEIVE, -1) == KERN_SUCCESS);
	message.header.msgh_remote_port = dead;
	kr = send_only(&message.header, sizeof message, &status);
	printf("%s: send to a dead name gives %#x, status %u\n", who, kr, status);
	report(who, "send to a dead name fails with an invalid destination", kr == MACH_SEND_INVALID_DEST);
	mach_port_deallocate(task, dead);

	port_message_t complex;
	memset(&complex, 0, sizeof complex);
	complex.header.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	complex.header.msgh_size = sizeof complex;
	complex.header.msgh_remote_port = port;
	complex.header.msgh_id = 4142;
	complex.body.msgh_descriptor_count = 1;
	complex.port.name = port;
	complex.port.disposition = MACH_MSG_TYPE_MAKE_SEND;
	complex.port.type = MACH_MSG_PORT_DESCRIPTOR;
	kr = send_only(&complex.header, sizeof complex, &status);
	report(who, "send of a port descriptor succeeds", kr == KERN_SUCCESS);
	report(who, "trap path takes the port descriptor", status == 1);
	kr = receive_now(&in, port);
	printf("%s: port descriptor receive %#x, id %d, bits %#x, count %u, name %#x for port %#x\n", who, kr, in.header.msgh_id,
	    in.header.msgh_bits, in.complex.body.msgh_descriptor_count, in.complex.port.name, port);
	report(who, "receive the port descriptor", kr == KERN_SUCCESS && in.header.msgh_id == 4142 &&
	    (in.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0 && in.complex.body.msgh_descriptor_count == 1 &&
	    in.complex.port.name != MACH_PORT_NULL);
	if (kr == KERN_SUCCESS) mach_port_deallocate(task, in.complex.port.name);
	report(who, "destruct the port", mach_port_destruct(task, port, -1, 0) == KERN_SUCCESS);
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

static void receive_cases(const char *who);

static uint64_t thread_slot;
static int thread_failures;

static void *thread_main(void *unused)
{
	(void)unused;
	int before = failures;
	port_cases("thread");
	send_cases("thread");
	receive_cases("thread");
	check_area("thread");
	thread_slot = tsd_slot();
	thread_failures = failures - before;
	return NULL;
}

#define LATENCY_SENDS 200

static mach_port_t wake_port;
static volatile int handled_count;
static uint64_t spin_ticks;
static uint64_t gap_ticks;
static uint64_t delays[LATENCY_SENDS];
static int delay_count;
static int served_sends;

static mach_port_t own_port(void)
{
	mach_port_t port = 0;
	mach_port_options_t options;
	memset(&options, 0, sizeof options);
	options.flags = MPO_INSERT_SEND_RIGHT;
	if (mach_port_construct(mach_task_self(), &options, 0, &port) != KERN_SUCCESS) return MACH_PORT_NULL;
	return port;
}

static kern_return_t send_stamp(mach_port_t port, mach_msg_id_t id, uint32_t *status)
{
	simple_message_t message;
	memset(&message, 0, sizeof message);
	message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	message.header.msgh_size = sizeof message;
	message.header.msgh_remote_port = port;
	message.header.msgh_id = id;
	message.body = mach_absolute_time();
	return send_only(&message.header, sizeof message, status);
}

static void latency_handler(void *unused)
{
	(void)unused;
	receive_buffer_t in;
	while (receive_now(&in, wake_port) == KERN_SUCCESS) {
		uint64_t now = mach_absolute_time();
		if (delay_count < LATENCY_SENDS) delays[delay_count++] = now - in.simple.body;
		__atomic_add_fetch(&handled_count, 1, __ATOMIC_RELEASE);
	}
}

static void *latency_sender(void *unused)
{
	(void)unused;
	for (int i = 0; i < LATENCY_SENDS; i++) {
		uint32_t status;
		if (gap_ticks != 0) { uint64_t until = mach_absolute_time() + gap_ticks; while (mach_absolute_time() < until) {} }
		if (send_stamp(wake_port, 4143, &status) != KERN_SUCCESS) break;
		if (status == 0) served_sends++;
		// Spin without a system call, so that no stop of this thread wakes the tracer.
		uint64_t limit = mach_absolute_time() + spin_ticks;
		while (__atomic_load_n(&handled_count, __ATOMIC_ACQUIRE) <= i && mach_absolute_time() < limit) {}
		if (__atomic_load_n(&handled_count, __ATOMIC_ACQUIRE) <= i) break;
	}
	return NULL;
}

static int compare_delays(const void *a, const void *b)
{
	uint64_t left = *(const uint64_t *)a, right = *(const uint64_t *)b;
	return left < right ? -1 : left > right;
}

// A dispatch Mach receive source on an own port, fed by send-only calls from another thread.
// The median time from send to handler shows how fast the workqueue worker sees a message.
static void latency_case(void)
{
	wake_port = own_port();
	mach_timebase_info_data_t timebase;
	mach_timebase_info(&timebase);
	spin_ticks = 2000000000ULL * timebase.denom / timebase.numer;
	dispatch_queue_t queue = dispatch_queue_create("hello_mach_rpc.latency", NULL);
	dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, wake_port, 0, queue);
	dispatch_source_set_event_handler_f(source, latency_handler);
	dispatch_activate(source);
	pthread_t sender;
	check(pthread_create(&sender, NULL, latency_sender, NULL) == 0, "create latency sender");
	pthread_join(sender, NULL);
	check(delay_count == LATENCY_SENDS, "every latency send reaches the handler");
	if (delay_count == 0) return;
	qsort(delays, delay_count, sizeof delays[0], compare_delays);
	uint64_t median = delays[delay_count / 2] * timebase.numer / timebase.denom;
	uint64_t worst = delays[delay_count - 1] * timebase.numer / timebase.denom;
	printf("latency: %d sends, %d served, median %llu us, worst %llu us\n", delay_count, served_sends,
	    (unsigned long long)(median / 1000), (unsigned long long)(worst / 1000));
}


// The time of a send-only call alone, on a port that no source watches.
static void send_time_case(void)
{
	mach_port_t port = own_port();
	uint64_t costs[LATENCY_SENDS];
	int count = 0;
	receive_buffer_t in;
	for (int i = 0; i < LATENCY_SENDS; i++) {
		uint32_t status;
		uint64_t start = mach_absolute_time();
		if (send_stamp(port, 4144, &status) != KERN_SUCCESS) break;
		costs[count++] = mach_absolute_time() - start;
		receive_now(&in, port);
	}
	mach_port_destruct(mach_task_self(), port, -1, 0);
	check(count == LATENCY_SENDS, "every timed send succeeds");
	if (count == 0) return;
	mach_timebase_info_data_t timebase;
	mach_timebase_info(&timebase);
	qsort(costs, count, sizeof costs[0], compare_delays);
	printf("send: median %llu us\n", (unsigned long long)(costs[count / 2] * timebase.numer / timebase.denom / 1000));
}

typedef struct {
	mach_msg_header_t header;
	mach_msg_body_t body;
	mach_msg_ool_descriptor_t ool;
} ool_message_t;

static kern_return_t receive_status(receive_buffer_t *buffer, mach_msg_size_t size, mach_port_t port, mach_msg_option_t extra, uint32_t *status)
{
	memset(buffer, 0, sizeof *buffer);
	uint32_t before = request_number();
	kern_return_t kr = mach_msg(&buffer->header, MACH_RCV_MSG | MACH_RCV_TIMEOUT | extra, 0, size, port, 0, MACH_PORT_NULL);
	*status = call_status(before);
	return kr;
}

static kern_return_t send_body(mach_port_t port, mach_msg_id_t id, uint64_t body)
{
	simple_message_t message;
	memset(&message, 0, sizeof message);
	message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	message.header.msgh_size = sizeof message;
	message.header.msgh_remote_port = port;
	message.header.msgh_id = id;
	message.body = body;
	uint32_t status;
	return send_only(&message.header, sizeof message, &status);
}

// Receives on receive rights and port sets of the own task. The server answers receives that find
// a simple message or that do not wait (status 0), the trap path does the rest (status 1).
static void receive_cases(const char *who)
{
	mach_port_t task = mach_task_self(), port = own_port();
	report(who, "construct a port to receive on", port != MACH_PORT_NULL);
	receive_buffer_t in;
	uint32_t status;

	report(who, "send a message to receive", send_body(port, 4151, 0x8877665544332211ULL) == KERN_SUCCESS);
	mach_msg_option_t audit = MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
	kern_return_t kr = receive_status(&in, sizeof in, port, audit, &status);
	mach_msg_audit_trailer_t *trailer = (mach_msg_audit_trailer_t *)(in.bytes + ((in.header.msgh_size + 3) & ~3u));
	printf("%s: receive %#x, status %u, bits %#x, size %u, local %#x, remote %#x, trailer size %u, pid %u\n", who, kr, status,
	    in.header.msgh_bits, in.header.msgh_size, in.header.msgh_local_port, in.header.msgh_remote_port,
	    trailer->msgh_trailer_size, trailer->msgh_audit.val[5]);
	report(who, "receive a queued message", kr == KERN_SUCCESS);
	report(who, "server answers the receive", status == 0);
	report(who, "received header matches", in.header.msgh_id == 4151 && in.header.msgh_size == sizeof(simple_message_t) &&
	    in.header.msgh_local_port == port && in.header.msgh_remote_port == MACH_PORT_NULL &&
	    in.header.msgh_bits == MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND));
	report(who, "received body matches", in.simple.body == 0x8877665544332211ULL);
	report(who, "audit trailer names the sender", trailer->msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 &&
	    trailer->msgh_trailer_size == sizeof(mach_msg_audit_trailer_t) && trailer->msgh_audit.val[5] == (unsigned)getpid());

	kr = receive_status(&in, sizeof in, port, 0, &status);
	report(who, "receive with nothing queued times out", kr == MACH_RCV_TIMED_OUT);
	report(who, "server answers the timed out receive", status == 0);

	mach_port_t set = 0, first = own_port(), second = own_port();
	report(who, "allocate a port set", mach_port_allocate(task, MACH_PORT_RIGHT_PORT_SET, &set) == KERN_SUCCESS);
	report(who, "insert two members", mach_port_insert_member(task, first, set) == KERN_SUCCESS &&
	    mach_port_insert_member(task, second, set) == KERN_SUCCESS);
	report(who, "send to the second member", send_body(second, 4152, 52) == KERN_SUCCESS);
	kr = receive_status(&in, sizeof in, set, 0, &status);
	report(who, "receive on the set", kr == KERN_SUCCESS && in.header.msgh_id == 4152 && in.simple.body == 52);
	report(who, "set receive names the member", in.header.msgh_local_port == second);
	report(who, "server answers the set receive", status == 0);
	kr = receive_status(&in, sizeof in, set, 0, &status);
	report(who, "empty set receive times out", kr == MACH_RCV_TIMED_OUT && status == 0);
	mach_port_destroy(task, set);
	mach_port_destruct(task, first, -1, 0);
	mach_port_destruct(task, second, -1, 0);

	report(who, "send a message that does not fit", send_body(port, 4153, 53) == KERN_SUCCESS);
	kr = receive_status(&in, sizeof(simple_message_t), port, MACH_RCV_LARGE, &status);
	printf("%s: large receive %#x, status %u, size %u\n", who, kr, status, in.header.msgh_size);
	report(who, "large receive reports the size", kr == MACH_RCV_TOO_LARGE && in.header.msgh_size == sizeof(simple_message_t));
	report(who, "server answers the large receive", status == 0);
	kr = receive_status(&in, sizeof in, port, 0, &status);
	report(who, "large receive keeps the message", kr == KERN_SUCCESS && in.header.msgh_id == 4153 && in.simple.body == 53);
	kr = receive_status(&in, sizeof(simple_message_t), port, 0, &status);
	report(who, "small receive with nothing queued times out", kr == MACH_RCV_TIMED_OUT);
	report(who, "send it again", send_body(port, 4153, 53) == KERN_SUCCESS);
	kr = receive_status(&in, sizeof(simple_message_t), port, 0, &status);
	printf("%s: small receive %#x, status %u\n", who, kr, status);
	report(who, "small receive is too large", kr == MACH_RCV_TOO_LARGE);
	report(who, "server answers the small receive", status == 0);
	kr = receive_status(&in, sizeof in, port, 0, &status);
	report(who, "small receive drops the message", kr == MACH_RCV_TIMED_OUT);

	port_message_t complex;
	memset(&complex, 0, sizeof complex);
	complex.header.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	complex.header.msgh_size = sizeof complex;
	complex.header.msgh_remote_port = port;
	complex.header.msgh_id = 4154;
	complex.body.msgh_descriptor_count = 1;
	complex.port.name = port;
	complex.port.disposition = MACH_MSG_TYPE_MAKE_SEND;
	complex.port.type = MACH_MSG_PORT_DESCRIPTOR;
	report(who, "send a port descriptor", send_only(&complex.header, sizeof complex, &status) == KERN_SUCCESS);
	kr = receive_status(&in, sizeof in, port, 0, &status);
	report(who, "receive the port descriptor", kr == KERN_SUCCESS && in.header.msgh_id == 4154 &&
	    (in.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0 && in.complex.body.msgh_descriptor_count == 1 &&
	    in.complex.port.name != MACH_PORT_NULL && in.complex.port.disposition == MACH_MSG_TYPE_PORT_SEND);
	report(who, "trap path takes the port descriptor receive", status == 1);
	if (kr == KERN_SUCCESS) mach_port_deallocate(task, in.complex.port.name);

	static uint8_t region[64];
	for (unsigned i = 0; i < sizeof region; i++) region[i] = (uint8_t)(i * 7 + 1);
	ool_message_t ool;
	memset(&ool, 0, sizeof ool);
	ool.header.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	ool.header.msgh_size = sizeof ool;
	ool.header.msgh_remote_port = port;
	ool.header.msgh_id = 4155;
	ool.body.msgh_descriptor_count = 1;
	ool.ool.address = region;
	ool.ool.size = sizeof region;
	ool.ool.copy = MACH_MSG_VIRTUAL_COPY;
	ool.ool.deallocate = 0;
	ool.ool.type = MACH_MSG_OOL_DESCRIPTOR;
	report(who, "send out-of-line memory", send_only(&ool.header, sizeof ool, &status) == KERN_SUCCESS);
	kr = receive_status(&in, sizeof in, port, 0, &status);
	ool_message_t *got = (ool_message_t *)in.bytes;
	report(who, "receive the out-of-line memory", kr == KERN_SUCCESS && got->header.msgh_id == 4155 &&
	    got->body.msgh_descriptor_count == 1 && got->ool.size == sizeof region && got->ool.address != NULL &&
	    memcmp(got->ool.address, region, sizeof region) == 0);
	report(who, "trap path takes the out-of-line receive", status == 1);
	if (kr == KERN_SUCCESS && got->ool.address != NULL) vm_deallocate(task, (vm_address_t)got->ool.address, got->ool.size);

	report(who, "destruct the receive port", mach_port_destruct(task, port, -1, 0) == KERN_SUCCESS);
}

static mach_port_t blocked_port;
static kern_return_t blocked_result;
static mach_msg_id_t blocked_id;

static void *blocked_receiver(void *unused)
{
	(void)unused;
	receive_buffer_t in;
	memset(&in, 0, sizeof in);
	blocked_result = mach_msg(&in.header, MACH_RCV_MSG, 0, sizeof in, blocked_port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
	blocked_id = in.header.msgh_id;
	return NULL;
}

// A served send wakes a thread that waits in a receive, and a message id of 0 is served too.
static void wake_case(void)
{
	blocked_port = own_port();
	pthread_t receiver;
	check(pthread_create(&receiver, NULL, blocked_receiver, NULL) == 0, "create blocked receiver");
	usleep(100000);
	uint32_t status;
	kern_return_t kr = send_stamp(blocked_port, 0, &status);
	check(kr == KERN_SUCCESS, "send with message id 0 succeeds");
	check(status == 0, "server answers a send with message id 0");
	pthread_join(receiver, NULL);
	check(blocked_result == KERN_SUCCESS && blocked_id == 0, "blocked receiver gets the served send");
	mach_port_destruct(mach_task_self(), blocked_port, -1, 0);
}

// The mk_timer calls of libsystem_kernel. The SDK has no header for them.
extern mach_port_name_t mk_timer_create(void);
extern kern_return_t mk_timer_destroy(mach_port_name_t name);
extern kern_return_t mk_timer_arm(mach_port_name_t name, uint64_t expire_time);

static uint64_t milliseconds(void)
{
	mach_timebase_info_data_t timebase;
	mach_timebase_info(&timebase);
	return mach_absolute_time() * timebase.numer / timebase.denom / 1000000;
}

typedef struct {
	mach_port_t port;
	mach_msg_option_t extra;
	mach_msg_timeout_t timeout;
	int jump;
	kern_return_t result;
	uint32_t status;
	mach_msg_id_t id;
	mach_port_t local;
	uint64_t body;
	uint64_t elapsed;
	volatile int started;
	volatile int jumped;
} block_t;

static sigjmp_buf block_jump;
static volatile int alarm_count;
static volatile kern_return_t alarm_call;

static void alarm_handler(int signal)
{
	(void)signal;
	// A port call in the handler uses the area of a thread that waits in a receive.
	mach_port_t port = 0;
	alarm_call = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	if (alarm_call == KERN_SUCCESS) mach_port_destroy(mach_task_self(), port);
	alarm_count++;
}

static void jump_handler(int signal)
{
	(void)signal;
	siglongjmp(block_jump, 1);
}

static void *block_receiver(void *argument)
{
	block_t *block = argument;
	receive_buffer_t in;
	memset(&in, 0, sizeof in);
	if (block->jump && sigsetjmp(block_jump, 1) != 0) {
		// The same thread waits again. A served answer shows that the area is free.
		__atomic_store_n(&block->jumped, 1, __ATOMIC_RELEASE);
		memset(&in, 0, sizeof in);
		uint32_t again = request_number();
		block->result = mach_msg(&in.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof in, block->port, 2000, MACH_PORT_NULL);
		block->status = call_status(again);
		block->id = in.header.msgh_id;
		return NULL;
	}
	uint32_t before = request_number();
	uint64_t start = milliseconds();
	__atomic_store_n(&block->started, 1, __ATOMIC_RELEASE);
	block->result = mach_msg(&in.header, MACH_RCV_MSG | block->extra, 0, sizeof in, block->port, block->timeout, MACH_PORT_NULL);
	block->status = call_status(before);
	block->elapsed = milliseconds() - start;
	block->id = in.header.msgh_id;
	block->local = in.header.msgh_local_port;
	block->body = in.simple.body;
	return NULL;
}

static pthread_t start_receiver(block_t *block)
{
	pthread_t thread;
	block->started = 0;
	check(pthread_create(&thread, NULL, block_receiver, block) == 0, "create a blocked receiver");
	while (!__atomic_load_n(&block->started, __ATOMIC_ACQUIRE)) usleep(1000);
	usleep(100000);
	return thread;
}

typedef struct {
	mach_port_t port;
	kern_return_t result;
} sender_t;

static void *blocked_sender(void *argument)
{
	sender_t *sender = argument;
	simple_message_t message;
	memset(&message, 0, sizeof message);
	message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	message.header.msgh_size = sizeof message;
	message.header.msgh_remote_port = sender->port;
	message.header.msgh_id = 4172;
	sender->result = mach_msg(&message.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof message, 0, MACH_PORT_NULL, 2000, MACH_PORT_NULL);
	return NULL;
}

// Receives that wait. The server answers the wait and the shim sleeps until a message or a deadline.
static void block_cases(void)
{
	mach_port_t task = mach_task_self();
	block_t block;
	receive_buffer_t in;
	uint32_t status;

	memset(&block, 0, sizeof block);
	block.port = own_port();
	pthread_t thread = start_receiver(&block);
	check(send_body(block.port, 4161, 61) == KERN_SUCCESS, "send to a blocked receiver");
	pthread_join(thread, NULL);
	printf("blocked receive %#x, status %u, id %d\n", block.result, block.status, block.id);
	check(block.result == KERN_SUCCESS && block.id == 4161 && block.body == 61, "blocked receive gets the message");
	check(block.status == 0, "server answers the blocked receive");

	memset(&in, 0, sizeof in);
	uint32_t before = request_number();
	uint64_t start = milliseconds();
	kern_return_t kr = mach_msg(&in.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof in, block.port, 200, MACH_PORT_NULL);
	uint64_t elapsed = milliseconds() - start;
	status = call_status(before);
	printf("timed receive %#x after %llu ms, status %u\n", kr, (unsigned long long)elapsed, status);
	check(kr == MACH_RCV_TIMED_OUT && elapsed >= 180 && elapsed <= 400, "receive with a 200 ms timeout times out");
	check(status == 0, "server answers the timed out wait");

	mach_port_t set = 0, first = own_port(), second = own_port();
	check(mach_port_allocate(task, MACH_PORT_RIGHT_PORT_SET, &set) == KERN_SUCCESS &&
	    mach_port_insert_member(task, first, set) == KERN_SUCCESS && mach_port_insert_member(task, second, set) == KERN_SUCCESS,
	    "make a set to wait on");
	memset(&block, 0, sizeof block);
	block.port = set;
	thread = start_receiver(&block);
	check(send_body(second, 4162, 62) == KERN_SUCCESS, "send to a member of a waited set");
	pthread_join(thread, NULL);
	check(block.result == KERN_SUCCESS && block.id == 4162 && block.local == second, "blocked set receive gets the member message");
	check(block.status == 0, "server answers the blocked set receive");

	mach_port_t timer = mk_timer_create();
	check(timer != MACH_PORT_NULL && mach_port_insert_member(task, timer, set) == KERN_SUCCESS, "put a timer in the set");
	mach_timebase_info_data_t timebase;
	mach_timebase_info(&timebase);
	start = milliseconds();
	check(mk_timer_arm(timer, mach_absolute_time() + 100000000ULL * timebase.denom / timebase.numer) == KERN_SUCCESS, "arm the timer");
	memset(&in, 0, sizeof in);
	before = request_number();
	kr = mach_msg(&in.header, MACH_RCV_MSG, 0, sizeof in, set, 0, MACH_PORT_NULL);
	elapsed = milliseconds() - start;
	status = call_status(before);
	printf("timer receive %#x after %llu ms, local %#x, status %u\n", kr, (unsigned long long)elapsed, in.header.msgh_local_port, status);
	check(kr == KERN_SUCCESS && in.header.msgh_local_port == timer && elapsed >= 80 && elapsed <= 1000, "timer wakes a blocked set receive");
	check(status == 0, "server answers the timer receive");
	mk_timer_destroy(timer);
	mach_port_destroy(task, set);
	mach_port_destruct(task, first, -1, 0);
	mach_port_destruct(task, second, -1, 0);

	memset(&block, 0, sizeof block);
	block.port = own_port();
	block.extra = MACH_RCV_INTERRUPT;
	thread = start_receiver(&block);
	mach_port_t thread_port = pthread_mach_thread_np(thread);
	check(thread_abort(thread_port) == KERN_SUCCESS, "abort a blocked receiver");
	pthread_join(thread, NULL);
	printf("aborted receive %#x, status %u\n", block.result, block.status);
	check(block.result == MACH_RCV_INTERRUPTED, "abort interrupts a receive with MACH_RCV_INTERRUPT");

	mach_port_t port = block.port;
	memset(&block, 0, sizeof block);
	block.port = port;
	thread = start_receiver(&block);
	check(thread_abort(pthread_mach_thread_np(thread)) == KERN_SUCCESS, "abort a plain blocked receiver");
	usleep(100000);
	check(send_body(port, 4163, 63) == KERN_SUCCESS, "send after the abort");
	pthread_join(thread, NULL);
	check(block.result == KERN_SUCCESS && block.id == 4163, "plain receive retries after the abort");

	struct sigaction action;
	memset(&action, 0, sizeof action);
	action.sa_handler = alarm_handler;
	sigaction(SIGALRM, &action, NULL);
	memset(&block, 0, sizeof block);
	block.port = port;
	thread = start_receiver(&block);
	pthread_kill(thread, SIGALRM);
	usleep(100000);
	check(send_body(port, 4164, 64) == KERN_SUCCESS, "send after the signal");
	pthread_join(thread, NULL);
	printf("receive after a signal %#x, status %u, handler runs %d, handler call %#x\n", block.result, block.status, alarm_count, alarm_call);
	check(alarm_count == 1 && alarm_call == KERN_SUCCESS, "signal handler runs during a blocked receive");
	check(block.result == KERN_SUCCESS && block.id == 4164, "receive gets its message after the signal");
	check(block.status == 0, "server answers the receive after the signal");

	action.sa_handler = jump_handler;
	sigaction(SIGALRM, &action, NULL);
	memset(&block, 0, sizeof block);
	block.port = port;
	block.jump = 1;
	thread = start_receiver(&block);
	pthread_kill(thread, SIGALRM);
	for (int i = 0; i < 2000 && !__atomic_load_n(&block.jumped, __ATOMIC_ACQUIRE); i++) usleep(1000);
	check(block.jumped, "siglongjmp leaves a blocked receive");
	usleep(100000);
	check(send_body(port, 4165, 65) == KERN_SUCCESS, "send after the siglongjmp");
	pthread_join(thread, NULL);
	action.sa_handler = SIG_DFL;
	sigaction(SIGALRM, &action, NULL);
	printf("receive after siglongjmp %#x, status %u\n", block.result, block.status);
	check(block.result == KERN_SUCCESS && block.id == 4165, "receive after the siglongjmp gets its message");
	check(block.status == 0, "server answers the receive after the siglongjmp");
	mach_port_destruct(task, port, -1, 0);

	// A served receive makes room in a full queue and wakes a waiting sender.
	mach_port_options_t options;
	memset(&options, 0, sizeof options);
	options.flags = MPO_INSERT_SEND_RIGHT | MPO_QLIMIT;
	options.mpl.mpl_qlimit = 1;
	port = 0;
	check(mach_port_construct(task, &options, 0, &port) == KERN_SUCCESS, "construct a port with one slot");
	check(send_body(port, 4171, 71) == KERN_SUCCESS, "fill the queue");
	sender_t sender = { .port = port };
	pthread_t sending;
	check(pthread_create(&sending, NULL, blocked_sender, &sender) == 0, "create a blocked sender");
	usleep(100000);
	kr = receive_status(&in, sizeof in, port, 0, &status);
	check(kr == KERN_SUCCESS && in.header.msgh_id == 4171 && status == 0, "served receive takes the first message");
	pthread_join(sending, NULL);
	printf("blocked send %#x\n", sender.result);
	check(sender.result == KERN_SUCCESS, "served receive wakes the waiting sender");
	kr = receive_status(&in, sizeof in, port, 0, &status);
	check(kr == KERN_SUCCESS && in.header.msgh_id == 4172, "receive the message of the woken sender");
	mach_port_destruct(task, port, -1, 0);

	// A served receive drops a message that holds the only send right of a port, which then has no senders.
	mach_port_t watched = 0, notices = own_port(), previous = MACH_PORT_NULL;
	port = own_port();
	check(mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &watched) == KERN_SUCCESS, "allocate a watched port");
	check(mach_port_request_notification(task, watched, MACH_NOTIFY_NO_SENDERS, 0, notices, MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous) == KERN_SUCCESS,
	    "request a no-senders notification");
	simple_message_t message;
	memset(&message, 0, sizeof message);
	message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND);
	message.header.msgh_size = sizeof message;
	message.header.msgh_remote_port = port;
	message.header.msgh_local_port = watched;
	message.header.msgh_id = 4173;
	check(send_only(&message.header, sizeof message, &status) == KERN_SUCCESS, "send a message with a send right");
	kr = receive_status(&in, sizeof(simple_message_t), port, 0, &status);
	printf("dropping receive %#x, status %u\n", kr, status);
	check(kr == MACH_RCV_TOO_LARGE && status == 0, "served receive drops the message");
	kr = receive_status(&in, sizeof in, notices, 0, &status);
	printf("notice receive %#x, id %d\n", kr, in.header.msgh_id);
	check(kr == KERN_SUCCESS && in.header.msgh_id == MACH_NOTIFY_NO_SENDERS, "the drop sends a no-senders notification");
	mach_port_destruct(task, port, -1, 0);
	mach_port_destroy(task, watched);
	mach_port_destruct(task, notices, -1, 0);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	// Only the latency case, with any shim version, so that the trap path gives a baseline.
	if (argc > 1 && strcmp(argv[1], "latency_gap") == 0) {
		mach_timebase_info_data_t base;
		mach_timebase_info(&base);
		gap_ticks = 1000000ULL * base.denom / base.numer;
		latency_case();
		printf("latency done, failures %d\n", failures);
		return failures != 0;
	}
	if (argc > 1 && strcmp(argv[1], "latency") == 0) {
		send_time_case();
		latency_case();
		printf("latency done, failures %d\n", failures);
		fflush(stdout);
		return failures != 0;
	}
	if (brackish_shim_version != 10) {
		printf("FAIL shim version %u\n", brackish_shim_version);
		return 1;
	}
	Dl_info shim_image, port_image;
	int found = dladdr((const void *)&brackish_shim_version, &shim_image) && dladdr((const void *)mach_port_insert_member, &port_image);
	check(found && strcmp(shim_image.dli_fname, port_image.dli_fname) == 0, "mach_port_insert_member comes from the shim image");
	Dl_info message_image;
	check(dladdr((const void *)mach_msg, &message_image) && strcmp(shim_image.dli_fname, message_image.dli_fname) == 0, "mach_msg comes from the shim image");

	mach_port_t probe = 0;
	check(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &probe) == KERN_SUCCESS, "first allocate");
	mach_port_destroy(mach_task_self(), probe);
	check_area("main");
	port_cases("main");
	send_cases("main");
	receive_cases("main");
	wake_case();
	block_cases();
	latency_case();
	uint64_t main_slot = tsd_slot();

	pthread_t thread;
	check(pthread_create(&thread, NULL, thread_main, NULL) == 0, "create thread");
	pthread_join(thread, NULL);
	check(thread_failures == 0, "thread results");
	check(thread_slot != 0 && thread_slot != UINT64_MAX && thread_slot != main_slot, "thread has its own slot");

	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		int before = failures;
		port_cases("child");
		send_cases("child");
		receive_cases("child");
		check_area("child");
		check(tsd_slot() != main_slot, "child registers again");
		_exit(failures != before);
	}
	int status = 0;
	check(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "child results");

	// A task port that is not mach_task_self(). The trap path decides the result, so the MIG fallback runs only if it returns MACH_SEND_INVALID_DEST.
	fflush(stdout);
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
