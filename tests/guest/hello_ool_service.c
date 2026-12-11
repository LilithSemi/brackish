// hello_ool_service.c - a compile service round trip: a request with a deallocating out of line buffer and a send-once
// reply right, answered with an out of line buffer
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef unsigned int mach_port_t, mach_msg_bits_t, mach_msg_size_t, mach_msg_option_t, mach_msg_timeout_t;
typedef int kern_return_t, mach_msg_id_t;
typedef unsigned long vm_address_t, vm_size_t;
#pragma pack(4)
typedef struct {
	mach_msg_bits_t bits;
	mach_msg_size_t size;
	mach_port_t remote, local, voucher;
	mach_msg_id_t id;
} mach_msg_header_t;
typedef struct {
	void *address;
	unsigned int deallocate : 8, copy : 8, pad : 8, type : 8;
	mach_msg_size_t size;
} ool_t;
struct request {
	mach_msg_header_t h;
	unsigned int count;
	ool_t payload;
	unsigned int source_length, macros_length;
};
struct reply {
	mach_msg_header_t h;
	unsigned int count;
	ool_t data;
	kern_return_t result;
	char trailer[64];
};
#pragma pack()
extern mach_port_t mach_task_self_;
kern_return_t mach_port_allocate(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, int);
kern_return_t task_set_special_port(mach_port_t, int, mach_port_t);
kern_return_t task_get_special_port(mach_port_t, int, mach_port_t *);
kern_return_t vm_allocate(mach_port_t, vm_address_t *, vm_size_t, int);
kern_return_t vm_deallocate(mach_port_t, vm_address_t, vm_size_t);
kern_return_t mach_msg(mach_msg_header_t *, mach_msg_option_t, mach_msg_size_t, mach_msg_size_t, mach_port_t,
                       mach_msg_timeout_t, mach_port_t);
int fork(void);
int waitpid(int, int *, int);
int printf(const char *, ...);

#define LENGTH 5000

static int client(void)
{
	mach_port_t service = 0, reply = 0;
	vm_address_t buffer = 0;

	task_get_special_port(mach_task_self_, 4, &service);
	mach_port_allocate(mach_task_self_, 1, &reply);
	vm_allocate(mach_task_self_, &buffer, LENGTH, 1);
	for (int i = 0; i < LENGTH; i++) ((char *)buffer)[i] = (char)(i * 7);
	struct { struct request rq; char space[256]; } m = {0};
	m.rq.h.bits = 19 | (21 << 8) | 0x80000000u; // COPY_SEND, MAKE_SEND_ONCE, complex
	m.rq.h.size = sizeof(struct request);
	m.rq.h.remote = service;
	m.rq.h.local = reply;
	m.rq.h.id = 0x4d544301;
	m.rq.count = 1;
	m.rq.payload.address = (void *)buffer;
	m.rq.payload.size = LENGTH;
	m.rq.payload.deallocate = 1;
	m.rq.payload.copy = 1; // MACH_MSG_VIRTUAL_COPY
	m.rq.payload.type = 1; // MACH_MSG_OOL_DESCRIPTOR
	m.rq.source_length = 4000;
	m.rq.macros_length = 1000;
	kern_return_t kr = mach_msg(&m.rq.h, 1, sizeof(struct request), 0, 0, 0, 0);
	printf("client: send %x\n", kr);
	if (kr) return 3;
	struct reply in;
	kr = mach_msg(&in.h, 2, 0, sizeof(in), reply, 0, 0);
	printf("client: receive %x id %x count %u size %u result %d\n", kr, in.h.id, in.count, in.data.size, in.result);
	if (kr || in.h.id != 0x4d544301 + 100 || in.count != 1 || in.data.size != 64 || in.result != 0) return 4;
	return ((char *)in.data.address)[10] == 77 ? 0 : 5;
}

int main(void)
{
	mach_port_t service;

	mach_port_allocate(mach_task_self_, 1, &service);
	mach_port_insert_right(mach_task_self_, service, service, 20); // MAKE_SEND
	task_set_special_port(mach_task_self_, 4, service);
	int child = fork();
	if (child == 0) return client();
	struct { struct request rq; char trailer[64]; } in;
	kern_return_t kr = mach_msg(&in.rq.h, 2, 0, sizeof(in), service, 0, 0);
	const char *payload = in.rq.payload.address;
	printf("server: receive %x id %x size %u count %u first %d\n", kr, in.rq.h.id, in.rq.payload.size, in.rq.count, payload ? payload[1] : -1);
	int ok = kr == 0 && in.rq.payload.size == LENGTH && payload && payload[1] == 7;
	vm_address_t copy = 0;
	struct reply out = {0};
	vm_allocate(mach_task_self_, &copy, 64, 1);
	((char *)copy)[10] = 77;
	out.h.bits = 18 | 0x80000000u; // MOVE_SEND_ONCE, complex
	out.h.size = sizeof(out) - sizeof(out.trailer);
	out.h.remote = in.rq.h.remote;
	out.h.id = in.rq.h.id + 100;
	out.count = 1;
	out.data.address = (void *)copy;
	out.data.size = 64;
	out.data.deallocate = 1;
	out.data.copy = 1;
	out.data.type = 1;
	kern_return_t kr2 = mach_msg(&out.h, 1 | 0x10, out.h.size, 0, 0, 5000, 0);
	printf("server: reply %x\n", kr2);
	int status = 0;
	waitpid(child, &status, 0);
	printf("server: child exited %d\n", (status >> 8) & 0xff);
	return ok && kr2 == 0 && ((status >> 8) & 0xff) == 0 ? 0 : 2;
}
