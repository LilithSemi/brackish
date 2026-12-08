// hello_fileport.c - a file descriptor crosses to another process as a fileport, once in a port descriptor and
// once in an out-of-line port array like libxpc sends it
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

// declared by hand: the test builds without an SDK
typedef unsigned int mach_port_t, mach_msg_bits_t, mach_msg_size_t, mach_msg_option_t, mach_msg_timeout_t;
typedef int kern_return_t, mach_msg_id_t;
typedef struct {
	mach_msg_bits_t bits;
	mach_msg_size_t size;
	mach_port_t remote, local, voucher;
	mach_msg_id_t id;
} mach_msg_header_t;
extern mach_port_t mach_task_self_;
kern_return_t mach_port_allocate(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, int);
kern_return_t mach_port_mod_refs(mach_port_t, mach_port_t, int, int);
kern_return_t task_set_special_port(mach_port_t, int, mach_port_t);
kern_return_t task_get_special_port(mach_port_t, int, mach_port_t *);
kern_return_t mach_msg(mach_msg_header_t *, mach_msg_option_t, mach_msg_size_t, mach_msg_size_t, mach_port_t,
                       mach_msg_timeout_t, mach_port_t);
int fileport_makeport(int, mach_port_t *);
int fileport_makefd(mach_port_t);
int open(const char *, int, ...);
long read(int, void *, unsigned long);
long lseek(int, long, int);
long write(int, const void *, unsigned long);
int close(int);
int fork(void);
int waitpid(int, int *, int);
int printf(const char *, ...);

struct port_message {
	mach_msg_header_t h;
	unsigned int count;
	mach_port_t name;
	unsigned int pad;
	unsigned short pad2;
	unsigned char disposition, type;
};
struct __attribute__((packed)) array_message {
	mach_msg_header_t h;
	unsigned int count;
	mach_port_t *address;
	unsigned char deallocate, copy, disposition, type;
	unsigned int length;
};
union received {
	struct port_message port;
	struct array_message array;
	char buffer[128];
};

static int make_fileport(const char *path, const char *text, mach_port_t *port)
{
	int fd = open(path, 0x0002 | 0x0200 | 0x0400, 0644); // O_RDWR | O_CREAT | O_TRUNC
	if (fd < 0 || write(fd, text, 8) != 8) return -1;
	return fileport_makeport(fd, port);
}

static int check_file(int fd, const char *text)
{
	char data[16] = { 0 };
	if (fd < 0) return 0;
	lseek(fd, 0, 0);
	long n = read(fd, data, 8);
	close(fd);
	return n == 8 && __builtin_memcmp(data, text, 8) == 0;
}

int main(void)
{
	mach_port_t service;

	mach_port_allocate(mach_task_self_, 1, &service);
	mach_port_insert_right(mach_task_self_, service, service, 20); // MAKE_SEND
	task_set_special_port(mach_task_self_, 4, service); // TASK_BOOTSTRAP_PORT
	int child = fork();
	if (child == 0) {
		mach_port_t bootstrap = 0, first = 0, second = 0;
		task_get_special_port(mach_task_self_, 4, &bootstrap);
		if (make_fileport("/private/tmp/fileport-one", "fileone!", &first) != 0) return 4;
		if (make_fileport("/private/tmp/fileport-two", "filetwo!", &second) != 0) return 5;
		struct port_message one = { { 19 | 0x80000000u, sizeof(one), bootstrap, 0, 0, 77 }, 1, first, 0, 0, 17, 0 }; // MOVE_SEND
		kern_return_t kr1 = mach_msg(&one.h, 1, sizeof(one), 0, 0, 0, 0);
		// libxpc holds one extra send right and moves it with the array
		kern_return_t kr2 = mach_port_mod_refs(mach_task_self_, second, 0, 1); // MACH_PORT_RIGHT_SEND
		mach_port_t names[1] = { second };
		struct array_message two = { { 19 | 0x80000000u, sizeof(two), bootstrap, 0, 0, 78 }, 1, names, 0, 0, 17, 2, 1 }; // MOVE_SEND, OOL ports
		kern_return_t kr3 = mach_msg(&two.h, 1, sizeof(two), 0, 0, 0, 0);
		printf("child: sent port %x (kr %x), array %x (refs kr %x, kr %x)\n", first, kr1, second, kr2, kr3);
		return kr1 == 0 && kr2 == 0 && kr3 == 0 ? 0 : 3;
	}
	union received in;
	kern_return_t kr1 = mach_msg(&in.port.h, 2 | 0x100, 0, sizeof(in), service, 10000, 0);
	int ok1 = kr1 == 0 && check_file(fileport_makefd(in.port.name), "fileone!");
	printf("parent: port message kr %x, id %d, port %x, file %d\n", kr1, in.port.h.id, in.port.name, ok1);
	kern_return_t kr2 = mach_msg(&in.array.h, 2 | 0x100, 0, sizeof(in), service, 10000, 0);
	int ok2 = kr2 == 0 && in.array.count == 1 && check_file(fileport_makefd(in.array.address[0]), "filetwo!");
	printf("parent: array message kr %x, id %d, file %d\n", kr2, in.array.h.id, ok2);
	int status = 0;
	waitpid(child, &status, 0);
	printf("parent: child exited %d\n", (status >> 8) & 0xff);
	return ok1 && ok2 && ((status >> 8) & 0xff) == 0 ? 0 : 2;
}
