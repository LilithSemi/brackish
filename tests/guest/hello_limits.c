// hello_limits.c - hw.ncpu and hw.memsize match the limits of the instance
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <stdio.h>
#include <stdlib.h>
#include <sys/sysctl.h>

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: hello_limits <ncpu> <memsize bytes>\n");
		return 2;
	}
	int ncpu = 0;
	size_t size = sizeof(ncpu);
	if (sysctlbyname("hw.ncpu", &ncpu, &size, NULL, 0) != 0) {
		perror("hw.ncpu");
		return 1;
	}
	unsigned long long memory = 0;
	size = sizeof(memory);
	if (sysctlbyname("hw.memsize", &memory, &size, NULL, 0) != 0) {
		perror("hw.memsize");
		return 1;
	}
	printf("ncpu %d memsize %llu\n", ncpu, memory);
	if (ncpu != atoi(argv[1])) {
		fprintf(stderr, "ncpu %d want %s\n", ncpu, argv[1]);
		return 1;
	}
	if (memory != strtoull(argv[2], NULL, 10)) {
		fprintf(stderr, "memsize %llu want %s\n", memory, argv[2]);
		return 1;
	}
	puts("PASS");
	return 0;
}
