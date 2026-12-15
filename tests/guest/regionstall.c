// regionstall.c - mach_vm_region cost in a process with many mappings
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// usage: regionstall [maps]
// A call must not cost more in a process with thousands of mappings than in a small one.

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

// Walk the whole address space. Returns the region count and the time of one call.
static int walk(double *each)
{
	mach_vm_address_t address = 0;
	int regions = 0;
	double begin = now();

	for (;;) {
		mach_vm_size_t size = 0;
		vm_region_basic_info_data_64_t info;
		mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
		mach_port_t object;

		if (mach_vm_region(mach_task_self(), &address, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
		                   &count, &object) != KERN_SUCCESS)
			break;
		regions++;
		address += size;
	}
	*each = (now() - begin) / regions * 1e6;
	return regions;
}

int main(int argc, char **argv)
{
	int maps = argc > 1 ? atoi(argv[1]) : 2000;
	const size_t block = 65536;
	double quiet, busy;
	int failures = 0;

	if (maps < 100)
		return 2;
	int before = walk(&quiet);
	// Unmap every second block so that no two mappings merge.
	char *base = mmap(NULL, (size_t)maps * 2 * block, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	if (base == MAP_FAILED)
		return 1;
	for (int i = 0; i < maps; i++)
		munmap(base + ((size_t)i * 2 + 1) * block, block);
	int after = walk(&busy);

	if (after < before + maps / 2) {
		printf("FAIL regions %d, want at least %d\n", after, before + maps / 2);
		failures++;
	}
	if (busy > 3 * quiet) {
		printf("FAIL a call costs %.1f us with %d regions, %.1f us with %d\n", busy, after, quiet, before);
		failures++;
	}
	printf("maps %d: %d regions at %.1f us each, %d regions at %.1f us each, failures %d\n", maps, before, quiet,
	       after, busy, failures);
	return failures == 0 ? 0 : 1;
}
