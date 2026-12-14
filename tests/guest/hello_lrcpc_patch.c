// hello_lrcpc_patch.c - ldapur and stlur give the right values, and after the first run a site is a branch.
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
//
// With the argument "expect-patch" the host has no LRCPC2 and every site must be patched.

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

// ldapur x0, [x0, #8]
__attribute__((noinline)) static uint64_t load_acquire(uint64_t *base)
{
	register uint64_t *x0 __asm__("x0") = base;
	__asm__ volatile(".globl _site_load\n_site_load: .inst 0xd9408000" : "+r"(x0) : : "memory");
	return (uint64_t)x0;
}

// stlur x1, [x0, #16]
__attribute__((noinline)) static void store_release(uint64_t *base, uint64_t value)
{
	register uint64_t *x0 __asm__("x0") = base;
	register uint64_t x1 __asm__("x1") = value;
	__asm__ volatile(".globl _site_store\n_site_store: .inst 0xd9010001" : : "r"(x0), "r"(x1) : "memory");
}

// ldapur x0, [x0, #24]. Only the child runs it.
__attribute__((noinline)) static uint64_t load_third(uint64_t *base)
{
	register uint64_t *x0 __asm__("x0") = base;
	__asm__ volatile(".globl _site_third\n_site_third: .inst 0xd9418000" : "+r"(x0) : : "memory");
	return (uint64_t)x0;
}

extern const uint32_t site_load[], site_store[], site_third[];

static int is_branch(const uint32_t *site)
{
	return (*(const volatile uint32_t *)site & 0xfc000000) == 0x14000000;
}

static uintptr_t target(const uint32_t *site)
{
	int32_t offset = (int32_t)(*(const volatile uint32_t *)site << 6) >> 6;
	return (uintptr_t)site + (intptr_t)offset * 4;
}

static const uint64_t magic = 0x5a5a5a5a5a5a5a5aull;

static int check_cell(uint64_t i, uint64_t id)
{
	uint64_t cell[4] = { magic, i * 7 + id, 0, i * 13 + id };
	store_release(cell, i * 11 + id + 1);
	return cell[0] != magic || cell[1] != i * 7 + id || cell[2] != i * 11 + id + 1 || cell[3] != i * 13 + id ||
		load_acquire(cell) != i * 7 + id;
}

static void *worker(void *arg)
{
	for (uint64_t i = 0; i < 20000; i++) {
		if (check_cell(i, (uintptr_t)arg))
			return (void *)1;
	}
	return 0;
}

static int child_main(int expect)
{
	// The sites that the parent patched work here, and the third site traps for the first time.
	if (expect && (!is_branch(site_load) || !is_branch(site_store))) {
		puts("child: inherited site not patched");
		return 1;
	}
	if (is_branch(site_third)) {
		puts("child: third site patched before its first run");
		return 2;
	}
	if (worker((void *)9) != 0) {
		puts("child: wrong values at inherited sites");
		return 3;
	}
	uint64_t cell[4] = { 0, 0, 0, 0x1234 };
	if (load_third(cell) != 0x1234) {
		puts("child: wrong value at third site");
		return 4;
	}
	if (expect && !is_branch(site_third)) {
		puts("child: third site not patched");
		return 5;
	}
	// The child must reuse the island of the parent, so that both targets are in the same page.
	if (expect && (target(site_third) >> 12) != (target(site_load) >> 12)) {
		puts("child: third site uses another island");
		return 6;
	}
	return 0;
}

// Unmapping the island puts the original words back, and the sites patch again on the next run.
static int unmap_island(int expect)
{
	if (!is_branch(site_load))
		return expect ? 20 : 0;
	uintptr_t page = target(site_load) & ~(uintptr_t)0x3fff;
	if (munmap((void *)page, 0x4000) != 0)
		return 21;
	if (is_branch(site_load) || is_branch(site_store)) {
		puts("hello_lrcpc_patch: sites still branch after the unmap");
		return 22;
	}
	if (check_cell(5, 77)) {
		puts("hello_lrcpc_patch: wrong values after the unmap");
		return 23;
	}
	if (expect && (!is_branch(site_load) || !is_branch(site_store))) {
		puts("hello_lrcpc_patch: sites not patched again");
		return 24;
	}
	// A mapping over the island with MAP_FIXED puts the words back too.
	page = target(site_load) & ~(uintptr_t)0x3fff;
	void *again = mmap((void *)page, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
	if (again == MAP_FAILED)
		return 25;
	if (is_branch(site_load) || is_branch(site_store) || check_cell(6, 78)) {
		puts("hello_lrcpc_patch: sites wrong after the mapping over the island");
		return 26;
	}
	// A protection change puts them back as well.
	if (expect && (!is_branch(site_load) || !is_branch(site_store)))
		return 27;
	page = target(site_load) & ~(uintptr_t)0x3fff;
	if (mprotect((void *)page, 0x4000, PROT_READ) != 0)
		return 28;
	if (is_branch(site_load) || is_branch(site_store) || check_cell(7, 79)) {
		puts("hello_lrcpc_patch: sites wrong after the protection change");
		return 29;
	}
	return 0;
}

int main(int argc, char **argv)
{
	int expect = argc > 1 && strcmp(argv[1], "expect-patch") == 0;
	pthread_t threads[4];
	for (uintptr_t i = 0; i < 4; i++)
		pthread_create(&threads[i], 0, worker, (void *)i);
	int failed = 0;
	for (int i = 0; i < 4; i++) {
		void *result;
		pthread_join(threads[i], &result);
		failed |= result != 0;
	}
	printf("hello_lrcpc_patch: values %s, load site %s, store site %s\n", failed ? "wrong" : "ok",
		is_branch(site_load) ? "patched" : "original", is_branch(site_store) ? "patched" : "original");
	if (failed)
		return 1;
	if (expect && (!is_branch(site_load) || !is_branch(site_store))) {
		puts("hello_lrcpc_patch: sites not patched");
		return 2;
	}
	if (is_branch(site_third)) {
		puts("hello_lrcpc_patch: third site patched before its first run");
		return 3;
	}
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		int code = child_main(expect);
		fflush(stdout);
		_exit(code);
	}
	int status;
	waitpid(child, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return 10 + (WIFEXITED(status) ? WEXITSTATUS(status) : 99);
	// The child patched its own copy of the page.
	if (is_branch(site_third))
		return 4;
	return unmap_island(expect);
}
