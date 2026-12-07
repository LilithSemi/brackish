// hello_volume_space.c - statfs, getfsstat and getattrlist agree on the root and the home volume
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <unistd.h>

struct space_reply {
	uint32_t length;
	off_t size;
	off_t available;
	attrreference_t mount_point;
	char text[1024];
} __attribute__((packed));

static int check(const char *path, int must_be_own_volume)
{
	struct statfs fs;
	if (statfs(path, &fs) != 0) {
		perror(path);
		return 1;
	}
	struct attrlist request = {
		.bitmapcount = ATTR_BIT_MAP_COUNT,
		.volattr = ATTR_VOL_INFO | ATTR_VOL_SIZE | ATTR_VOL_SPACEAVAIL | ATTR_VOL_MOUNTPOINT,
	};
	struct space_reply reply;
	if (getattrlist(path, &request, &reply, sizeof(reply), 0) != 0) {
		perror("getattrlist");
		return 1;
	}
	const char *point = (const char *)&reply + offsetof(struct space_reply, mount_point) + reply.mount_point.attr_dataoffset;
	if (strcmp(point, fs.f_mntonname) != 0) {
		fprintf(stderr, "%s: mount point %s vs %s\n", path, point, fs.f_mntonname);
		return 1;
	}
	off_t from_statfs = (off_t)fs.f_bavail * fs.f_bsize;
	off_t delta = reply.available > from_statfs ? reply.available - from_statfs : from_statfs - reply.available;
	if (reply.size <= 0 || delta > reply.size / 100) {
		fprintf(stderr, "%s: available %lld vs %lld\n", path, (long long)reply.available, (long long)from_statfs);
		return 1;
	}
	if (must_be_own_volume && strcmp(fs.f_mntonname, path) != 0) {
		fprintf(stderr, "%s: on %s\n", path, fs.f_mntonname);
		return 1;
	}
	printf("%s: %s size %lld available %lld\n", path, fs.f_mntonname, (long long)reply.size, (long long)reply.available);
	return 0;
}

int main(void)
{
	if (check("/", 0))
		return 1;
	int count = getfsstat(NULL, 0, MNT_NOWAIT);
	struct statfs *all = calloc((size_t)count, sizeof(*all));
	if (count < 2 || getfsstat(all, count * (int)sizeof(*all), MNT_NOWAIT) != count) {
		fprintf(stderr, "getfsstat %d\n", count);
		return 1;
	}
	if (strcmp(all[0].f_mntonname, "/") != 0) {
		fprintf(stderr, "first mount %s\n", all[0].f_mntonname);
		return 1;
	}
	for (int i = 0; i < count; i++)
		for (int j = i + 1; j < count; j++)
			if (memcmp(&all[i].f_fsid, &all[j].f_fsid, sizeof(all[i].f_fsid)) == 0) {
				fprintf(stderr, "%s and %s share an fsid\n", all[i].f_mntonname, all[j].f_mntonname);
				return 1;
			}
	const char *home = getenv("HOME");
	if (home && strncmp(home, "/Users/", 7) == 0) {
		struct statfs root, here;
		// The home is its own volume only when the host home is on another disk.
		if (statfs("/", &root) == 0 && statfs(home, &here) == 0 &&
		    memcmp(&root.f_fsid, &here.f_fsid, sizeof(root.f_fsid)) != 0) {
			if (check(home, 1))
				return 1;
			int listed = 0;
			for (int i = 0; i < count; i++)
				listed |= strcmp(all[i].f_mntonname, home) == 0;
			if (!listed) {
				fprintf(stderr, "%s not in getfsstat\n", home);
				return 1;
			}
		} else if (check(home, 0)) {
			return 1;
		}
	}
	puts("PASS");
	return 0;
}
