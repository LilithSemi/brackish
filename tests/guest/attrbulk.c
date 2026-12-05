// attrbulk.c - getattrlistbulk: names, types and access of a directory, a resumed read and a buffer that is too small
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(ok, what) do { if (ok) printf("ok %s\n", what); else { printf("FAIL %s\n", what); failures++; } } while (0)

struct seen {
	char name[32];
	uint32_t type;
	uint32_t access;
};

// one entry: length, returned set, name reference, object type, user access
static int parse(const uint8_t *entry, struct seen *out)
{
	uint32_t length, type, access;
	int32_t offset;
	uint32_t name_length;

	memcpy(&length, entry, 4);
	memcpy(&offset, entry + 4 + sizeof(attribute_set_t), 4);
	memcpy(&name_length, entry + 4 + sizeof(attribute_set_t) + 4, 4);
	memcpy(&type, entry + 4 + sizeof(attribute_set_t) + 8, 4);
	memcpy(&access, entry + 4 + sizeof(attribute_set_t) + 12, 4);
	if (name_length == 0 || name_length > sizeof(out->name))
		return -1;
	memcpy(out->name, entry + 4 + sizeof(attribute_set_t) + offset, name_length);
	out->type = type;
	out->access = access;
	return (int)length;
}

static int collect(int fd, struct attrlist *list, size_t buffer_size, struct seen *seen, int limit)
{
	uint8_t *buffer = malloc(buffer_size);
	int total = 0;

	for (;;) {
		int count = getattrlistbulk(fd, list, buffer, buffer_size, 0);
		const uint8_t *at = buffer;

		if (count < 0) {
			free(buffer);
			return -errno;
		}
		if (count == 0)
			break;
		for (int i = 0; i < count; i++) {
			int length;

			if (total == limit || (length = parse(at, &seen[total])) < 0) {
				free(buffer);
				return -EINVAL;
			}
			at += length;
			total++;
		}
	}
	free(buffer);
	return total;
}

static const struct seen *find(const struct seen *seen, int count, const char *name)
{
	for (int i = 0; i < count; i++) {
		if (strcmp(seen[i].name, name) == 0)
			return &seen[i];
	}
	return NULL;
}

int main(void)
{
	char dir[] = "/tmp/attrbulk.XXXXXX";
	char path[64];
	struct attrlist list = { .bitmapcount = ATTR_BIT_MAP_COUNT };
	struct seen seen[16];
	int fd, count;

	if (!mkdtemp(dir))
		return 2;
	for (int i = 0; i < 5; i++) {
		snprintf(path, sizeof(path), "%s/file%d", dir, i);
		fd = open(path, O_WRONLY | O_CREAT, 0644);
		if (fd < 0)
			return 3;
		write(fd, "x", 1);
		close(fd);
	}
	snprintf(path, sizeof(path), "%s/sub", dir);
	if (mkdir(path, 0755) != 0)
		return 4;

	list.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_USERACCESS;
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return 5;
	count = collect(fd, &list, 4096, seen, 16);
	CHECK(count == 6, "all entries come back and . and .. do not");
	CHECK(find(seen, count, "file3") && find(seen, count, "file3")->type == 1, "regular file type");
	CHECK(find(seen, count, "sub") && find(seen, count, "sub")->type == 2, "directory type");
	CHECK(find(seen, count, "file0") && (find(seen, count, "file0")->access & 6) == 6, "owner read and write access");
	close(fd);

	// a buffer for about one entry: each call must resume after the last entry that was returned
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	count = collect(fd, &list, 96, seen, 16);
	CHECK(count == 6, "small buffer reads every entry once");
	for (int i = 0; i < count && count == 6; i++) {
		for (int j = i + 1; j < count; j++) {
			if (strcmp(seen[i].name, seen[j].name) == 0) {
				CHECK(0, "no entry repeats");
				i = count;
				break;
			}
		}
	}
	close(fd);

	fd = open(dir, O_RDONLY | O_DIRECTORY);
	{
		uint8_t tiny[16];

		errno = 0;
		CHECK(getattrlistbulk(fd, &list, tiny, sizeof(tiny), 0) < 0 && errno == ERANGE, "buffer smaller than one entry is ERANGE");
	}
	close(fd);

	// the name and returned set are required
	list.commonattr = ATTR_CMN_OBJTYPE;
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	{
		uint8_t buffer[256];

		errno = 0;
		CHECK(getattrlistbulk(fd, &list, buffer, sizeof(buffer), 0) < 0 && errno == EINVAL, "a request without name is EINVAL");
	}
	close(fd);

	for (int i = 0; i < 5; i++) {
		snprintf(path, sizeof(path), "%s/file%d", dir, i);
		unlink(path);
	}
	snprintf(path, sizeof(path), "%s/sub", dir);
	rmdir(path);
	rmdir(dir);
	printf("%s\n", failures ? "attrbulk failed" : "attrbulk done");
	return failures ? 1 : 0;
}
