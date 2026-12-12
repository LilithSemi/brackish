// The socket options and control messages that quic-go uses on UDP sockets: set the options, send a datagram to the
// socket itself over loopback and check the TOS or traffic class, the TTL and the packet info that arrive with it
#define __APPLE_USE_RFC_3542 1
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static int failures;
// Room for the received control data. Zero means the size that quic-go uses.
static socklen_t receive_room, last_room;

static void fail(const char *what)
{
	printf("udp_options: %s: %s\n", what, strerror(errno));
	failures++;
}

static int enable(int fd, int level, int option, const char *what)
{
	int on = 1;
	if (setsockopt(fd, level, option, &on, sizeof(on)) < 0) {
		fail(what);
		return -1;
	}
	return 0;
}

static int flag(int fd, int level, int option, const char *what)
{
	int value = -1;
	socklen_t length = sizeof(value);
	if (getsockopt(fd, level, option, &value, &length) < 0) {
		fail(what);
		return -1;
	}
	return value;
}

struct seen {
	int tos, ttl, info;
	unsigned char info_address[16];
};

static int exchange(int fd, struct sockaddr *address, socklen_t address_length, int level, int tos_type,
	int recv_tos_type, int info_type, int ttl_type, void *info, size_t info_length, int tos, struct seen *seen)
{
	char payload[] = "quic";
	struct iovec vector = { payload, sizeof(payload) };
	union {
		struct cmsghdr align;
		char buffer[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(32)];
	} out;
	struct msghdr message = { .msg_name = address, .msg_namelen = address_length, .msg_iov = &vector, .msg_iovlen = 1 };
	memset(&out, 0, sizeof(out));
	message.msg_control = out.buffer;
	message.msg_controllen = sizeof(out.buffer);
	struct cmsghdr *header = CMSG_FIRSTHDR(&message);
	size_t used = 0;
	if (tos >= 0) {
		header->cmsg_level = level;
		header->cmsg_type = tos_type;
		if (level == IPPROTO_IP) {
			header->cmsg_len = CMSG_LEN(1);
			*(unsigned char *)CMSG_DATA(header) = (unsigned char)tos;
		} else {
			int value = tos;
			header->cmsg_len = CMSG_LEN(sizeof(value));
			memcpy(CMSG_DATA(header), &value, sizeof(value));
		}
		used += CMSG_SPACE(header->cmsg_len - sizeof(struct cmsghdr));
		header = (struct cmsghdr *)((char *)out.buffer + used);
	}
	if (info != NULL) {
		header->cmsg_level = level;
		header->cmsg_type = info_type;
		header->cmsg_len = CMSG_LEN(info_length);
		memcpy(CMSG_DATA(header), info, info_length);
		used += CMSG_SPACE(info_length);
	}
	message.msg_controllen = used;
	if (used == 0)
		message.msg_control = NULL;
	if (sendmsg(fd, &message, 0) < 0) {
		fail("sendmsg");
		return -1;
	}

	char data[32];
	char control[128]; // The size that quic-go uses
	struct iovec in_vector = { data, sizeof(data) };
	struct sockaddr_storage from;
	struct msghdr received = { .msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = &in_vector, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = receive_room ? receive_room : sizeof(control) };
	ssize_t got = recvmsg(fd, &received, 0);
	if (got != (ssize_t)sizeof(payload) || memcmp(data, payload, sizeof(payload)) != 0) {
		printf("udp_options: recvmsg returned %zd\n", got);
		failures++;
		return -1;
	}
	last_room = received.msg_controllen;
	if (received.msg_flags & MSG_CTRUNC) {
		printf("udp_options: control data truncated\n");
		failures++;
	}
	memset(seen, 0, sizeof(*seen));
	seen->tos = seen->ttl = -1;
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&received); c != NULL; c = CMSG_NXTHDR(&received, c)) {
		if (c->cmsg_level != level)
			continue;
		size_t body = c->cmsg_len - CMSG_LEN(0);
		if (c->cmsg_type == recv_tos_type) {
			if (level == IPPROTO_IP && body == 1) {
				seen->tos = *CMSG_DATA(c);
			} else if (level == IPPROTO_IPV6 && body == 4) {
				int value;
				memcpy(&value, CMSG_DATA(c), sizeof(value));
				seen->tos = value;
			} else {
				printf("udp_options: tos message has %zu bytes\n", body);
				failures++;
			}
		} else if (c->cmsg_type == info_type) {
			if (body != info_length) {
				printf("udp_options: packet info has %zu bytes, want %zu\n", body, info_length);
				failures++;
			} else {
				seen->info = 1;
				memcpy(seen->info_address, CMSG_DATA(c), body);
			}
		} else if (c->cmsg_type == ttl_type) {
			seen->ttl = body == 1 ? *CMSG_DATA(c) : -2;
			if (body == 4)
				memcpy(&seen->ttl, CMSG_DATA(c), sizeof(int));
		}
	}
	return 0;
}

static void check_tos(const char *how, const struct seen *seen, int want)
{
	if (seen->tos != want) {
		printf("udp_options: %s: tos 0x%x, want 0x%x\n", how, seen->tos, want);
		failures++;
	}
}

static void ipv4(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return fail("socket"), (void)0;
	struct sockaddr_in address = { .sin_len = sizeof(address), .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	enable(fd, IPPROTO_IP, IP_RECVTOS, "IP_RECVTOS");
	enable(fd, IPPROTO_IP, IP_RECVPKTINFO, "IP_RECVPKTINFO");
	enable(fd, IPPROTO_IP, IP_RECVTTL, "IP_RECVTTL");
	enable(fd, IPPROTO_IP, IP_DONTFRAG, "IP_DONTFRAG");
	if (flag(fd, IPPROTO_IP, IP_DONTFRAG, "get IP_DONTFRAG") == 0) {
		printf("udp_options: IP_DONTFRAG reads back 0\n");
		failures++;
	}
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0)
		return fail("bind"), (void)close(fd);
	socklen_t length = sizeof(address);
	getsockname(fd, (struct sockaddr *)&address, &length);

	struct in_pktinfo info = { .ipi_spec_dst.s_addr = htonl(INADDR_LOOPBACK) };
	struct seen seen;
	if (exchange(fd, (struct sockaddr *)&address, sizeof(address), IPPROTO_IP, IP_TOS, IP_RECVTOS, IP_PKTINFO, IP_RECVTTL, &info,
		    sizeof(info), 0x2a, &seen) == 0) {
		check_tos("ipv4 tos message", &seen, 0x2a);
		if (!seen.info || memcmp(seen.info_address + 8, &(uint32_t){ htonl(INADDR_LOOPBACK) }, 4) != 0) {
			printf("udp_options: ipv4 packet info address is wrong\n");
			failures++;
		}
		if (seen.ttl <= 0) {
			printf("udp_options: ipv4 ttl %d\n", seen.ttl);
			failures++;
		}
	}
	if (exchange(fd, (struct sockaddr *)&address, sizeof(address), IPPROTO_IP, IP_TOS, IP_RECVTOS, IP_PKTINFO, IP_RECVTTL, NULL, sizeof(info),
		    -1, &seen) == 0)
		check_tos("ipv4 default", &seen, 0);
	// Room for exactly the messages that arrived must still hold all of them
	receive_room = last_room;
	if (exchange(fd, (struct sockaddr *)&address, sizeof(address), IPPROTO_IP, IP_TOS, IP_RECVTOS, IP_PKTINFO, IP_RECVTTL, NULL, sizeof(info),
		    -1, &seen) == 0)
		check_tos("ipv4 exact room", &seen, 0);
	receive_room = 0;
	close(fd);
}

static void ipv6(void)
{
	int fd = socket(AF_INET6, SOCK_DGRAM, 0);
	if (fd < 0)
		return fail("socket6"), (void)0;
	struct sockaddr_in6 address = { .sin6_len = sizeof(address), .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
	if (flag(fd, IPPROTO_IPV6, IPV6_V6ONLY, "get IPV6_V6ONLY") < 0)
		failures++;
	enable(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, "IPV6_RECVTCLASS");
	enable(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, "IPV6_RECVPKTINFO");
	enable(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, "IPV6_RECVHOPLIMIT");
	enable(fd, IPPROTO_IPV6, IPV6_DONTFRAG, "IPV6_DONTFRAG");
	if (flag(fd, IPPROTO_IPV6, IPV6_DONTFRAG, "get IPV6_DONTFRAG") == 0) {
		printf("udp_options: IPV6_DONTFRAG reads back 0\n");
		failures++;
	}
	// A dual-stack socket also takes the IPv4 options, which quic-go sets on every socket
	enable(fd, IPPROTO_IP, IP_RECVTOS, "IP_RECVTOS on an IPv6 socket");
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0)
		return fail("bind6"), (void)close(fd);
	socklen_t length = sizeof(address);
	getsockname(fd, (struct sockaddr *)&address, &length);

	struct in6_pktinfo info = { .ipi6_addr = IN6ADDR_LOOPBACK_INIT };
	struct seen seen;
	if (exchange(fd, (struct sockaddr *)&address, sizeof(address), IPPROTO_IPV6, IPV6_TCLASS, IPV6_TCLASS, IPV6_PKTINFO,
		    IPV6_HOPLIMIT, &info, sizeof(info), 0x2a, &seen) == 0) {
		check_tos("ipv6 traffic class", &seen, 0x2a);
		if (!seen.info || memcmp(seen.info_address, &in6addr_loopback, 16) != 0) {
			printf("udp_options: ipv6 packet info address is wrong\n");
			failures++;
		}
		if (seen.ttl <= 0) {
			printf("udp_options: ipv6 hop limit %d\n", seen.ttl);
			failures++;
		}
	}
	if (exchange(fd, (struct sockaddr *)&address, sizeof(address), IPPROTO_IPV6, IPV6_TCLASS, IPV6_TCLASS, IPV6_PKTINFO,
		    IPV6_HOPLIMIT, NULL, sizeof(info), -1, &seen) == 0)
		check_tos("ipv6 default", &seen, 0);
	receive_room = last_room;
	if (exchange(fd, (struct sockaddr *)&address, sizeof(address), IPPROTO_IPV6, IPV6_TCLASS, IPV6_TCLASS, IPV6_PKTINFO,
		    IPV6_HOPLIMIT, NULL, sizeof(info), -1, &seen) == 0)
		check_tos("ipv6 exact room", &seen, 0);
	receive_room = 0;
	close(fd);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ipv4();
	ipv6();
	printf("udp_options: %s\n", failures ? "failed" : "ok");
	return failures != 0;
}
