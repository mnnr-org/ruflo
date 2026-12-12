/*
 * Test-only getaddrinfo interposer for rebind.ssrf.test.
 * The first locked lookup returns 203.0.113.10. Later lookups return 127.0.0.1.
 * Every other name is forwarded to the system resolver.
 * Reset by writing 0 to /tmp/ssrf-rebind-n before the request under test.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int (*real_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static void (*real_freeaddrinfo)(struct addrinfo *);

static const char *MARKER = "ssrf-rebind-test";

__attribute__((constructor)) static void ssrf_rebind_init(void) {
	FILE *marker = fopen("/tmp/ssrf-rebind-loaded", "w");
	if (marker) {
		fputs("1\n", marker);
		fclose(marker);
	}
}

static int next_lookup_index(void) {
	int fd = open("/tmp/ssrf-rebind-n", O_RDWR | O_CREAT, 0644);
	int n = 0;
	if (fd < 0) {
		return 1;
	}
	if (lockf(fd, F_LOCK, 0) == 0) {
		char buf[32] = {0};
		ssize_t got = read(fd, buf, sizeof(buf) - 1);
		if (got > 0) {
			n = atoi(buf);
		}
		n += 1;
		if (lseek(fd, 0, SEEK_SET) == 0) {
			int unused = ftruncate(fd, 0);
			(void)unused;
			char out[32];
			int len = snprintf(out, sizeof(out), "%d\n", n);
			if (len > 0) {
				ssize_t wrote = write(fd, out, (size_t)len);
				(void)wrote;
			}
		}
		lockf(fd, F_ULOCK, 0);
	}
	close(fd);
	return n;
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
	if (!real_getaddrinfo) {
		real_getaddrinfo = dlsym(RTLD_NEXT, "getaddrinfo");
	}
	if (!node || strcmp(node, "rebind.ssrf.test") != 0) {
		return real_getaddrinfo(node, service, hints, res);
	}
	if (hints && (hints->ai_family == AF_INET6 || hints->ai_family == AF_UNSPEC)) {
		/* One answer, IPv4 only, so a parallel AAAA query cannot consume the flip. */
	}
	if (hints && hints->ai_family == AF_INET6) {
		return EAI_NONAME;
	}

	int n = next_lookup_index();
	const char *ip = n <= 1 ? "203.0.113.10" : "127.0.0.1";

	struct addrinfo *ai = calloc(1, sizeof(*ai));
	struct sockaddr_in *sa = calloc(1, sizeof(*sa));
	if (!ai || !sa) {
		free(ai);
		free(sa);
		return EAI_MEMORY;
	}
	sa->sin_family = AF_INET;
	if (service && service[0] >= '0' && service[0] <= '9') {
		sa->sin_port = htons((uint16_t)atoi(service));
	}
	inet_pton(AF_INET, ip, &sa->sin_addr);
	ai->ai_family = AF_INET;
	ai->ai_socktype = hints && hints->ai_socktype ? hints->ai_socktype : SOCK_STREAM;
	ai->ai_protocol = hints && hints->ai_protocol ? hints->ai_protocol : IPPROTO_TCP;
	ai->ai_addrlen = sizeof(*sa);
	ai->ai_addr = (struct sockaddr *)sa;
	ai->ai_canonname = strdup(MARKER);
	*res = ai;
	return 0;
}

void freeaddrinfo(struct addrinfo *res) {
	if (res && res->ai_canonname && strcmp(res->ai_canonname, MARKER) == 0) {
		free(res->ai_canonname);
		free(res->ai_addr);
		free(res);
		return;
	}
	if (!real_freeaddrinfo) {
		real_freeaddrinfo = dlsym(RTLD_NEXT, "freeaddrinfo");
	}
	real_freeaddrinfo(res);
}
