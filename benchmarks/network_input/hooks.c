/* Linux-only instrumentation for the local benchmark child process. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int (*real_accept4)(int, struct sockaddr *, socklen_t *, int);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real_send)(int, const void *, size_t, int);
static unsigned short recovery_port;
static int probe_reads;
static atomic_uint failures;
static atomic_uint reads;
static atomic_uint responses;
static _Atomic uint64_t receive_ns;
static _Atomic uint64_t dispatch_ns;
static _Thread_local uint64_t first_read;
static _Thread_local uint64_t last_read;
static _Thread_local int request_fd = -1;

static uint64_t now_ns(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t) now.tv_sec * 1000000000 + now.tv_nsec;
}

__attribute__((constructor)) static void initialize(void)
{
    const char *mode = getenv("FLB_BENCH_MODE");
    const char *port = getenv("FLB_BENCH_PORT");

    real_accept4 = dlsym(RTLD_NEXT, "accept4");
    real_recv = dlsym(RTLD_NEXT, "recv");
    real_send = dlsym(RTLD_NEXT, "send");
    if (!real_accept4 || !real_recv || !real_send) {
        _exit(126);
    }
    if (mode && port && strcmp(mode, "recovery") == 0) {
        recovery_port = htons((unsigned short) atoi(port));
    }
    probe_reads = mode && strcmp(mode, "reads") == 0;
}

int accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags)
{
    struct sockaddr_in listener;
    socklen_t size = sizeof(listener);
    unsigned int previous = atomic_load(&failures);

    if (recovery_port && previous < 3 &&
        getsockname(fd, (struct sockaddr *) &listener, &size) == 0 &&
        listener.sin_family == AF_INET && listener.sin_port == recovery_port) {
        while (previous < 3) {
            if (atomic_compare_exchange_weak(&failures, &previous, previous + 1)) {
                errno = EMFILE;
                return -1;
            }
        }
    }
    return real_accept4(fd, addr, len, flags);
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    const char prefix[] = "POST /v1/logs ";
    ssize_t count = real_recv(fd, buf, len, flags);

    if (probe_reads && count > 0) {
        if ((size_t) count >= sizeof(prefix) - 1 && memcmp(buf, prefix, sizeof(prefix) - 1) == 0) {
            request_fd = fd;
            first_read = now_ns();
        }
        if (fd == request_fd) {
            last_read = now_ns();
            atomic_fetch_add(&reads, 1);
        }
    }
    return count;
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    const char prefix[] = "HTTP/1.1 201";
    int matched = probe_reads && fd == request_fd && len >= sizeof(prefix) - 1 &&
                  memcmp(buf, prefix, sizeof(prefix) - 1) == 0;
    uint64_t end = matched ? now_ns() : 0;
    ssize_t count = real_send(fd, buf, len, flags);

    if (matched && count >= (ssize_t) (sizeof(prefix) - 1)) {
        atomic_fetch_add(&receive_ns, last_read - first_read);
        atomic_fetch_add(&dispatch_ns, end - last_read);
        atomic_fetch_add(&responses, 1);
        request_fd = -1;
    }
    return count;
}

__attribute__((destructor)) static void report(void)
{
    fprintf(stderr, "FLB_BENCH %u %u %u %" PRIu64 " %" PRIu64 "\n",
            atomic_load(&failures), atomic_load(&reads), atomic_load(&responses),
            atomic_load(&receive_ns), atomic_load(&dispatch_ns));
}
