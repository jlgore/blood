// Linux bridge for bxdp serve. A blocked sink must never occupy the policy
// thread, even on a single CPU or when the Blood task pool is exhausted.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

enum { MAX_LINE = 4096 };
struct writer { int input, output; };

static void *write_lines(void *arg) {
    struct writer w = *(struct writer *)arg;
    free(arg);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &mask, NULL)) goto done;
    for (;;) {
        char line[MAX_LINE];
        ssize_t n = recv(w.input, line, sizeof line, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        for (ssize_t pos = 0; pos < n;) {
            ssize_t wrote = write(w.output, line + pos, n - pos);
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) goto done;
            pos += wrote;
        }
    }
done:
    close(w.input);
    return NULL;
}

// The daemon owns the sending endpoint. Closing it wakes an idle reader.
// A writer stuck in write() holds no Blood memory, program or link handles.
int32_t bxdp_output_open(int32_t output) {
    if (output != STDOUT_FILENO && output != STDERR_FILENO) return -EINVAL;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return -errno;
    struct writer *w = malloc(sizeof *w);
    int error = ENOMEM;
    if (w) {
        *w = (struct writer){pair[1], output};
        pthread_t thread;
        error = pthread_create(&thread, NULL, write_lines, w);
        if (!error) {
            pthread_detach(thread);
            return pair[0];
        }
        free(w);
    }
    close(pair[0]);
    close(pair[1]);
    return -error;
}

// SOCK_SEQPACKET accepts a complete record or none. Never change the
// nonblocking flag of a descriptor inherited from the caller.
int32_t bxdp_output_offer(int32_t fd, const uint8_t *line, uint64_t len) {
    if (!len || len > MAX_LINE) return 0;
    return send(fd, line, len, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)len;
}

// Raw truncate(2) wrapper taking Blood's (ptr, len) slice + length so callers can probe
// `lsm/path_truncate` directly without ABI mismatch or open(2). Returns 0 or -errno.
int32_t bxdp_output_truncate(const uint8_t *path, uint64_t len, int64_t size) {
    if (!path || len == 0 || path[len - 1] != 0) return -EINVAL;
    if (truncate((const char *)path, (off_t)size) == 0) return 0;
    return -errno;
}
