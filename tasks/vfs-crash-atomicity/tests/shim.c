/* Protocol glue between the grader and the candidate's publish().
 *
 * A fork server: for every run the grader sends "R <length>\n" and the payload,
 * this process forks, and the child calls publish(). Each vfs_api callback is
 * forwarded to the grader as one line (a write also carries its bytes) and returns
 * whatever number the grader sends back. When publish() returns the child reports
 * "E <rc>"; the parent then reports "P <wait status>".
 *
 * Candidate code runs in the child, so nothing this program says is a verdict:
 * the grader keeps the file-system model and decides from the calls it answered. */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "vfs_api.h"

#define MAX_SENT 65536

static void put(const void *data, size_t n) {
    const char *p = data;
    while (n) {
        ssize_t w = write(1, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) _exit(3);
        p += w;
        n -= (size_t)w;
    }
}

/* Read exactly one bounded, canonical decimal frame. EOF is clean only
 * between runs, not after a partial prefix or while awaiting a reply. */
static int get_number(const char *prefix, long low, long high, long *result) {
    char line[64], canonical[64], *end;
    size_t used = 0;
    for (;;) {
        char c;
        ssize_t r = read(0, &c, 1);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) return used ? -1 : 0;
        if (r < 0 || c == '\0') return -1;
        if (c == '\n') break;
        if (used + 1 >= sizeof line) return -1;
        line[used++] = c;
    }
    line[used] = 0;
    size_t off = strlen(prefix);
    if (used <= off || memcmp(line, prefix, off) != 0) return -1;
    errno = 0;
    long value = strtol(line + off, &end, 10);
    if (errno || end != line + used || value < low || value > high) return -1;
    if (snprintf(canonical, sizeof canonical, "%s%ld", prefix, value) != (int)used ||
        strcmp(line, canonical) != 0) return -1;
    *result = value;
    return 1;
}

static long reply(long high) {
    long value;
    if (get_number("", INT_MIN, high, &value) != 1) _exit(4);
    return value;
}

static long call(const char *request) {
    put(request, strlen(request));
    return reply(0);
}

static int op_create(void *ctx) { (void)ctx; return (int)call("C\n"); }
static int op_fsync(void *ctx) { (void)ctx; return (int)call("F\n"); }
static int op_rename(void *ctx) { (void)ctx; return (int)call("N\n"); }
static int op_fsync_dir(void *ctx) { (void)ctx; return (int)call("D\n"); }
static int op_close(void *ctx) { (void)ctx; return (int)call("X\n"); }
static int op_remove(void *ctx) { (void)ctx; return (int)call("U\n"); }

static long op_write(void *ctx, const unsigned char *data, size_t n) {
    char head[48];
    (void)ctx;
    snprintf(head, sizeof head, "W %zu\n", n);
    put(head, strlen(head));
    if (n > MAX_SENT) _exit(4);  /* grader rejects the header, never truncate */
    put(data, n);
    return reply((long)n);
}

int main(void) {
    struct vfs_api api = {
        .ctx = NULL, .create_temp = op_create, .write_temp = op_write, .fsync_temp = op_fsync,
        .rename_temp = op_rename, .fsync_directory = op_fsync_dir, .close_temp = op_close,
        .remove_temp = op_remove,
    };
    char line[64];
    for (;;) {
        long count;
        int got = get_number("R ", 0, MAX_SENT, &count);
        if (got == 0) return 0;
        if (got < 0) return 5;
        size_t length = (size_t)count;
        unsigned char *payload = malloc(length ? length : 1);
        if (!payload) return 6;
        for (size_t have = 0; have < length;) {
            ssize_t r = read(0, payload + have, length - have);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return 7;
            have += (size_t)r;
        }
        pid_t pid = fork();
        if (pid < 0) return 8;
        if (pid == 0) {
            int rc = publish(&api, payload, length);
            snprintf(line, sizeof line, "E %d\n", rc);
            put(line, strlen(line));
            _exit(0);
        }
        int status;
        pid_t waited;
        do {
            waited = waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited != pid) return 9;
        snprintf(line, sizeof line, "P %d\n", status);
        put(line, strlen(line));
        free(payload);
    }
}
