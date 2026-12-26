// SPDX-License-Identifier: MIT
/* Trusted kernel tier for egress-policy-delta. Root only, disposable VM only.
 *
 *   kernel_check OBJECT CASES ANSWERS  < flows
 *
 * 1. Loads the object: the running kernel's verifier decides.
 * 2. Runs the compiled policy_decide() on every case in CASES (five u32 per case)
 *    with BPF_PROG_TEST_RUN and writes the answers (one i32 each) to ANSWERS.
 * 3. Attaches deltaos_connect4 to a fresh cgroup and makes real connect() calls,
 *    one per line of stdin ("<uid> <ipv4 host order> <port> <6|17>"), from member
 *    processes with that uid, inside an empty network namespace so no packet
 *    leaves the machine. A denied connect() fails with EPERM before routing.
 *
 * stdout: one JSON object. libbpf and verifier messages go to stderr. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "case_io.h"

static char cgroup_dir[128];

static _Noreturn void finish(const char *json) {
    if (cgroup_dir[0]) rmdir(cgroup_dir);
    exit(puts(json) == EOF || fflush(stdout) ? 2 : 0);
}

/* Keep the socket inputs exact. In particular (uid_t)-1 would leave the
 * credentials unchanged and a port above 65535 would be truncated by htons. */
static int parse_flow(char *line, struct egress_case *c) {
    unsigned int *fields[] = {&c->uid, &c->ip, &c->port, &c->proto};
    for (size_t i = 0; i < 4; ++i) {
        if (!isdigit((unsigned char)*line)) return -1;
        errno = 0;
        unsigned long value = strtoul(line, &line, 10);
        if (errno || value > UINT32_MAX || *line != (i == 3 ? '\n' : ' ')) return -1;
        *fields[i] = (unsigned int)value;
        ++line;
    }
    return *line == '\0' && c->uid != UINT32_MAX && c->port <= UINT16_MAX &&
           (c->proto == IPPROTO_TCP || c->proto == IPPROTO_UDP) ? 0 : -1;
}

static int decide(unsigned uid, unsigned ip, unsigned port, unsigned proto) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char path[160], self[32];
        snprintf(path, sizeof path, "%s/cgroup.procs", cgroup_dir);
        int n = snprintf(self, sizeof self, "%d", (int)getpid());
        int fd = open(path, O_WRONLY);
        if (fd < 0 || write(fd, self, (size_t)n) != n) _exit(250);
        close(fd);
        if (setgroups(0, NULL) != 0 || setresgid(uid, uid, uid) != 0 ||
            setresuid(uid, uid, uid) != 0 || getuid() != uid || geteuid() != uid) _exit(251);
        int type = proto == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM;
        int s = socket(AF_INET, type | SOCK_NONBLOCK, (int)proto);
        if (s < 0) _exit(252);
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port),
                                 .sin_addr = {.s_addr = htonl(ip)}};
        int rc = connect(s, (struct sockaddr *)&to, sizeof to);
        /* An allowed connect can reach routing in the empty namespace.
         * Do not interpret an arbitrary socket error as permission. */
        if (rc == 0 || errno == EINPROGRESS || errno == ENETUNREACH) _exit(1);
        _exit(errno == EPERM ? 0 : 253);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) > 1) return -1;
    return WEXITSTATUS(status);
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || libbpf_get_error(obj)) finish("{\"loaded\": false, \"stage\": \"open\"}");
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "deltaos_connect4");
    struct bpf_program *runner = bpf_object__find_program_by_name(obj, "run_case");
    struct bpf_program *p;
    bpf_object__for_each_program(p, obj) {
        if (p != prog && p != runner) finish("{\"loaded\": false, \"stage\": \"unexpected_program\"}");
    }
    if (!prog || !runner || bpf_program__type(prog) != BPF_PROG_TYPE_CGROUP_SOCK_ADDR ||
        bpf_program__expected_attach_type(prog) != BPF_CGROUP_INET4_CONNECT ||
        bpf_program__type(runner) != BPF_PROG_TYPE_SYSCALL)
        finish("{\"loaded\": false, \"stage\": \"program_type\"}");
    if (bpf_object__load(obj) != 0) finish("{\"loaded\": false, \"stage\": \"verifier\"}");

    /* 2. the bytecode on every case */
    FILE *in = fopen(argv[2], "rb"), *out = fopen(argv[3], "wb");
    if (!in || !out) finish("{\"loaded\": true, \"stage\": \"case_files\"}");
    long ran = 0;
    int status;
    struct egress_case c;
    while ((status = read_case(in, &c)) == 1) {
        const struct egress_case before = c;
        struct bpf_test_run_opts opts;
        memset(&opts, 0, sizeof opts);
        opts.sz = sizeof opts;
        opts.ctx_in = &c;
        opts.ctx_size_in = sizeof c;
        if (bpf_prog_test_run_opts(bpf_program__fd(runner), &opts) != 0 || opts.retval != 0 ||
            memcmp(&c, &before, offsetof(struct egress_case, out)) != 0)
            finish("{\"loaded\": true, \"stage\": \"test_run\"}");
        if (fwrite(&c.out, sizeof c.out, 1, out) != 1) finish("{\"loaded\": true, \"stage\": \"case_files\"}");
        ran++;
    }
    if (status < 0 || ran == 0 || fclose(in) != 0 || fclose(out) != 0)
        finish("{\"loaded\": true, \"stage\": \"case_files\"}");

    /* 3. real connect() calls */
    if (unshare(CLONE_NEWNET) != 0) finish("{\"loaded\": true, \"attached\": false, \"stage\": \"netns\"}");
    snprintf(cgroup_dir, sizeof cgroup_dir, "/sys/fs/cgroup/deltaos-%d", (int)getpid());
    if (mkdir(cgroup_dir, 0755) != 0) {
        cgroup_dir[0] = 0;
        finish("{\"loaded\": true, \"attached\": false, \"stage\": \"cgroup_mkdir\"}");
    }
    int cg = open(cgroup_dir, O_RDONLY | O_DIRECTORY);
    if (cg < 0 || bpf_prog_attach(bpf_program__fd(prog), cg, BPF_CGROUP_INET4_CONNECT, 0) != 0)
        finish("{\"loaded\": true, \"attached\": false, \"stage\": \"attach\"}");

    static char text[1 << 20];
    size_t used = (size_t)snprintf(text, sizeof text,
                                   "{\"loaded\": true, \"bytecode_cases\": %ld, \"attached\": true, \"decisions\": [", ran);
    char line[128];
    int first = 1, failed = 0;
    while (fgets(line, sizeof line, stdin)) {
        if (parse_flow(line, &c) || used + 16 >= sizeof text) {
            failed = 1;
            break;
        }
        int verdict = decide(c.uid, c.ip, c.port, c.proto);
        if (verdict < 0) {
            failed = 1;
            break;
        }
        used += (size_t)snprintf(text + used, sizeof text - used, "%s%d", first ? "" : ", ", verdict);
        first = 0;
    }
    snprintf(text + used, sizeof text - used, "]}");
    int detached = bpf_prog_detach2(bpf_program__fd(prog), cg, BPF_CGROUP_INET4_CONNECT);
    close(cg);
    if (failed || first || ferror(stdin) || detached != 0)
        finish("{\"loaded\": true, \"attached\": false, \"stage\": \"measure\"}");
    finish(text);
    return 0;
}
