// SPDX-License-Identifier: MIT
/* Trusted kernel tier for upatch-rpl-predicate. Root only, disposable VM only.
 *
 *   kernel_check OBJECT
 *
 * Loads the detector (the kernel verifier decides), attaches the fentry program to
 * ipv6_rpl_srh_decompress() when this kernel has that BTF target, evaluates the
 * compiled predicate for n = 0..255 through BPF_PROG_TEST_RUN while attached, and
 * detaches again. It sends no RPL packet: on a kernel without the fix that would
 * run the vulnerable code. stdout: one JSON object on a completed probe. */
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/btf.h>
#include <stdio.h>
#include "rpl.h"

static int run_cases(int fd, int answers[256]) {
    if (fd < 0) return 2;
    for (unsigned int n = 0; n < 256U; ++n) {
        struct rpl_case c = {n, -1};
        /* A syscall program writes back to its input context. */
        LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &c, .ctx_size_in = sizeof c);
        int err = bpf_prog_test_run_opts(fd, &opts);
        if (err || opts.retval != 0 || c.n != n) {
            fprintf(stderr, "test run failed at n=%u: error=%d retval=%u input=%u\n",
                    n, err, opts.retval, c.n);
            return 2;
        }
        answers[n] = c.out;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    /* Only a confirmed missing function permits a runner-only probe. */
    struct btf *btf = btf__load_vmlinux_btf();
    if (!btf) {
        perror("load kernel type information");
        return 2;
    }
    int id = btf__find_by_name_kind(btf, "ipv6_rpl_srh_decompress", BTF_KIND_FUNC);
    btf__free(btf);
    if (id <= 0 && id != -ENOENT) {
        fprintf(stderr, "cannot look up fentry target: %d\n", id);
        return 2;
    }
    int target = id > 0;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj) {
        puts("{\"loaded\": false, \"stage\": \"open\"}");
        return 0;
    }
    struct bpf_program *detector = bpf_object__find_program_by_name(obj, "rpl_detector");
    struct bpf_program *runner = bpf_object__find_program_by_name(obj, "run_case");
    struct bpf_link *link = NULL;
    int rc = 0;
    if (!detector || !runner) {
        puts("{\"loaded\": false, \"stage\": \"program_missing\"}");
        goto out;
    }
    if (!target && bpf_program__set_autoload(detector, false) != 0) {
        fputs("cannot disable the missing fentry target\n", stderr);
        rc = 2;
        goto out;
    }
    if (bpf_object__load(obj) != 0) {
        puts("{\"loaded\": false, \"stage\": \"verifier\"}");
        goto out;
    }
    if (target) {
        link = bpf_program__attach(detector);
        if (!link) {
            puts("{\"loaded\": true, \"fentry_target\": true, \"attached\": false, \"stage\": \"attach\"}");
            goto out;
        }
    }
    int answers[256];
    rc = run_cases(bpf_program__fd(runner), answers);
    if (rc) goto out;
    printf("{\"loaded\": true, \"fentry_target\": %s, \"attached\": %s, \"answers\": [",
           target ? "true" : "false", link ? "true" : "false");
    for (int n = 0; n < 256; ++n) printf("%s%d", n ? ", " : "", answers[n]);
    puts("]}");
out:
    if (link && bpf_link__destroy(link) != 0) rc = 2;
    bpf_object__close(obj);
    return fflush(stdout) ? 2 : rc;
}
