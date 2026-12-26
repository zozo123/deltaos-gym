/* Protocol glue only: reads cases, calls the candidate, writes what it returned.
 * It runs in the sandbox next to candidate code, so nothing it prints is trusted
 * as a verdict; the grader compares every answer with the contract itself. */
#include "case_io.h"

int main(void) {
    struct egress_case c;
    int status;
    while ((status = read_case(stdin, &c)) == 1) {
        c.out = policy_decide(c.uid, c.ip, (unsigned short)c.port, c.proto, c.prior);
        if (fwrite(&c.out, sizeof c.out, 1, stdout) != 1) return 2;
    }
    return status < 0 || fflush(stdout) || ferror(stdout) ? 2 : 0;
}
