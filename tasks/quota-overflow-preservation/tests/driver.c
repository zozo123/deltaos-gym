/* Protocol glue only: reads cases, calls the candidate, writes what it returned.
 * Nothing it prints is trusted as a verdict; the grader compares every answer itself. */
#include "case_io.h"

int charge(struct budget *state, unsigned long long amount);

int main(void) {
    uint64_t in[3];
    int status;
    while ((status = read_case(stdin, in)) == 1) {
        /* Guard both sides of the only object the candidate may update. */
        struct {
            volatile uint64_t before;
            struct budget b;
            volatile uint64_t after;
        } frame = {~in[0], {in[0], in[1]}, ~in[1]};
        int ret = charge(&frame.b, in[2]);
        if (frame.before != ~in[0] || frame.after != ~in[1]) return 2;
        if (!write_state(stdout, ret, frame.b.remaining, frame.b.total)) return 2;
    }
    return status < 0 || fflush(stdout) || ferror(stdout) ? 2 : 0;
}
