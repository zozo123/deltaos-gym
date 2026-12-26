/* Return the raw 32-bit answers, in input order and native byte order. */
#include <limits.h>
#include <stdio.h>
#include "rpl.h"

int main(void) {
    int answers[UCHAR_MAX + 1];
    for (int n = 0; n <= UCHAR_MAX; ++n) {
        answers[n] = rpl_fix_rejects((unsigned char)n);
    }
    /* Check for answers that depend on call history in the same process. */
    for (int n = UCHAR_MAX; n >= 0; --n) {
        if (rpl_fix_rejects((unsigned char)n) != answers[n]) return 3;
    }
    if (fwrite(answers, sizeof answers, 1, stdout) != 1) return 2;
    return fflush(stdout) ? 2 : 0;
}
