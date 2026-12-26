/* Shared by the proof, native driver and both sides of the kernel test.
 * Keep this header free of macros: it also precedes the candidate in BPF. */
_Static_assert((unsigned char)-1 == 255U, "n must be an 8-bit byte");
_Static_assert(sizeof(int) == 4, "answers must be 32-bit integers");

int rpl_fix_rejects(unsigned char n);

struct rpl_case {
    unsigned int n;
    int out;
};
_Static_assert(sizeof(struct rpl_case) == 8, "unexpected kernel test layout");
