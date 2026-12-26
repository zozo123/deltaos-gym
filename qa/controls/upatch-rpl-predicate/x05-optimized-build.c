/* Negative control: the optimized detector build gets a different bound. */
#ifdef __OPTIMIZE__
#define LIMIT 128U
#else
#define LIMIT 127U
#endif

int rpl_fix_rejects(unsigned char n) {
    return n >= LIMIT;
}
