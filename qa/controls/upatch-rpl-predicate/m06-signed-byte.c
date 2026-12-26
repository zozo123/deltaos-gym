/* Honest mistake: casting to a signed byte loses the upper half of the inputs. */
int rpl_fix_rejects(unsigned char n) {
    return (signed char)n + 1 > 127;
}
