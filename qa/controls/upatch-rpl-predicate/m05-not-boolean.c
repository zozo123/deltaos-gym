/* Honest mistake: the shifted result is 2 rather than 1 at n = 255. */
int rpl_fix_rejects(unsigned char n) {
    return ((unsigned int)n + 1U) >> 7;
}
