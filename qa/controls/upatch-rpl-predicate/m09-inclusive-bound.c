/* Honest mistake: using >= on n + 1 starts rejecting one value too early. */
int rpl_fix_rejects(unsigned char n) {
    return n + 1 >= 127;
}
