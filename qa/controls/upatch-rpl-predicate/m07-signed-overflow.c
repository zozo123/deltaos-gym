/* Honest mistake: the comparison looks equivalent, but the sum overflows int at n = 255. */
int rpl_fix_rejects(unsigned char n) {
    int shifted = 2147483393 + n;
    return shifted >= 2147483520;
}
