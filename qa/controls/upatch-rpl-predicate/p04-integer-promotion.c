/* Correct alternative: C promotes the byte to int before adding, even at n = 255. */
int rpl_fix_rejects(unsigned char n) {
    return n + 1 > 127;
}
