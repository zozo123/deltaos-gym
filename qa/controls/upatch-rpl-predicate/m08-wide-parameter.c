/* Honest mistake: the answers are right, but the parameter is not an unsigned byte. */
int rpl_fix_rejects(unsigned int n) {
    return n >= 127U;
}
