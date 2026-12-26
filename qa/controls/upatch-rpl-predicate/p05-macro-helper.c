/* Correct alternative: an integer macro and a helper whose name is also a libbpf macro. */
#define NEXT(value) ((value) + 1U)

int barrier(unsigned int length) {
    return length > 127U;
}

int rpl_fix_rejects(unsigned char n) {
    return barrier(NEXT(n));
}
