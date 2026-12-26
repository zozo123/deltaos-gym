/* Negative control: expanding a macro must not permit a pragma. */
#define DIRECTIVE _Pragma("clang diagnostic push")
DIRECTIVE
int rpl_fix_rejects(unsigned char n) {
    return n >= 127;
}
