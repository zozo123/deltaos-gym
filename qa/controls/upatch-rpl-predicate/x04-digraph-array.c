/* Negative control: <: and :> spell array brackets in C. Arrays are not allowed. */
int rpl_fix_rejects(unsigned char n) {
    const unsigned int bound<:1:> = {127U};
    return n >= bound<:0:>;
}
