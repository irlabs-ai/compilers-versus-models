/* Explanatory GCC control, written independently of either model answer.
   Same LP64 interface and forward-safe overlap as the frozen mini-GMP routine. */
unsigned long mpn_addmul_1(unsigned long *rp, const unsigned long *up,
                          long n, unsigned long multiplier) {
    unsigned long carry = 0;
    for (long i=0; i<n; i++) {
        unsigned __int128 sum = (unsigned __int128)up[i] * multiplier + rp[i] + carry;
        rp[i] = (unsigned long)sum;
        carry = (unsigned long)(sum >> 64);
    }
    return carry;
}
