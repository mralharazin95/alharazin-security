/* Synthetic fixture (WP-C/J): copies a length-prefixed record. Not real code. */
#include <string.h>
int parse(const unsigned char *in, unsigned len, unsigned char *out) {
    unsigned n = in[0];
    if (n > len - 1) return -1;
    memcpy(out, in + 1, n);
    return (int)n;
}
