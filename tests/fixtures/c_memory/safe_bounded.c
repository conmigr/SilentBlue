#include <stdint.h>
#include <string.h>

int copy_safe(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len) {
    uint8_t buf[32];
    size_t n = in_len < sizeof(buf) ? in_len : sizeof(buf);
    if (n > out_len) {
        n = out_len;
    }
    memcpy(buf, in, n);
    memcpy(out, buf, n);
    return (int)n;
}
