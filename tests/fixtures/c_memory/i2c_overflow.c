#include <stdint.h>

/* Stand-in for a device block read used in firmware tests. */
int fake_i2c_block_read(uint8_t addr, uint8_t *buf, int len);

int read_sensor(uint8_t addr) {
    uint8_t buf[8];
    /* Device advertises 32 bytes; destination is only 8. */
    return fake_i2c_block_read(addr, buf, 32);
}
