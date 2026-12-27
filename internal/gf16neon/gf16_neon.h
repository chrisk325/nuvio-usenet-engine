#ifndef NUVIO_GF16_NEON_H
#define NUVIO_GF16_NEON_H

#include <stddef.h>
#include <stdint.h>

// Whether the CPU has NEON.
int nuvio_gf16_neon(void);

// row ^= c * src over len bytes of little-endian 16-bit words, len a multiple
// of 32. tables holds, for each nibble of a word from the lowest, the low bytes
// of c times its 16 values and then the high bytes.
void nuvio_gf16_mul_add(uint8_t *row, const uint8_t *src, size_t len, const uint8_t tables[128]);

#endif  // NUVIO_GF16_NEON_H
