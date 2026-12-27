//go:build cgo && (arm || arm64)

#include "gf16_neon.h"

#include <arm_neon.h>

#if defined(__aarch64__)

int nuvio_gf16_neon(void) { return 1; }  // Every 64-bit ARM CPU has it.

typedef uint8x16_t table;
static inline table load_table(const uint8_t *t) { return vld1q_u8(t); }
static inline uint8x16_t look_up(table t, uint8x16_t index) { return vqtbl1q_u8(t, index); }

#else

#if defined(__linux__)
#include <sys/auxv.h>
int nuvio_gf16_neon(void) { return (getauxval(AT_HWCAP) & (1 << 12)) != 0; }
#else
int nuvio_gf16_neon(void) { return 0; }
#endif

typedef uint8x8x2_t table;
static inline table load_table(const uint8_t *t) {
  table r = {{vld1_u8(t), vld1_u8(t + 8)}};
  return r;
}
static inline uint8x16_t look_up(table t, uint8x16_t index) {
  return vcombine_u8(vtbl2_u8(t, vget_low_u8(index)), vtbl2_u8(t, vget_high_u8(index)));
}

#endif

// Multiplying by a constant is linear, so a product is the sum of those of the
// word's four nibbles, sixteen of which one table instruction looks up.
void nuvio_gf16_mul_add(uint8_t *row, const uint8_t *src, size_t len, const uint8_t tables[128]) {
  const table l0 = load_table(tables), h0 = load_table(tables + 16);
  const table l1 = load_table(tables + 32), h1 = load_table(tables + 48);
  const table l2 = load_table(tables + 64), h2 = load_table(tables + 80);
  const table l3 = load_table(tables + 96), h3 = load_table(tables + 112);
  const uint8x16_t mask = vdupq_n_u8(15);
  for (size_t i = 0; i < len; i += 32) {
    const uint8x16x2_t s = vld2q_u8(src + i);  // low bytes, high bytes
    const uint8x16_t n0 = vandq_u8(s.val[0], mask), n1 = vshrq_n_u8(s.val[0], 4);
    const uint8x16_t n2 = vandq_u8(s.val[1], mask), n3 = vshrq_n_u8(s.val[1], 4);
    const uint8x16_t low = veorq_u8(veorq_u8(look_up(l0, n0), look_up(l1, n1)),
                                    veorq_u8(look_up(l2, n2), look_up(l3, n3)));
    const uint8x16_t high = veorq_u8(veorq_u8(look_up(h0, n0), look_up(h1, n1)),
                                     veorq_u8(look_up(h2, n2), look_up(h3, n3)));
    const uint8x16x2_t product = vzipq_u8(low, high);
    vst1q_u8(row + i, veorq_u8(vld1q_u8(row + i), product.val[0]));
    vst1q_u8(row + i + 16, veorq_u8(vld1q_u8(row + i + 16), product.val[1]));
  }
}
