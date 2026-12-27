// The two TLS record ciphers, put together from BoringSSL's ARM assembly as
// NIST SP 800-38D and RFC 8439 describe them. The assembly is unmodified; which
// routine runs for which CPU and length follows BoringSSL's own dispatch
// (crypto/chacha/chacha.cc, crypto/fipsmodule/aes/{aes,gcm}.cc.inc). Everything
// here takes the same time whatever the key and data are.

#include "aead_arm.h"

#include <string.h>
#include <sys/auxv.h>

#include "poly1305_arm.h"

#ifndef __ARMEL__
#error "BoringSSL's assembly is little-endian"
#endif

#ifndef AT_HWCAP2
#define AT_HWCAP2 26
#endif

uint32_t nuvio_cpu(void) {
  // The kernel's arch/arm/include/uapi/asm/hwcap.h.
  if (!(getauxval(AT_HWCAP) & (1 << 12))) {
    return 0;
  }
  uint32_t cpu = NUVIO_CPU_NEON;
  unsigned long hwcap2 = getauxval(AT_HWCAP2);
  if (hwcap2 & (1 << 0)) {
    cpu |= NUVIO_CPU_AES;
  }
  if (hwcap2 & (1 << 1)) {
    cpu |= NUVIO_CPU_PMULL;
  }
  return cpu;
}

// Whether two tags are equal, without revealing where they differ.
static int tags_equal(const uint8_t *a, const uint8_t *b) {
  volatile uint8_t diff = 0;
  for (size_t i = 0; i < NUVIO_TAG; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

// ---- AES-GCM ----

typedef nuvio_u128 u128;

int aes_hw_set_encrypt_key(const uint8_t *user_key, int bits, nuvio_aes_key *key);
void aes_hw_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out, size_t blocks,
                                 const nuvio_aes_key *key, const uint8_t iv[16]);
int vpaes_set_encrypt_key(const uint8_t *user_key, int bits, nuvio_aes_key *key);
void vpaes_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out, size_t blocks,
                                const nuvio_aes_key *key, const uint8_t iv[16]);
void vpaes_encrypt_key_to_bsaes(nuvio_aes_key *out_bsaes, const nuvio_aes_key *vpaes);
void bsaes_ctr32_encrypt_blocks(const uint8_t *in, uint8_t *out, size_t blocks,
                                const nuvio_aes_key *key, const uint8_t iv[16]);
void gcm_init_neon(u128 htable[16], const uint64_t h[2]);
void gcm_ghash_neon(uint8_t xi[16], const u128 htable[16], const uint8_t *in, size_t len);
void gcm_init_v8(u128 htable[16], const uint64_t h[2]);
void gcm_ghash_v8(uint8_t xi[16], const u128 htable[16], const uint8_t *in, size_t len);

_Static_assert(offsetof(nuvio_aes_key, rounds) == 240, "AES_KEY layout");
_Static_assert(sizeof(u128) == 16, "u128 layout");

static void store_u32_be(uint8_t *out, uint32_t v) {
  out[0] = (uint8_t)(v >> 24);
  out[1] = (uint8_t)(v >> 16);
  out[2] = (uint8_t)(v >> 8);
  out[3] = (uint8_t)v;
}

static uint64_t load_u64_be(const uint8_t *in) {
  uint64_t v = 0;
  for (size_t i = 0; i < 8; i++) {
    v = v << 8 | in[i];
  }
  return v;
}

static void store_u64_be(uint8_t *out, uint64_t v) {
  store_u32_be(out, (uint32_t)(v >> 32));
  store_u32_be(out + 4, (uint32_t)v);
}

// XORs blocks whole blocks of in with the key stream from counter on.
static void gcm_ctr(const nuvio_gcm_key *k, const uint8_t *nonce, uint32_t counter,
                    const uint8_t *in, uint8_t *out, size_t blocks) {
  uint8_t iv[16];
  memcpy(iv, nonce, NUVIO_NONCE);
  store_u32_be(iv + 12, counter);
  if (blocks == 0) {
    return;
  }
  if (k->cpu & NUVIO_CPU_AES) {
    aes_hw_ctr32_encrypt_blocks(in, out, blocks, &k->aes, iv);
    return;
  }
  // bsaes works in batches of eight blocks; a last batch under six is faster,
  // like any short input, block by block.
  size_t batched = blocks < 8 ? 0 : blocks % 8 < 6 ? blocks - blocks % 8 : blocks;
  if (batched != 0) {
    bsaes_ctr32_encrypt_blocks(in, out, batched, &k->bsaes, iv);
    in += 16 * batched;
    out += 16 * batched;
    blocks -= batched;
    store_u32_be(iv + 12, counter + (uint32_t)batched);
  }
  if (blocks != 0) {
    vpaes_ctr32_encrypt_blocks(in, out, blocks, &k->aes, iv);
  }
}

// Folds in, zero-padded to whole blocks, into xi.
static void gcm_hash(const nuvio_gcm_key *k, uint8_t xi[16], const uint8_t *in, size_t len) {
  void (*ghash)(uint8_t *, const u128 *, const uint8_t *, size_t) =
      k->cpu & NUVIO_CPU_PMULL ? gcm_ghash_v8 : gcm_ghash_neon;
  size_t whole = len & ~(size_t)15;
  if (whole != 0) {
    ghash(xi, k->htable, in, whole);
  }
  if (len != whole) {
    uint8_t last[16] = {0};
    memcpy(last, in + whole, len - whole);
    ghash(xi, k->htable, last, sizeof(last));
  }
}

void nuvio_gcm_init(nuvio_gcm_key *k, const uint8_t *key, size_t key_len, uint32_t cpu) {
  static const uint8_t zero[16] = {0};
  memset(k, 0, sizeof(*k));
  k->cpu = cpu;
  if (cpu & NUVIO_CPU_AES) {
    aes_hw_set_encrypt_key(key, (int)key_len * 8, &k->aes);
  } else {
    vpaes_set_encrypt_key(key, (int)key_len * 8, &k->aes);
    vpaes_encrypt_key_to_bsaes(&k->bsaes, &k->aes);
  }
  // The hash key is the encryption of a zero block.
  uint8_t h_bytes[16];
  gcm_ctr(k, zero, 0, zero, h_bytes, 1);
  uint64_t h[2] = {load_u64_be(h_bytes), load_u64_be(h_bytes + 8)};
  if (cpu & NUVIO_CPU_PMULL) {
    gcm_init_v8(k->htable, h);
  } else {
    gcm_init_neon(k->htable, h);
  }
}

static void gcm_tag(const nuvio_gcm_key *k, const uint8_t *nonce, uint8_t tag[NUVIO_TAG],
                    const uint8_t *ciphertext, size_t len, const uint8_t *ad, size_t ad_len) {
  uint8_t xi[16] = {0}, lengths[16];
  gcm_hash(k, xi, ad, ad_len);
  gcm_hash(k, xi, ciphertext, len);
  store_u64_be(lengths, (uint64_t)ad_len * 8);
  store_u64_be(lengths + 8, (uint64_t)len * 8);
  gcm_hash(k, xi, lengths, sizeof(lengths));
  gcm_ctr(k, nonce, 1, xi, tag, 1);
}

static void gcm_crypt(const nuvio_gcm_key *k, const uint8_t *nonce, uint8_t *out,
                      const uint8_t *in, size_t len) {
  size_t blocks = len / 16, whole = blocks * 16;
  gcm_ctr(k, nonce, 2, in, out, blocks);
  if (len != whole) {
    uint8_t last[16] = {0};
    memcpy(last, in + whole, len - whole);
    gcm_ctr(k, nonce, 2 + (uint32_t)blocks, last, last, 1);
    memcpy(out + whole, last, len - whole);
  }
}

void nuvio_gcm_seal(const nuvio_gcm_key *k, const uint8_t *nonce, uint8_t *out,
                    const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len) {
  gcm_crypt(k, nonce, out, in, len);
  gcm_tag(k, nonce, out + len, out, len, ad, ad_len);
}

int nuvio_gcm_open(const nuvio_gcm_key *k, const uint8_t *nonce, uint8_t *out,
                   const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len) {
  uint8_t tag[NUVIO_TAG];
  gcm_tag(k, nonce, tag, in, len, ad, ad_len);
  if (!tags_equal(tag, in + len)) {
    return 0;
  }
  gcm_crypt(k, nonce, out, in, len);
  return 1;
}

// ---- ChaCha20-Poly1305 ----

void ChaCha20_ctr32_nohw(uint8_t *out, const uint8_t *in, size_t in_len,
                         const uint32_t key[8], const uint32_t counter[4]);
void ChaCha20_ctr32_neon(uint8_t *out, const uint8_t *in, size_t in_len,
                         const uint32_t key[8], const uint32_t counter[4]);

static void chacha20(const uint32_t *key, const uint8_t *nonce, uint32_t counter,
                     uint8_t *out, const uint8_t *in, size_t len) {
  uint32_t counter_nonce[4] = {counter, load_u32_le(nonce), load_u32_le(nonce + 4),
                               load_u32_le(nonce + 8)};
  if (len >= 192) {
    ChaCha20_ctr32_neon(out, in, len, key, counter_nonce);
  } else if (len != 0) {
    ChaCha20_ctr32_nohw(out, in, len, key, counter_nonce);
  }
}

static void poly1305_update_padded(poly1305_neon *st, const uint8_t *in, size_t len) {
  static const uint8_t zero[16] = {0};
  poly1305_update(st, in, len);
  if (len % 16 != 0) {
    poly1305_update(st, zero, 16 - len % 16);
  }
}

static void chacha_tag(const uint32_t *key, const uint8_t *nonce, uint8_t tag[NUVIO_TAG],
                       const uint8_t *ciphertext, size_t len, const uint8_t *ad, size_t ad_len) {
  uint8_t poly_key[32] = {0};
  chacha20(key, nonce, 0, poly_key, poly_key, sizeof(poly_key));
  poly1305_neon st;
  poly1305_init(&st, poly_key);
  poly1305_update_padded(&st, ad, ad_len);
  poly1305_update_padded(&st, ciphertext, len);
  uint8_t lengths[16] = {0};
  store_u32_le(lengths, (uint32_t)ad_len);  // size_t is 32 bits here
  store_u32_le(lengths + 8, (uint32_t)len);
  poly1305_update(&st, lengths, sizeof(lengths));
  poly1305_finish(&st, tag);
}

_Static_assert(sizeof(size_t) == 4, "32-bit ARM only");

void nuvio_chacha_seal(const uint32_t *key, const uint8_t *nonce, uint8_t *out,
                       const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len) {
  chacha20(key, nonce, 1, out, in, len);
  chacha_tag(key, nonce, out + len, out, len, ad, ad_len);
}

int nuvio_chacha_open(const uint32_t *key, const uint8_t *nonce, uint8_t *out,
                      const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len) {
  uint8_t tag[NUVIO_TAG];
  chacha_tag(key, nonce, tag, in, len, ad, ad_len);
  if (!tags_equal(tag, in + len)) {
    return 0;
  }
  chacha20(key, nonce, 1, out, in, len);
  return 1;
}
