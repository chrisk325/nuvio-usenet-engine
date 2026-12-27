// AES-GCM and ChaCha20-Poly1305 for 32-bit ARM with NEON, from BoringSSL's
// assembly. See aead_arm.c.

#ifndef NUVIO_AEAD_ARM_H
#define NUVIO_AEAD_ARM_H

#include <stddef.h>
#include <stdint.h>

#define NUVIO_CPU_NEON 1
#define NUVIO_CPU_AES 2    // ARMv8 AES instructions
#define NUVIO_CPU_PMULL 4  // ARMv8 64-bit polynomial multiply

#define NUVIO_TAG 16
#define NUVIO_NONCE 12

typedef struct {
  uint64_t hi, lo;
} nuvio_u128;

// The layout BoringSSL's assembly expects: the round count at byte 240.
typedef struct {
  uint32_t rd_key[4 * 15];
  uint32_t rounds;
} nuvio_aes_key;

typedef struct {
  nuvio_u128 htable[16];
  nuvio_aes_key aes;    // for aes_hw_* or vpaes_*, after cpu
  nuvio_aes_key bsaes;  // the same key for bsaes_*; unused with AES instructions
  uint32_t cpu;
} nuvio_gcm_key;

// The CPU's NUVIO_CPU_* features; 0 without NEON.
uint32_t nuvio_cpu(void);

// key_len is 16 or 32, and cpu has NUVIO_CPU_NEON and nothing the CPU lacks.
void nuvio_gcm_init(nuvio_gcm_key *k, const uint8_t *key, size_t key_len, uint32_t cpu);

// seal writes len bytes of ciphertext and the tag to out. open checks the tag
// over the len bytes of ciphertext at in (the tag follows them) before it
// writes any plaintext; 0 when it is wrong. in and out are the same or apart.
void nuvio_gcm_seal(const nuvio_gcm_key *k, const uint8_t *nonce, uint8_t *out,
                    const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len);
int nuvio_gcm_open(const nuvio_gcm_key *k, const uint8_t *nonce, uint8_t *out,
                   const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len);
void nuvio_chacha_seal(const uint32_t *key, const uint8_t *nonce, uint8_t *out,
                       const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len);
int nuvio_chacha_open(const uint32_t *key, const uint8_t *nonce, uint8_t *out,
                      const uint8_t *in, size_t len, const uint8_t *ad, size_t ad_len);

#endif  // NUVIO_AEAD_ARM_H
