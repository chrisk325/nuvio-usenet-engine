//go:build cgo && linux

package nativetls

/*
#cgo CFLAGS: -mfpu=neon -I${SRCDIR}/boringssl/include
#cgo noescape nuvio_gcm_init
#cgo nocallback nuvio_gcm_init
#cgo noescape nuvio_gcm_seal
#cgo nocallback nuvio_gcm_seal
#cgo noescape nuvio_gcm_open
#cgo nocallback nuvio_gcm_open
#cgo noescape nuvio_chacha_seal
#cgo nocallback nuvio_chacha_seal
#cgo noescape nuvio_chacha_open
#cgo nocallback nuvio_chacha_open
#include "aead_arm.h"
*/
import "C"

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"unsafe"
)

const (
	cpuNEON  = C.NUVIO_CPU_NEON
	cpuAES   = C.NUVIO_CPU_AES
	cpuPMULL = C.NUVIO_CPU_PMULL

	nonceSize = C.NUVIO_NONCE
	tagSize   = C.NUVIO_TAG
)

var errOpen = errors.New("nativetls: message authentication failed")

func cpuFeatures() uint32 { return uint32(C.nuvio_cpu()) }

// gcm is AES-GCM with a 12-byte nonce. The key is only read after newGCMFor, so
// one may be used from several goroutines.
type gcm struct{ key C.nuvio_gcm_key }

func newGCM(key []byte) cipher.AEAD { return newGCMFor(key, cpuFeatures()) }

// newGCMFor is newGCM with the CPU features to use, all of which it must have.
func newGCMFor(key []byte, cpu uint32) cipher.AEAD {
	if len(key) != 16 && len(key) != 32 {
		return nil
	}
	g := new(gcm)
	C.nuvio_gcm_init(&g.key, bytePointer(key), C.size_t(len(key)), C.uint32_t(cpu))
	return g
}

func (g *gcm) NonceSize() int { return nonceSize }
func (g *gcm) Overhead() int  { return tagSize }

func (g *gcm) Seal(dst, nonce, plaintext, ad []byte) []byte {
	ret, out := sealBuffer(dst, nonce, plaintext)
	C.nuvio_gcm_seal(&g.key, bytePointer(nonce), bytePointer(out), bytePointer(plaintext), C.size_t(len(plaintext)), bytePointer(ad), C.size_t(len(ad)))
	return ret
}

func (g *gcm) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	ret, out, err := openBuffer(dst, nonce, ciphertext)
	if err != nil {
		return nil, err
	}
	if C.nuvio_gcm_open(&g.key, bytePointer(nonce), bytePointer(out), bytePointer(ciphertext), C.size_t(len(out)), bytePointer(ad), C.size_t(len(ad))) == 0 {
		return nil, errOpen
	}
	return ret, nil
}

// chacha is ChaCha20-Poly1305 as in RFC 8439.
type chacha struct{ key [8]C.uint32_t }

func newChaCha(key []byte) cipher.AEAD {
	if len(key) != 32 {
		return nil
	}
	c := new(chacha)
	for i := range c.key {
		c.key[i] = C.uint32_t(binary.LittleEndian.Uint32(key[4*i:]))
	}
	return c
}

func (c *chacha) NonceSize() int { return nonceSize }
func (c *chacha) Overhead() int  { return tagSize }

func (c *chacha) Seal(dst, nonce, plaintext, ad []byte) []byte {
	ret, out := sealBuffer(dst, nonce, plaintext)
	C.nuvio_chacha_seal(&c.key[0], bytePointer(nonce), bytePointer(out), bytePointer(plaintext), C.size_t(len(plaintext)), bytePointer(ad), C.size_t(len(ad)))
	return ret
}

func (c *chacha) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	ret, out, err := openBuffer(dst, nonce, ciphertext)
	if err != nil {
		return nil, err
	}
	if C.nuvio_chacha_open(&c.key[0], bytePointer(nonce), bytePointer(out), bytePointer(ciphertext), C.size_t(len(out)), bytePointer(ad), C.size_t(len(ad))) == 0 {
		return nil, errOpen
	}
	return ret, nil
}

func bytePointer(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.SliceData(b)) }

// sealBuffer extends dst for plaintext's ciphertext and tag: the whole result,
// and the part to write.
func sealBuffer(dst, nonce, plaintext []byte) (ret, out []byte) {
	if len(nonce) != nonceSize {
		panic("nativetls: incorrect nonce length")
	}
	ret = slices.Grow(dst, len(plaintext)+tagSize)[:len(dst)+len(plaintext)+tagSize]
	out = ret[len(dst):]
	if inexactOverlap(out, plaintext) {
		panic("nativetls: invalid buffer overlap")
	}
	return ret, out
}

// openBuffer extends dst for ciphertext's plaintext.
func openBuffer(dst, nonce, ciphertext []byte) (ret, out []byte, err error) {
	if len(nonce) != nonceSize {
		panic("nativetls: incorrect nonce length")
	}
	if len(ciphertext) < tagSize {
		return nil, nil, errOpen
	}
	n := len(ciphertext) - tagSize
	ret = slices.Grow(dst, n)[:len(dst)+n]
	out = ret[len(dst):]
	if inexactOverlap(out, ciphertext) {
		panic("nativetls: invalid buffer overlap")
	}
	return ret, out, nil
}

// inexactOverlap reports whether a and b share memory without starting at the
// same byte, which the assembly doesn't allow.
func inexactOverlap(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 || &a[0] == &b[0] {
		return false
	}
	a0, b0 := uintptr(unsafe.Pointer(&a[0])), uintptr(unsafe.Pointer(&b[0]))
	return a0 < b0+uintptr(len(b)) && b0 < a0+uintptr(len(a))
}

// selfTestLengths take every path through the assembly: nothing, single blocks,
// the shortest vectorised input, uneven tails and a full TLS record.
var selfTestLengths = []int{0, 1, 16, 63, 127, 128, 191, 192, 255, 1024 + 7, 16384 + 1}

// selfTestTags are the tags Go's own ciphers give selfTestMessage over all the
// lengths above, folded together; TestSelfTestTags derives them.
const (
	selfTestGCM128 = "b5624ce7cc20af862dd7dd80bdd41ed2"
	selfTestGCM256 = "aaae41e45c6ec6e5bca2a84f813e91a0"
	selfTestChaCha = "54d3ee983d201ebe444e8b0e4fa037d5"
)

func selfTestBytes(n, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*i + 7*i + seed + i>>8)
	}
	return b
}

// selfTestRun folds the tags of every test message, and checks that each opens
// in place to what was sealed and not at all once damaged; nil when one doesn't.
func selfTestRun(a cipher.AEAD) []byte {
	sum := make([]byte, tagSize)
	for i, n := range selfTestLengths {
		plain, nonce, ad := selfTestBytes(n, i), selfTestBytes(nonceSize, 3*i), selfTestBytes(5+8*(i%2), 5*i)
		sealed := a.Seal(nil, nonce, plain, ad)
		for j, b := range sealed[n:] {
			sum[(j+i)%tagSize] ^= b
		}
		sealed[(n+tagSize)/2] ^= 1
		if _, err := a.Open(nil, nonce, sealed, ad); err == nil {
			return nil
		}
		sealed[(n+tagSize)/2] ^= 1
		if opened, err := a.Open(sealed[:0], nonce, sealed, ad); err != nil || !bytes.Equal(opened, plain) {
			return nil
		}
	}
	return sum
}

// selfTest checks the ciphers as this CPU runs them against known answers, so
// that a CPU or kernel that misreports itself keeps Go's instead of failing
// every connection.
func selfTest(cpu uint32) bool {
	return hex.EncodeToString(selfTestRun(newGCMFor(selfTestBytes(16, 1), cpu))) == selfTestGCM128 &&
		hex.EncodeToString(selfTestRun(newGCMFor(selfTestBytes(32, 2), cpu))) == selfTestGCM256 &&
		hex.EncodeToString(selfTestRun(newChaCha(selfTestBytes(32, 3)))) == selfTestChaCha
}
