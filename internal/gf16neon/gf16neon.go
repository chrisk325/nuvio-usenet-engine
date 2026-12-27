//go:build cgo && (arm || arm64)

// Package gf16neon multiplies runs of GF(2^16) words by a constant with ARM's
// NEON instructions, for PAR2 repair.
package gf16neon

/*
#cgo arm CFLAGS: -mfpu=neon
#cgo noescape nuvio_gf16_mul_add
#cgo nocallback nuvio_gf16_mul_add
#include "gf16_neon.h"
*/
import "C"

import "unsafe"

// Available is whether MulAdd can run: this build and CPU have NEON.
var Available = C.nuvio_gf16_neon() != 0

// MulAdd is row ^= c * src over little-endian 16-bit words, for as many of
// src's bytes as fill whole vectors; it returns how many that was. row is at
// least as long as src and apart from it.
func MulAdd(row, src []byte, t *Tables) int {
	n := len(src) &^ 31
	if n == 0 {
		return 0
	}
	_ = row[n-1]
	C.nuvio_gf16_mul_add((*C.uint8_t)(unsafe.SliceData(row)), (*C.uint8_t)(unsafe.SliceData(src)), C.size_t(n), (*C.uint8_t)(&t[0]))
	return n
}
