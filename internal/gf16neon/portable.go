//go:build !(cgo && (arm || arm64))

// Package gf16neon multiplies runs of GF(2^16) words by a constant with ARM's
// NEON instructions, for PAR2 repair.
package gf16neon

// Available is whether MulAdd can run: this build and CPU have NEON.
const Available = false

// MulAdd does nothing here, and returns the bytes it did.
func MulAdd(row, src []byte, t *Tables) int { return 0 }
