package engine

// PAR2's GF(2^16), polynomial 0x1100b, and the multiply-accumulate a repair
// spends its time in: rows each folded with c * input for a constant of their
// own.
//
// Ported from AIOStreams' engine (crates/gf16, AGPL-3.0; see NOTICE.md). The
// SIMD kernels there are replaced by a portable kernel: each coefficient gets
// two 256-entry tables, so a 16-bit word costs two lookups, four words at a
// time through 64-bit loads. On ARM a NEON kernel (internal/gf16neon) takes all
// but short runs.

import (
	"encoding/binary"
	"sync"

	"github.com/NuvioMedia/nuvio-usenet-engine/internal/gf16neon"
)

// gfBlock is the unit rows are sized in, kept from the original so windows are
// planned identically.
const gfBlock = 128

type gfField struct {
	log [65536]uint16
	exp [131070]uint16
}

var gfOnce sync.Once
var gf *gfField

func field() *gfField {
	gfOnce.Do(func() {
		f := &gfField{}
		v := uint32(1)
		for i := 0; i < 65535; i++ {
			f.exp[i] = uint16(v)
			f.log[v] = uint16(i)
			v <<= 1
			if v&0x10000 != 0 {
				v ^= 0x1100b
			}
		}
		copy(f.exp[65535:], f.exp[:65535])
		gf = f
	})
	return gf
}

func (f *gfField) mul(a, b uint16) uint16 {
	if a == 0 || b == 0 {
		return 0
	}
	return f.exp[int(f.log[a])+int(f.log[b])]
}

func (f *gfField) pow(a uint16, e uint32) uint16 {
	switch {
	case e == 0:
		return 1
	case a == 0:
		return 0
	}
	return f.exp[(uint64(f.log[a])*uint64(e))%65535]
}

// inv is the inverse of a nonzero element.
func (f *gfField) inv(a uint16) uint16 { return f.exp[65535-int(f.log[a])] }

// constants are those of a recovery set's first n input slices: 2 to the
// powers coprime to 65535.
func (f *gfField) constants(n int) []uint16 {
	out := make([]uint16, 0, n)
	for x := uint32(1); x < 65535 && len(out) < n; x++ {
		if x%3 != 0 && x%5 != 0 && x%17 != 0 && x%257 != 0 {
			out = append(out, f.exp[x])
		}
	}
	return out
}

// gfCoef multiplies a little-endian word by c: lo[w&0xff] ^ hi[w>>8].
type gfCoef struct {
	c      uint16
	lo, hi [256]uint16
	neon   *gf16neon.Tables // nil without NEON
}

// neonMinBytes is the shortest run worth the call into C.
const neonMinBytes = 256

func newCoef(c uint16) *gfCoef {
	f := field()
	k := &gfCoef{c: c}
	for v := 0; v < 256; v++ {
		k.lo[v] = f.mul(c, uint16(v))
		k.hi[v] = f.mul(c, uint16(v)<<8)
	}
	if gf16neon.Available {
		k.neon = gf16neon.NewTables(&k.lo, &k.hi)
	}
	return k
}

// mulAdd is row ^= coef * src over little-endian 16-bit words; len(src) is
// even and no longer than row.
func (k *gfCoef) mulAdd(row, src []byte) {
	if k.c == 0 {
		return
	}
	if k.neon != nil && len(src) >= neonMinBytes {
		n := gf16neon.MulAdd(row, src, k.neon)
		row, src = row[n:], src[n:]
	}
	k.mulAddPortable(row, src)
}

func (k *gfCoef) mulAddPortable(row, src []byte) {
	n := len(src) &^ 7
	lo, hi := &k.lo, &k.hi
	for i := 0; i < n; i += 8 {
		s := binary.LittleEndian.Uint64(src[i:])
		p := uint64(lo[byte(s)]^hi[byte(s>>8)]) |
			uint64(lo[byte(s>>16)]^hi[byte(s>>24)])<<16 |
			uint64(lo[byte(s>>32)]^hi[byte(s>>40)])<<32 |
			uint64(lo[byte(s>>48)]^hi[byte(s>>56)])<<48
		binary.LittleEndian.PutUint64(row[i:], binary.LittleEndian.Uint64(row[i:])^p)
	}
	for i := n; i+1 < len(src); i += 2 {
		p := lo[src[i]] ^ hi[src[i+1]]
		row[i] ^= byte(p)
		row[i+1] ^= byte(p >> 8)
	}
}
