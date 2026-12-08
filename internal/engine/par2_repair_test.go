package engine

import (
	"bytes"
	"testing"
)

func xorshiftBytes(x *uint64, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		*x ^= *x << 13
		*x ^= *x >> 7
		*x ^= *x << 17
		b[i] = byte(*x)
	}
	return b
}

// par2Block makes recovery block e of slices the way PAR2 makes it.
func par2Block(slices [][]byte, e uint32) []byte {
	f := field()
	constants := f.constants(len(slices))
	out := make([]byte, len(slices[0]))
	for i, s := range slices {
		c := f.pow(constants[i], e)
		for w := 0; w+1 < len(s); w += 2 {
			p := f.mul(c, uint16(s[w])|uint16(s[w+1])<<8)
			out[w] ^= byte(p)
			out[w+1] ^= byte(p >> 8)
		}
	}
	return out
}

func TestGF16(t *testing.T) {
	f := field()
	for _, a := range []uint16{1, 2, 3, 0x1234, 0xffff} {
		if f.mul(a, f.inv(a)) != 1 {
			t.Fatalf("inverse of %#x", a)
		}
	}
	c := f.constants(5)
	if c[0] != 2 || c[1] != 4 || c[2] != 16 {
		t.Fatalf("constants = %v, want 2, 4, 16, ...", c)
	}
	// The fast kernel agrees with word-by-word multiplication.
	x := uint64(0x9e3779b97f4a7c15)
	src := xorshiftBytes(&x, 1030)
	for _, k := range []uint16{0, 1, 0x100b, 0xbeef} {
		row := xorshiftBytes(&x, len(src))
		want := append([]byte(nil), row...)
		for w := 0; w < len(src); w += 2 {
			p := f.mul(k, uint16(src[w])|uint16(src[w+1])<<8)
			want[w] ^= byte(p)
			want[w+1] ^= byte(p >> 8)
		}
		newCoef(k).mulAdd(row, src)
		if !bytes.Equal(row, want) {
			t.Fatalf("mulAdd by %#x", k)
		}
	}
}

// Slices lost from a set rebuild from recovery blocks made the way PAR2 makes
// them, a window at a time, folded in uneven pieces.
func TestPar2RebuildsLostSlices(t *testing.T) {
	const slice, inputs = 1000, 9
	x := uint64(0x2545f4914f6cdd1d)
	slices := make([][]byte, inputs)
	for i := range slices {
		slices[i] = xorshiftBytes(&x, slice)
	}
	type block struct {
		e uint32
		b []byte
	}
	var blocks []block
	for _, e := range []uint32{3, 0, 7, 9} {
		blocks = append(blocks, block{e, par2Block(slices, e)})
	}
	lost := []int{1, 4, 8}
	rebuilt := make([][]byte, len(lost))
	for i := range rebuilt {
		rebuilt[i] = make([]byte, slice)
	}
	// Windows of 512 and 488 bytes; the spare row goes unused.
	for _, w := range [][2]int{{0, 512}, {512, slice}} {
		from, to := w[0], w[1]
		width := to - from
		rows := make([][]byte, len(blocks))
		for i := range rows {
			rows[i] = make([]byte, 512)
		}
		r := newPar2Repair(inputs, width, rows)
		for _, b := range blocks {
			r.add(b.e, b.b[from:to])
		}
		for i, s := range slices {
			if i == 1 || i == 4 || i == 8 {
				continue
			}
			// Odd offsets too: a piece may start in the middle of a word.
			mid := from + min(333, width)
			r.fold(i, 0, s[from:mid])
			r.fold(i, mid-from, s[mid:to])
		}
		if !r.finish(lost, func(n int, b []byte) { copy(rebuilt[n][from:to], b[:width]) }) {
			t.Fatal("finish failed")
		}
	}
	for n, i := range lost {
		if !bytes.Equal(rebuilt[n], slices[i]) {
			t.Fatalf("slice %d not rebuilt", i)
		}
	}
}

func TestPar2BlocksOf(t *testing.T) {
	for name, want := range map[string]uint32{"Movie.vol03+04.par2": 4, "x.VOL0+1.PAR2": 1, "x.par2": 0, "x.vol1+z.par2": 0} {
		got, _ := par2BlocksOf(name)
		if got != want {
			t.Fatalf("%s: %d, want %d", name, got, want)
		}
	}
}
