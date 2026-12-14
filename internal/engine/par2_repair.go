package engine

// Rebuilding lost slices. A recovery block is the sum of every input slice
// times its constant to the block's exponent, so each row starts as a block and
// has every present slice folded out of it, in any order and in any pieces;
// what is left solves for the lost ones. Rows may cover a window of the slices'
// bytes, a repair then taking one pass per window.
//
// Ported from AIOStreams' engine (crates/usenet/src/par2/repair.rs, AGPL-3.0;
// see NOTICE.md).

import (
	"runtime"
	"sync"
)

// Multiply-adds below this many bytes stay on one goroutine.
const par2PerThread = 8 << 20

type par2Repair struct {
	// width is the window's width, a whole number of blocks.
	width     int
	constants []uint16
	exponents []uint32
	rows      [][]byte
	spare     [][]byte
	words     []byte
}

// par2RowLen is the bytes a row of a width-byte window takes.
func par2RowLen(width int) int { return (width + gfBlock - 1) / gfBlock * gfBlock }

// newPar2Repair repairs width bytes of each slice of a set of inputs, with a
// row in each of rows, which hold par2RowLen bytes or more.
func newPar2Repair(inputs, width int, rows [][]byte) *par2Repair {
	width = par2RowLen(width)
	for _, r := range rows {
		if len(r) < width {
			panic("par2 repair row too short")
		}
	}
	return &par2Repair{width: width, constants: field().constants(inputs), spare: rows}
}

// started is the rows started, out of the ones given.
func (r *par2Repair) started() int  { return len(r.rows) }
func (r *par2Repair) capacity() int { return len(r.rows) + len(r.spare) }
func (r *par2Repair) full() bool    { return len(r.spare) == 0 }

// add starts a row from a recovery block's bytes in the window, which may stop short.
func (r *par2Repair) add(exponent uint32, b []byte) {
	row := r.spare[len(r.spare)-1]
	r.spare = r.spare[:len(r.spare)-1]
	row = row[:r.width]
	n := copy(row, b)
	clear(row[n:])
	r.rows = append(r.rows, row)
	r.exponents = append(r.exponents, exponent)
}

// fold folds bytes at offset in the window of a present slice out of every
// row. Each byte of each present slice must be folded once, and none of a lost one.
func (r *par2Repair) fold(slice, offset int, b []byte) {
	f := field()
	start := offset / gfBlock * gfBlock
	end := (offset + len(b) + gfBlock - 1) / gfBlock * gfBlock
	end = min(end, r.width)
	if cap(r.words) < end-start {
		r.words = make([]byte, end-start)
	}
	words := r.words[:end-start]
	clear(words)
	copy(words[offset-start:], b)
	coefs := make([]*gfCoef, len(r.exponents))
	for i, e := range r.exponents {
		coefs[i] = newCoef(f.pow(r.constants[slice], e))
	}
	rows := make([][]byte, len(r.rows))
	for i := range r.rows {
		rows[i] = r.rows[i][start:end]
	}
	mulAddWide(rows, coefs, words)
}

// finish solves for the lost slices once every other one is folded, handing
// out each one's window, in their order; false when there are more than rows,
// or the rows can't tell them apart.
func (r *par2Repair) finish(lost []int, out func(n int, b []byte)) bool {
	f, k, width := field(), len(lost), r.width
	if k > len(r.rows) {
		return false
	}
	r.rows = r.rows[:k]
	// Row e holds sum_j c_j^e * slice_j over the lost j. Eliminating on the
	// rows themselves leaves each one lost slice times its pivot.
	m := make([][]uint16, k)
	for i, e := range r.exponents[:k] {
		m[i] = make([]uint16, k)
		for j, l := range lost {
			m[i][j] = f.pow(r.constants[l], e)
		}
	}
	for col := 0; col < k; col++ {
		pivot := -1
		for row := col; row < k; row++ {
			if m[row][col] != 0 {
				pivot = row
				break
			}
		}
		if pivot < 0 {
			return false
		}
		m[col], m[pivot] = m[pivot], m[col]
		r.rows[col], r.rows[pivot] = r.rows[pivot], r.rows[col]
		inv := f.inv(m[col][col])
		pivotRow := append([]uint16(nil), m[col]...)
		var targets [][]byte
		var coefs []*gfCoef
		for row := 0; row < k; row++ {
			if row == col {
				continue
			}
			factor := f.mul(m[row][col], inv)
			if factor == 0 {
				continue
			}
			for x := range m[row] {
				m[row][x] ^= f.mul(factor, pivotRow[x])
			}
			targets = append(targets, r.rows[row][:width])
			coefs = append(coefs, newCoef(factor))
		}
		mulAddWide(targets, coefs, r.rows[col][:width])
	}
	scaled := make([]byte, width)
	for n, row := range r.rows {
		clear(scaled)
		newCoef(f.inv(m[n][n])).mulAdd(scaled, row[:width])
		out(n, scaled)
	}
	return true
}

// finishChecked is finish, then a check of the solution against every row
// beyond the lost slices' own: with every present slice folded out, each must
// equal what the solved slices give it. A wrong byte anywhere that went into
// the rows — a present slice's, a recovery block's — leaves a row that
// disagrees but for chance odds of 1 in 65536 a word. The rows checked; agree
// is false when any disagrees.
func (r *par2Repair) finishChecked(lost []int, out func(n int, b []byte)) (solved bool, checked int, agree bool) {
	k := len(lost)
	if k > len(r.rows) {
		return false, 0, false
	}
	extras := append([][]byte(nil), r.rows[k:]...)
	exponents := append([]uint32(nil), r.exponents[k:]...)
	f := field()
	solved = r.finish(lost, func(n int, b []byte) {
		for i, e := range exponents {
			newCoef(f.pow(r.constants[lost[n]], e)).mulAdd(extras[i][:r.width], b[:r.width])
		}
		out(n, b)
	})
	if !solved {
		return false, 0, false
	}
	agree = true
	for _, row := range extras {
		for _, c := range row[:r.width] {
			if c != 0 {
				agree = false
				break
			}
		}
	}
	return true, len(extras), agree
}

// mulAddWide is rows[i] ^= coefs[i] * src, with the rows shared among
// goroutines when there is enough work for them.
func mulAddWide(rows [][]byte, coefs []*gfCoef, src []byte) {
	threads := min(par2Threads(), len(rows)*len(src)/par2PerThread)
	if threads <= 1 {
		for i, row := range rows {
			coefs[i].mulAdd(row, src)
		}
		return
	}
	per := (len(rows) + threads - 1) / threads
	var wg sync.WaitGroup
	for from := 0; from < len(rows); from += per {
		to := min(from+per, len(rows))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := from; i < to; i++ {
				coefs[i].mulAdd(rows[i], src)
			}
		}()
	}
	wg.Wait()
}

// par2Threads is half the cores, so playback keeps the rest.
func par2Threads() int { return max(runtime.NumCPU()/2, 1) }
