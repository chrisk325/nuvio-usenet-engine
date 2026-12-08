package engine

// Zero-filled bytes in an AVI file rewritten as JUNK chunks as they are served,
// so a demuxer skips the damage instead of decoding zeros as frames:
//
//   - A chunk whose header is intact and whose bytes were damaged goes out as a
//     JUNK chunk of the same size: only its id changes.
//   - Damage over a chunk header becomes one JUNK chunk to the next validated
//     chunk, or to the end of the list it is in, looked for at most
//     voidLookahead bytes ahead.
//
// As with Matroska, the output is always as long as the input, the original
// bytes riding through as JUNK payload, and a JUNK chunk placed over a header
// is kept in the file's plan so a request starting there gets the same one.
// Whatever can't be rewritten is served as it is.

import (
	"encoding/binary"
)

const (
	// Chunks up to this size are held whole before they go out, so a damaged one
	// can become JUNK; larger ones go out as they come.
	riffMaxHeld = 64 << 20
	// How much a request starting inside a file holds back while it looks for a
	// chunk to follow the file's structure from.
	riffSyncWindow = 4 << 20
)

var riffJunk = []byte("JUNK")

type riffMode int

const (
	riffSync   riffMode = iota // Looking for a chunk to follow the structure from.
	riffTrack                  // At a chunk boundary, reading the next header.
	riffLeaf                   // Holding a chunk until its end.
	riffRaw                    // A chunk too large to hold going out as it is.
	riffSeek                   // Damage over a header: holding bytes until the next chunk.
	riffReplay                 // A JUNK chunk placed before going out again.
)

type riffFill struct {
	size, cursor int64
	mode         riffMode
	stack        []int64 // The ends of the RIFF and LIST chunks around the cursor.
	held         []byte
	heldAt       int64
	scanFrom     int64 // The first offset not yet tried as a chunk start.
	end          int64 // The end of the chunk being held, passed through or replayed.
	junk         []byte
	movi         [2]int64 // The first movi list's chunks, from the file's head; zero when unknown.
	plan         *voidPlan
	started      bool
	atStart      bool // Syncing from where the request starts: its first header is trusted.
	holes        [][2]int64
	out          func([]byte)
}

func newRiffFill(start, size int64, movi [2]int64, plan *voidPlan) *riffFill {
	return &riffFill{size: size, cursor: start, movi: movi, plan: plan}
}

// aviMovi is where the chunks of an AVI file's first movi list lie, from its head.
func aviMovi(head []byte) [2]int64 {
	ranges, ok := aviCritical(head)
	if !ok || len(ranges) == 0 {
		return [2]int64{}
	}
	start := ranges[0][1] // Just past "LIST", its size and "movi".
	size := int64(binary.LittleEndian.Uint32(head[start-8 : start-4]))
	return [2]int64{start, start - 4 + size}
}

func (f *riffFill) feed(input []byte, holes [][2]int64, out func([]byte)) {
	f.out, f.holes = out, holes
	if !f.started {
		f.started = true
		switch end, placed := f.plan.voidAt(f.cursor); {
		case placed:
			f.replay(end)
		case inHole(holes, f.cursor):
			f.enclose(f.cursor)
			f.seek(f.cursor)
		case f.cursor == 0:
			f.mode = riffTrack // A file starts with its RIFF header.
		default:
			f.mode = riffSync
			f.heldAt, f.scanFrom = f.cursor, f.cursor
			f.atStart = true
		}
	}
	f.run(input)
}

// chunkStartsAt says whether input starts with the header of a chunk a movi list
// holds, sized to fit the file.
func (f *riffFill) chunkStartsAt(input []byte) bool {
	if len(input) < 8 || !riffKnown(input[:4]) || riffMaster(input[:4]) {
		return false
	}
	size := int64(binary.LittleEndian.Uint32(input[4:8]))
	return size <= riffMaxHeld*4 && f.heldAt+8+size <= f.size
}

func (f *riffFill) finish(out func([]byte)) {
	f.out = out
	if f.mode == riffSeek && f.cursor == f.size && f.place(f.size) {
		return
	}
	f.emit(f.held)
	f.held = nil
}

func (f *riffFill) emit(b []byte) {
	if len(b) > 0 {
		f.out(b)
	}
}

// take moves up to n bytes of input from i into held.
func (f *riffFill) take(input []byte, i int, n int64) int {
	k := int(min(n, int64(len(input)-i)))
	f.held = append(f.held, input[i:i+k]...)
	f.cursor += int64(k)
	return i + k
}

func (f *riffFill) run(input []byte) {
	i := 0
	for i < len(input) {
		switch f.mode {
		case riffTrack:
			i = f.runTrack(input, i)
		case riffLeaf:
			i = f.take(input, i, f.end-f.cursor)
			if f.cursor == f.end {
				f.endLeaf()
			}
		case riffRaw, riffReplay:
			k := int(min(f.end-f.cursor, int64(len(input)-i)))
			span := input[i : i+k]
			if f.mode == riffReplay && len(f.junk) > 0 {
				// The JUNK header in place of the bytes it covers.
				n := min(len(f.junk), len(span))
				f.emit(f.junk[:n])
				f.junk, span = f.junk[n:], span[n:]
			}
			f.emit(span)
			i += k
			f.cursor += int64(k)
			if f.cursor == f.end {
				if f.mode == riffReplay {
					f.enclose(f.end)
				}
				f.mode = riffTrack
			}
		case riffSeek:
			i = f.runSeek(input, i)
		case riffSync:
			i = f.runSync(input, i)
		}
	}
}

func (f *riffFill) parentEnd() int64 {
	for n := len(f.stack); n > 0 && f.cursor >= f.stack[n-1]; n = len(f.stack) {
		f.stack = f.stack[:n-1]
	}
	if n := len(f.stack); n > 0 {
		return f.stack[n-1]
	}
	return f.size
}

// enclose sets what encloses at, after the structure was lost: the first movi
// list when at lies in it, else nothing known.
func (f *riffFill) enclose(at int64) {
	f.stack = nil
	if f.movi[1] > 0 && at >= f.movi[0] && at < f.movi[1] {
		f.stack = []int64{f.movi[1]}
	}
}

func (f *riffFill) runTrack(input []byte, i int) int {
	parent := f.parentEnd()
	if len(f.held) == 0 {
		if inHole(f.holes, f.cursor) {
			f.seek(f.cursor)
			return i
		}
		f.heldAt = f.cursor
	}
	// A header is an id and a size; a RIFF or LIST one has its form type after.
	need := int64(8)
	if len(f.held) >= 8 && riffMaster(f.held[:4]) {
		need = 12
	}
	for {
		i = f.take(input, i, need-int64(len(f.held)))
		if int64(len(f.held)) < need {
			return i
		}
		if need == 8 && riffMaster(f.held[:4]) {
			need = 12
			continue
		}
		break
	}
	if overlaps(f.holes, f.heldAt, f.heldAt+need) {
		f.mode, f.scanFrom = riffSeek, f.heldAt+8
		return i
	}
	size := int64(binary.LittleEndian.Uint32(f.held[4:8]))
	end := f.heldAt + 8 + size
	if !riffMaster(f.held[:4]) {
		end += size & 1
	}
	if end == parent+1 {
		end = parent // A last chunk's pad byte past its list.
	}
	if !printable(f.held[:4]) || end > parent || end < f.cursor {
		f.lose()
		return i
	}
	switch {
	case riffMaster(f.held[:4]):
		f.emit(f.held)
		f.held = nil
		f.stack = append(f.stack, end)
	case end-f.heldAt > riffMaxHeld:
		f.emit(f.held)
		f.held = nil
		f.mode, f.end = riffRaw, end
	default:
		f.mode, f.end = riffLeaf, end
		if f.cursor == end {
			f.endLeaf()
		}
	}
	return i
}

// endLeaf sends the chunk held whole: as JUNK when its bytes were damaged.
func (f *riffFill) endLeaf() {
	if overlaps(f.holes, f.heldAt+8, f.end) {
		copy(f.held, riffJunk)
	}
	f.emit(f.held)
	f.held = nil
	f.mode = riffTrack
}

// lose gives up following the structure here: held bytes go out as they came,
// and the next validated chunk is looked for.
func (f *riffFill) lose() {
	f.emit(f.held)
	f.held = nil
	f.mode = riffSync
	f.heldAt, f.scanFrom = f.cursor, f.cursor
}

// seek starts holding bytes from start, damaged over a chunk header, until the
// next validated chunk shows how long a JUNK chunk covering them is.
func (f *riffFill) seek(start int64) {
	f.mode = riffSeek
	f.heldAt, f.scanFrom = start, start+8
}

func (f *riffFill) runSeek(input []byte, i int) int {
	parent := f.parentEnd()
	room := voidLookahead - int64(len(f.held))
	if room <= 0 {
		f.lose()
		return i
	}
	i = f.take(input, i, min(room, parent-f.cursor))
	if k, ok := f.scan(parent); ok {
		f.place(k)
		return i
	}
	if f.cursor >= parent && f.place(parent) {
		return i
	}
	if int64(len(f.held)) >= voidLookahead {
		f.lose()
	}
	return i
}

// place emits the JUNK chunk from where the held bytes start to k, the held
// bytes its payload, and follows the structure again from k.
func (f *riffFill) place(k int64) bool {
	header := junkHeader(k - f.heldAt)
	if header == nil {
		f.lose()
		return false
	}
	f.plan.place(f.heldAt, k)
	tail := append([]byte(nil), f.held[k-f.heldAt:]...)
	f.emit(header)
	f.emit(f.held[len(header) : k-f.heldAt])
	f.held = nil
	f.cursor -= int64(len(tail))
	f.mode = riffTrack
	f.run(tail)
	return true
}

// junkHeader is the header of a JUNK chunk spanning exactly span bytes; nil
// when none can. A chunk and its pad byte always span an even number.
func junkHeader(span int64) []byte {
	if span < 8 || span&1 == 1 || span-8 > 0xffffffff {
		return nil
	}
	size := span - 8
	h := append([]byte(nil), riffJunk...)
	return binary.LittleEndian.AppendUint32(h, uint32(size))
}

func (f *riffFill) replay(end int64) {
	f.junk = junkHeader(end - f.cursor)
	if f.junk == nil {
		f.mode = riffSync
		f.heldAt, f.scanFrom = f.cursor, f.cursor
		return
	}
	f.mode, f.end = riffReplay, end
}

func (f *riffFill) runSync(input []byte, i int) int {
	if len(f.held) == 0 {
		if end, ok := f.plan.voidAt(f.cursor); ok {
			f.replay(end)
			return i
		}
		f.heldAt, f.scanFrom = f.cursor, f.cursor
	}
	i = f.take(input, i, int64(len(input)-i))
	if f.atStart {
		if len(f.held) < 8 {
			return i
		}
		f.atStart = false
		// Players seek to chunk starts, from the file's index: a sane chunk header
		// where the request starts is followed from there.
		if f.chunkStartsAt(f.held) {
			held := f.held
			f.held, f.cursor = nil, f.heldAt
			f.enclose(f.cursor)
			f.mode = riffTrack
			f.run(held)
			return i
		}
	}
	if k, ok := f.scan(f.size); ok {
		f.emit(f.held[:k-f.heldAt])
		tail := append([]byte(nil), f.held[k-f.heldAt:]...)
		f.held = nil
		f.cursor = k
		f.enclose(k)
		f.mode = riffTrack
		f.run(tail)
		return i
	}
	if len(f.held) >= riffSyncWindow {
		// What was tried and rejected goes out; a chunk whose successor lies past
		// the window is passed over.
		if f.scanFrom == f.heldAt {
			f.scanFrom++
		}
		f.emit(f.held[:f.scanFrom-f.heldAt])
		f.held = append([]byte(nil), f.held[f.scanFrom-f.heldAt:]...)
		f.heldAt = f.scanFrom
	}
	return i
}

// scan looks through the held bytes for a validated chunk start at or after
// scanFrom: one whose header is sane and whose successor, a following chunk or
// the end of what encloses it, is too. It stops where it needs more bytes.
func (f *riffFill) scan(limit int64) (int64, bool) {
	at := func(k int64) []byte { return f.held[k-f.heldAt:] }
	heldEnd := f.heldAt + int64(len(f.held))
	for ; f.scanFrom+8 <= heldEnd; f.scanFrom++ {
		k := f.scanFrom
		if inHole(f.holes, k) {
			continue
		}
		h := at(k)
		if !riffKnown(h[:4]) {
			continue
		}
		size := int64(binary.LittleEndian.Uint32(h[4:8]))
		var next int64
		if riffMaster(h[:4]) {
			if k+16 > heldEnd {
				return 0, false
			}
			if string(h[:4]) == "RIFF" && string(h[8:12]) != "AVIX" || string(h[:4]) == "LIST" && !printable(h[8:12]) {
				continue
			}
			if k+8+size > limit || !riffKnown(h[12:16]) {
				continue
			}
			return k, true
		}
		if size > riffMaxHeld*4 {
			continue
		}
		next = k + 8 + size + size&1
		switch {
		case next == limit || next == limit+1 || next == f.size:
			return k, true
		case next > limit:
			continue
		case next+4 > heldEnd:
			if next-f.heldAt >= voidLookahead {
				continue
			}
			return 0, false
		case riffKnown(at(next)[:4]):
			return k, true
		}
	}
	return 0, false
}

func riffMaster(id []byte) bool {
	return string(id) == "RIFF" || string(id) == "LIST"
}

// riffKnown says whether id names a chunk an AVI's movi list or its RIFF holds:
// a stream's frames ("00dc", "01wb"...), an index, JUNK, a list.
func riffKnown(id []byte) bool {
	switch string(id) {
	case "RIFF", "LIST", "JUNK", "idx1":
		return true
	}
	digit := func(b byte) bool { return b >= '0' && b <= '9' }
	if digit(id[0]) && digit(id[1]) {
		switch string(id[2:4]) {
		case "dc", "db", "wb", "tx", "pc":
			return true
		}
	}
	return id[0] == 'i' && id[1] == 'x' && digit(id[2]) && digit(id[3])
}

func printable(id []byte) bool {
	for _, b := range id {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

// overlaps says whether any hole touches [begin, end).
func overlaps(holes [][2]int64, begin, end int64) bool {
	for _, h := range holes {
		if begin < h[1] && end > h[0] {
			return true
		}
	}
	return false
}
