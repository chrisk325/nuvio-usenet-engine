package engine

// Zero-filled bytes in a Matroska file rewritten into valid EBML as they are
// served, so a demuxer skips the damage instead of failing on it. Ported from
// AIOStreams' engine (crates/usenet/src/ebml), AGPL-3.0; see NOTICE.md.
//
//   - Zeros inside a leaf whose header is intact stay, except at a Block or
//     SimpleBlock's first payload byte, which becomes 0x81: strict demuxers read
//     the track number there.
//   - From the first element boundary inside damage, Void elements span each
//     enclosing master to its end, innermost first.
//   - Damage that outlives its Cluster becomes one Segment-level Void to the next
//     validated Cluster, looked for at most voidLookahead bytes ahead.
//
// The output is always as long as the input, the original bytes riding through
// as Void payload, so overlapping range requests agree. Whatever can't be
// rewritten is served as it is, and the rewriter looks for the next Cluster to
// carry on from.

import (
	"bytes"
	"math/bits"
	"sync"
)

const (
	ebmlHeaderID   = 0x1a45dfa3
	ebmlSegment    = 0x18538067
	ebmlSeekHead   = 0x114d9b74
	ebmlInfo       = 0x1549a966
	ebmlTracks     = 0x1654ae6b
	ebmlCluster    = 0x1f43b675
	ebmlBlockGroup = 0xa0
	ebmlSimple     = 0xa3
	ebmlBlock      = 0xa1
	ebmlTimestamp  = 0xe7
	ebmlCRC32      = 0xbf
	ebmlVoid       = 0xec

	// An element header's most bytes: a 4-byte id and an 8-byte size.
	ebmlMaxHeader = 12
	// The longest Cluster header prefix that can straddle two chunks.
	ebmlScanCarry = 27
	// Bytes after a carry that decide a header starting inside it.
	ebmlScanHead = 64
	// How far ahead a Segment-level Void looks for the next Cluster.
	voidLookahead = 16 << 20
	// Clusters larger than this are taken for misreads.
	ebmlMaxCluster = 512 << 20
)

var clusterMagic = []byte{0x1f, 0x43, 0xb6, 0x75}

type vint int

const (
	vintOK vint = iota
	vintShort
	vintBad
)

func ebmlDescends(id uint32) bool {
	return id == ebmlSegment || id == ebmlCluster || id == ebmlBlockGroup
}

func ebmlVintLen(first byte, max int) (int, bool) {
	n := bits.LeadingZeros8(first) + 1
	return n, n <= max
}

// ebmlReadID reads an element id, its length marker kept (a Cluster reads 0x1f43b675).
func ebmlReadID(buf []byte, pos int) (uint32, int, vint) {
	if pos >= len(buf) {
		return 0, 0, vintShort
	}
	n, ok := ebmlVintLen(buf[pos], 4)
	if !ok {
		return 0, 0, vintBad
	}
	if pos+n > len(buf) {
		return 0, 0, vintShort
	}
	var id uint32
	for _, b := range buf[pos : pos+n] {
		id = id<<8 | uint32(b)
	}
	return id, n, vintOK
}

// ebmlReadSize reads an element size without its marker, and whether it is the
// reserved "unknown".
func ebmlReadSize(buf []byte, pos int) (uint64, bool, int, vint) {
	if pos >= len(buf) {
		return 0, false, 0, vintShort
	}
	first := buf[pos]
	n, ok := ebmlVintLen(first, 8)
	if !ok {
		return 0, false, 0, vintBad
	}
	if pos+n > len(buf) {
		return 0, false, 0, vintShort
	}
	mask := byte(0xff) >> n
	size := uint64(first & mask)
	ones := first&mask == mask
	for _, b := range buf[pos+1 : pos+n] {
		size = size<<8 | uint64(b)
		ones = ones && b == 0xff
	}
	return size, ones, n, vintOK
}

// voidHeader is a Void header whose element, header and payload, spans exactly
// span bytes; nil when none can.
func voidHeader(span uint64) []byte {
	for n := uint64(1); n <= 8; n++ {
		if span < 1+n {
			continue
		}
		payload := span - 1 - n
		// All ones means "unknown size".
		if payload < (uint64(1)<<(7*n))-1 {
			out := make([]byte, 1+n)
			out[0] = ebmlVoid
			for k := uint64(0); k < n; k++ {
				out[1+k] = byte(payload >> (8 * (n - 1 - k)))
			}
			out[1] |= 0x80 >> (n - 1)
			return out
		}
	}
	return nil
}

type clusterCheck int

const (
	clusterAt clusterCheck = iota
	clusterNot
	clusterNeedMore
)

// ebmlClusterAt says whether a Cluster starts at pos: its id, a sane known size,
// then a Timestamp, or a 4-byte CRC-32 and then a Timestamp, as some muxers write.
func ebmlClusterAt(buf []byte, pos int) clusterCheck {
	id, idLen, st := ebmlReadID(buf, pos)
	switch st {
	case vintShort:
		return clusterNeedMore
	case vintBad:
		return clusterNot
	}
	if id != ebmlCluster {
		return clusterNot
	}
	size, unknown, sizeLen, st := ebmlReadSize(buf, pos+idLen)
	switch {
	case st == vintShort:
		return clusterNeedMore
	case st == vintBad || unknown || size == 0 || size > ebmlMaxCluster:
		return clusterNot
	}
	child := pos + idLen + sizeLen
	cid, cLen, st := ebmlReadID(buf, child)
	switch {
	case st == vintShort:
		return clusterNeedMore
	case st != vintOK:
		return clusterNot
	case cid == ebmlTimestamp:
		return clusterAt
	case cid != ebmlCRC32:
		return clusterNot
	}
	crc, unknown, crcLen, st := ebmlReadSize(buf, child+cLen)
	switch {
	case st == vintShort:
		return clusterNeedMore
	case st == vintBad || unknown || crc != 4:
		return clusterNot
	}
	tid, _, st := ebmlReadID(buf, child+cLen+crcLen+4)
	switch {
	case st == vintShort:
		return clusterNeedMore
	case st == vintOK && tid == ebmlTimestamp:
		return clusterAt
	}
	return clusterNot
}

// ebmlFrame is an open master element; end < 0 for an unknown-size master.
type ebmlFrame struct {
	id  uint32
	end int64
}

type ebmlLeaf struct {
	id           uint32
	payload, end int64
}

type ebmlPosition int

const (
	posBoundary ebmlPosition = iota
	posInHeader
	posInLeaf
	posOpenEnded
	posLost
)

// ebmlTracker follows a Matroska file's element headers through the bytes
// served, skipping leaf payloads by size, so the rewriter can ask what encloses
// a byte and where it ends.
type ebmlTracker struct {
	size   int64
	pos    int64
	synced bool
	lost   string
	stack  []ebmlFrame
	leaf   *ebmlLeaf
	carry  []byte // A header cut by the end of a chunk.
}

func (t *ebmlTracker) tracking() bool { return t.synced && t.lost == "" }

func (t *ebmlTracker) advance(buf []byte) {
	if !t.tracking() || len(buf) == 0 {
		t.pos += int64(len(buf))
		return
	}
	carried := int64(len(t.carry))
	work := buf
	if carried > 0 {
		work = append(t.carry, buf...)
		t.carry = nil
	}
	base := t.pos - carried
	i := 0
	for i < len(work) {
		if t.leaf != nil {
			left := t.leaf.end - (base + int64(i))
			if left > int64(len(work)-i) {
				i = len(work)
				break
			}
			i += int(left)
			t.leaf = nil
			t.popDone(base + int64(i))
			continue
		}
		t.popDone(base + int64(i))
		if len(work)-i < ebmlMaxHeader && !ebmlHeaderFits(work, i) {
			t.carry = append([]byte(nil), work[i:]...)
			i = len(work)
			break
		}
		id, idLen, st := ebmlReadID(work, i)
		if st != vintOK {
			t.lose("bad element id")
			break
		}
		size, unknown, sizeLen, st := ebmlReadSize(work, i+idLen)
		if st != vintOK {
			t.lose("bad element size")
			break
		}
		header := idLen + sizeLen
		payload := base + int64(i+header)
		if unknown {
			if id == ebmlSegment || ebmlDescends(id) {
				end := int64(-1)
				if id == ebmlSegment {
					end = t.size
				}
				t.stack = append(t.stack, ebmlFrame{id: id, end: end})
				i += header
				continue
			}
			t.lose("unknown-size leaf")
			break
		}
		if size > uint64(1)<<62 {
			t.lose("element too large")
			break
		}
		end := payload + int64(size)
		if n := len(t.stack); n > 0 && t.stack[n-1].end >= 0 && end > t.stack[n-1].end {
			t.lose("element runs past its parent")
			break
		}
		if ebmlDescends(id) {
			// A Cluster closes an unknown-size one before it.
			if n := len(t.stack); id == ebmlCluster && n > 0 && t.stack[n-1].id == ebmlCluster && t.stack[n-1].end < 0 {
				t.stack = t.stack[:n-1]
			}
			t.stack = append(t.stack, ebmlFrame{id: id, end: end})
			i += header
			continue
		}
		i += header
		t.leaf = &ebmlLeaf{id: id, payload: payload, end: end}
	}
	t.pos = base + int64(i)
}

func (t *ebmlTracker) lose(why string) {
	if t.lost == "" {
		t.lost = why
	}
}

func (t *ebmlTracker) popDone(at int64) {
	for n := len(t.stack); n > 0 && t.stack[n-1].end >= 0 && at >= t.stack[n-1].end; n = len(t.stack) {
		t.stack = t.stack[:n-1]
	}
}

// position says what the next byte is part of.
func (t *ebmlTracker) position() (ebmlPosition, ebmlLeaf) {
	if !t.tracking() {
		return posLost, ebmlLeaf{}
	}
	if len(t.carry) > 0 {
		return posInHeader, ebmlLeaf{}
	}
	t.popDone(t.pos)
	if n := len(t.stack); n > 0 && t.stack[n-1].end < 0 {
		return posOpenEnded, ebmlLeaf{}
	}
	if t.leaf != nil {
		if t.leaf.end > t.pos {
			return posInLeaf, *t.leaf
		}
		// A leaf ending here: its end is a boundary.
		t.leaf = nil
		t.popDone(t.pos)
	}
	return posBoundary, ebmlLeaf{}
}

func (t *ebmlTracker) innermost() (ebmlFrame, bool) {
	t.popDone(t.pos)
	if n := len(t.stack); n > 0 {
		return t.stack[n-1], true
	}
	return ebmlFrame{}, false
}

// resync tracks again from a validated Cluster start, under a Segment to the
// end of the file.
func (t *ebmlTracker) resync(at int64) {
	t.pos = at
	t.synced = true
	t.lost = ""
	t.leaf = nil
	t.carry = nil
	t.stack = []ebmlFrame{{id: ebmlSegment, end: t.size}}
}

// ebmlHeaderFits says whether a whole element header starts at work[i].
func ebmlHeaderFits(work []byte, i int) bool {
	idLen, ok := ebmlVintLen(work[i], 4)
	if !ok || i+idLen >= len(work) {
		return false
	}
	sizeLen, ok := ebmlVintLen(work[i+idLen], 8)
	return ok && i+idLen+sizeLen <= len(work)
}

// voidPlan holds the Segment-level Voids placed in a file, shared by its
// requests, so one starting where a player computed the next Cluster to be gets
// the same Void.
type voidPlan struct {
	mu    sync.Mutex
	voids map[int64]int64
}

func (p *voidPlan) voidAt(start int64) (int64, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	end, ok := p.voids[start]
	return end, ok
}

func (p *voidPlan) place(start, end int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.voids == nil {
		p.voids = make(map[int64]int64)
	}
	if _, ok := p.voids[start]; !ok {
		p.voids[start] = end
	}
}

// clusterScan is real bytes scanned for a Cluster start, with a copied tail for
// one straddling chunks.
type clusterScan struct {
	carry   []byte
	carryAt int64
}

// voidPending is a Segment-level Void being decided: the bytes since it starts,
// held back until the next Cluster shows how long it is.
type voidPending struct {
	start int64
	parts [][]byte
	held  int64
	scan  clusterScan
}

type fillMode int

const (
	modeSync     fillMode = iota // Looking for a Cluster to start tracking from; bytes go out as they came.
	modeTracking                 //
	modeHeader                   // A Void header going out in place of the same number of bytes.
	modePayload                  // The bytes a Void covers going out as its payload.
	modeSeeking                  // Holding bytes back until the next Cluster.
)

// voidFill is the rewriter for one request: fed the file's bytes in order from
// where the request starts, with the file's padded ranges as known at the time.
type voidFill struct {
	tracker     ebmlTracker
	mode        fillMode
	cursor      int64 // The offset of the next byte fed.
	sync        clusterScan
	header      []byte
	headerAt    int
	payloadLeft int64
	resumeAt    int64 // < 0 when none.
	pending     *voidPending
	started     bool
	fed, sent   int64
	out         func([]byte)
	// fellBack records why rewriting gave up, once each.
	fellBack []string
}

func newVoidFill(start, size int64) *voidFill {
	return &voidFill{tracker: ebmlTracker{size: size}, cursor: start, resumeAt: -1}
}

// feed takes the next bytes of the file, at cursor; holes are the padded ranges,
// sorted. What goes out, as long as what came in, goes to out.
func (f *voidFill) feed(input []byte, holes [][2]int64, plan *voidPlan, out func([]byte)) {
	f.out = out
	f.fed += int64(len(input))
	if !f.started {
		f.started = true
		// A request starting inside damage would serve zeros where the player
		// expects an element; a Void to the next Cluster stands there instead.
		if _, placed := plan.voidAt(f.cursor); inHole(holes, f.cursor) && !placed {
			f.seekCluster()
		}
	}
	i := 0
	for i < len(input) {
		switch f.mode {
		case modeHeader:
			i = f.runHeader(input, i)
		case modePayload:
			i = f.runPayload(input, i)
		case modeSync:
			i = f.runSync(input, i, holes, plan)
		case modeTracking:
			i = f.runTracking(input, i, holes)
		case modeSeeking:
			i = f.runSeeking(input, i, holes, plan)
		}
	}
}

// finish is told the request's bytes have all been fed: what is still held back
// goes out as it was.
func (f *voidFill) finish(out func([]byte)) {
	f.out = out
	f.abandon()
}

func (f *voidFill) spanEnd(n, i int, holes [][2]int64) int {
	if edge, ok := nextEdge(holes, f.cursor); ok {
		return min(n, i+int(min(edge-f.cursor, int64(n))))
	}
	return n
}

func (f *voidFill) emit(b []byte) {
	if len(b) > 0 {
		f.out(b)
		f.sent += int64(len(b))
	}
}

// emitTracked emits bytes the tracker follows: always valid EBML once tracking.
func (f *voidFill) emitTracked(b []byte) {
	f.emit(b)
	f.tracker.advance(b)
}

// fallBack gives up on rewriting here: bytes go out as they come until the next Cluster.
func (f *voidFill) fallBack(why string) {
	seen := false
	for _, w := range f.fellBack {
		seen = seen || w == why
	}
	if !seen {
		f.fellBack = append(f.fellBack, why)
	}
	f.abandon()
	f.mode = modeSync
	f.sync = clusterScan{}
}

func (f *voidFill) runSync(input []byte, i int, holes [][2]int64, plan *voidPlan) int {
	// A request starting where a Void was placed gets the same Void.
	if end, ok := plan.voidAt(f.cursor); ok && end >= f.cursor+2 {
		if header := voidHeader(uint64(end - f.cursor)); header != nil {
			f.payloadLeft = end - f.cursor - int64(len(header))
			f.header, f.headerAt = header, 0
			f.resumeAt = end
			f.mode = modeHeader
			return i
		}
	}
	end := f.spanEnd(len(input), i, holes)
	span := input[i:end]
	f.emit(span)
	if inHole(holes, f.cursor) {
		f.sync = clusterScan{} // Zeros hold no Cluster.
	} else if found, ok := scanCluster(&f.sync, span, f.cursor); ok {
		// The tracker catches up over what already went out past the Cluster's start.
		var tail []byte
		if found >= f.cursor {
			tail = span[found-f.cursor:]
		} else {
			tail = append(append([]byte(nil), f.sync.carry[found-f.sync.carryAt:]...), span...)
		}
		f.tracker.resync(found)
		f.tracker.advance(tail)
		f.mode = modeTracking
	}
	f.cursor += int64(len(span))
	return end
}

func (f *voidFill) runTracking(input []byte, i int, holes [][2]int64) int {
	end := f.spanEnd(len(input), i, holes)
	if !inHole(holes, f.cursor) {
		f.emitTracked(input[i:end])
		f.cursor += int64(end - i)
		if f.tracker.lost != "" {
			f.fallBack("tracker lost the structure")
		}
		return end
	}
	pos, leaf := f.tracker.position()
	switch pos {
	case posInLeaf:
		if f.cursor == leaf.payload && (leaf.id == ebmlSimple || leaf.id == ebmlBlock) {
			f.emitTracked([]byte{0x81})
			f.cursor++
			return i + 1
		}
		// Damage inside a payload stays; the leaf's end is a boundary next time.
		take := min(end-i, int(min(leaf.end-f.cursor, int64(end-i))))
		f.emitTracked(input[i : i+take])
		f.cursor += int64(take)
		return i + take
	case posBoundary:
		f.voidStep()
	case posInHeader:
		f.fallBack("damage inside an element header")
	case posOpenEnded:
		f.fallBack("damage under an unknown-size element")
	default:
		f.fallBack("tracker lost the structure")
	}
	return i
}

// voidStep, from an element boundary inside damage, places a Void to the
// innermost master's end, or one to the next Cluster when no master but the
// Segment is left.
func (f *voidFill) voidStep() {
	for {
		frame, ok := f.tracker.innermost()
		if !ok || frame.id == ebmlSegment {
			f.seekCluster()
			return
		}
		if frame.end < 0 {
			f.fallBack("damage under an unknown-size element")
			return
		}
		if frame.end <= f.cursor {
			f.tracker.stack = f.tracker.stack[:len(f.tracker.stack)-1]
			continue
		}
		span := frame.end - f.cursor
		header := voidHeader(uint64(span))
		if header == nil {
			f.fallBack("a gap too short for a Void")
			return
		}
		f.payloadLeft = span - int64(len(header))
		f.header, f.headerAt = header, 0
		f.mode = modeHeader
		return
	}
}

func (f *voidFill) seekCluster() {
	f.pending = &voidPending{start: f.cursor}
	f.mode = modeSeeking
}

func (f *voidFill) runHeader(input []byte, i int) int {
	take := min(len(f.header)-f.headerAt, len(input)-i)
	f.emitTracked(f.header[f.headerAt : f.headerAt+take])
	f.headerAt += take
	f.cursor += int64(take)
	if f.headerAt == len(f.header) {
		f.mode = modePayload
		f.endPayloadIfDone()
	}
	return i + take
}

// runPayload lets the bytes a Void covers ride through as its payload.
func (f *voidFill) runPayload(input []byte, i int) int {
	take := int(min(f.payloadLeft, int64(len(input)-i)))
	f.emitTracked(input[i : i+take])
	f.payloadLeft -= int64(take)
	f.cursor += int64(take)
	f.endPayloadIfDone()
	return i + take
}

func (f *voidFill) endPayloadIfDone() {
	if f.payloadLeft == 0 {
		// A replayed Void ends at a Cluster the unsynced tracker starts from.
		if f.resumeAt >= 0 {
			f.tracker.resync(f.resumeAt)
			f.resumeAt = -1
		}
		f.mode = modeTracking
	}
}

func (f *voidFill) runSeeking(input []byte, i int, holes [][2]int64, plan *voidPlan) int {
	p := f.pending
	room := voidLookahead - p.held
	if room <= 0 {
		f.fallBack("no Cluster within the lookahead")
		return i
	}
	end := min(f.spanEnd(len(input), i, holes), i+int(min(room, int64(len(input)-i))))
	span := input[i:end]
	at, hole := f.cursor, inHole(holes, f.cursor)
	f.cursor += int64(len(span))
	p.held += int64(len(span))
	p.parts = append(p.parts, append([]byte(nil), span...))
	if hole {
		p.scan = clusterScan{}
	} else if found, ok := scanCluster(&p.scan, span, at); ok && found >= p.start+2 {
		f.place(found, plan)
		return end
	}
	if p.held >= voidLookahead {
		f.fallBack("no Cluster within the lookahead")
	}
	return end
}

// place emits the Segment-level Void to the Cluster at found, the held bytes its payload.
func (f *voidFill) place(found int64, plan *voidPlan) {
	p := f.pending
	header := voidHeader(uint64(found - p.start))
	if header == nil {
		f.fallBack("a gap too short for a Void")
		return
	}
	f.pending = nil
	plan.place(p.start, found)
	f.emit(header)
	skip := int64(len(header))
	for _, part := range p.parts {
		skip = f.emitPart(part, skip)
	}
	// The rest of the last span, after the Cluster's start, is tracked from it.
	f.tracker.resync(found)
	var tail []byte
	at := p.start
	for _, part := range p.parts {
		if n := int64(len(part)); at+n > found {
			tail = append(tail, part[max(found-at, 0):]...)
		}
		at += int64(len(part))
	}
	f.tracker.advance(tail)
	f.mode = modeTracking
}

// emitPart emits a held part past its first skip bytes; the bytes left to skip after it.
func (f *voidFill) emitPart(part []byte, skip int64) int64 {
	if skip < int64(len(part)) {
		f.emit(part[skip:])
		return 0
	}
	return skip - int64(len(part))
}

// abandon lets held bytes go out exactly as they came.
func (f *voidFill) abandon() {
	p := f.pending
	if p == nil {
		return
	}
	f.pending = nil
	for _, part := range p.parts {
		f.emitPart(part, 0)
	}
}

func inHole(holes [][2]int64, at int64) bool {
	for _, h := range holes {
		if at >= h[0] && at < h[1] {
			return true
		}
	}
	return false
}

// nextEdge is the nearest hole edge after at.
func nextEdge(holes [][2]int64, at int64) (int64, bool) {
	best, ok := int64(0), false
	for _, h := range holes {
		for _, e := range h {
			if e > at && (!ok || e < best) {
				best, ok = e, true
			}
		}
	}
	return best, ok
}

// scanCluster finds the next validated Cluster start in what state carries and
// span, at spanAt; it keeps a copied tail for a header straddling the next chunk.
func scanCluster(state *clusterScan, span []byte, spanAt int64) (int64, bool) {
	carried := len(state.carry)
	type pass struct {
		work  []byte
		at    int64
		limit int
	}
	var passes []pass
	if carried > 0 {
		joined := append(append([]byte(nil), state.carry...), span[:min(len(span), ebmlScanHead)]...)
		passes = append(passes, pass{joined, state.carryAt, carried})
	}
	passes = append(passes, pass{span, spanAt, len(span)})
	for _, ps := range passes {
		from := 0
		for {
			k := bytes.Index(ps.work[from:], clusterMagic)
			if k < 0 {
				break
			}
			c := from + k
			if c >= ps.limit {
				break
			}
			switch ebmlClusterAt(ps.work, c) {
			case clusterAt:
				return ps.at + int64(c), true
			case clusterNeedMore:
				at := ps.at + int64(c)
				if at < spanAt {
					state.carry = append(append([]byte(nil), state.carry[at-state.carryAt:]...), span...)
				} else {
					state.carry = append([]byte(nil), span[at-spanAt:]...)
				}
				state.carryAt = at
				return 0, false
			}
			from = c + 1
		}
	}
	// A span shorter than the carry window keeps the old carry's tail too.
	src, srcAt := span, spanAt
	if carried > 0 && len(span) < ebmlScanCarry {
		src, srcAt = append(append([]byte(nil), state.carry...), span...), state.carryAt
	}
	tail := min(len(src), ebmlScanCarry)
	state.carry = append([]byte(nil), src[len(src)-tail:]...)
	state.carryAt = srcAt + int64(len(src)-tail)
	return 0, false
}
