package engine

// Where a media file can't lose anything to zeros: the parts of its container a
// player needs, found from its first bytes. Ported from AIOStreams' engine
// (crates/usenet/src/container.rs and holes.rs), AGPL-3.0; see NOTICE.md.

import (
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
)

var errHoleCritical = errors.New("Usenet damage where the file's container keeps what a player needs")

// The first bytes of a file kept to find its container's critical parts. How
// much a file may lose is the hole policy's, as the user set it.
const damageHeadBytes = 1 << 20

// containerCritical is the byte ranges of a file size long that a player needs,
// from head, its first bytes; ok is false when its format isn't known here or the
// head doesn't reach them.
func containerCritical(head []byte, size int64) ([][2]int64, bool) {
	switch {
	case len(head) >= 4 && head[0] == 0x1a && head[1] == 0x45 && head[2] == 0xdf && head[3] == 0xa3:
		return matroskaCritical(head)
	case len(head) >= 8 && isMP4Box(string(head[4:8])):
		return mp4Critical(head, size)
	case len(head) >= 12 && string(head[:4]) == "RIFF" && string(head[8:12]) == "AVI ":
		return aviCritical(head)
	case len(head) >= 1 && head[0] == 0x47, len(head) >= 4 && head[0] == 0 && head[1] == 0 && head[2] == 1 && head[3] == 0xba:
		// Transport and program streams repeat what a player needs every so often.
		return nil, true
	}
	return nil, false
}

func isMP4Box(t string) bool {
	switch t {
	case "ftyp", "moov", "mdat", "free", "wide", "skip":
		return true
	}
	return false
}

// matroskaCritical is everything up to the end of its Tracks, which a demuxer
// reads before any frame. Damage after them, in Cues, Attachments or Clusters, a
// Void can cover.
func matroskaCritical(head []byte) ([][2]int64, bool) {
	at, end, tracks := 0, int64(0), false
	for {
		id, idLen, st := ebmlReadID(head, at)
		if st != vintOK {
			break
		}
		size, unknown, sizeLen, st := ebmlReadSize(head, at+idLen)
		if st != vintOK {
			break
		}
		body := int64(at + idLen + sizeLen)
		if id == ebmlSegment {
			at = int(body)
			continue
		}
		if id == ebmlCluster || unknown {
			break
		}
		if size > 1<<40 {
			return nil, false
		}
		switch id {
		case ebmlHeaderID, ebmlSeekHead, ebmlInfo, ebmlTracks:
			end = max(end, body+int64(size))
			tracks = tracks || id == ebmlTracks
		}
		next := body + int64(size)
		if next > int64(len(head)) {
			break
		}
		at = int(next)
	}
	if !tracks {
		return nil, false
	}
	return [][2]int64{{0, end}}, true
}

// mp4Critical is its ftyp and moov boxes, the tables every frame is found by. A
// moov after the mdat lies past the head: from the mdat's end to the file's.
func mp4Critical(head []byte, size int64) ([][2]int64, bool) {
	var out [][2]int64
	at := int64(0)
	for at >= 0 && at+8 <= int64(len(head)) {
		h := head[at:]
		var n int64
		switch v := binary.BigEndian.Uint32(h); v {
		case 0:
			n = size - at
		case 1:
			if len(h) < 16 {
				return nil, false
			}
			n = int64(binary.BigEndian.Uint64(h[8:16]))
		default:
			n = int64(v)
		}
		if n < 8 {
			return nil, false
		}
		end := at + n
		switch string(h[4:8]) {
		case "ftyp":
			out = append(out, [2]int64{at, end})
		case "moov":
			return append(out, [2]int64{at, end}), true
		case "mdat":
			return append(out, [2]int64{end, size}), true
		}
		at = end
	}
	return nil, false
}

// aviCritical is its headers, up to the movi list of frames.
func aviCritical(head []byte) ([][2]int64, bool) {
	at := 12
	for at+12 <= len(head) {
		h := head[at : at+12]
		if string(h[:4]) == "LIST" && string(h[8:12]) == "movi" {
			return [][2]int64{{0, int64(at) + 12}}, true
		}
		n := int64(binary.LittleEndian.Uint32(h[4:8]))
		next := int64(at) + 8 + n + n&1
		if next > int64(len(head)) {
			break
		}
		at = int(next)
	}
	return nil, false
}

// contentDamage is what playing one file has lost to zeros so far, in the file's
// own offsets, and the head that shows where its container can't lose anything.
type contentDamage struct {
	mu     sync.Mutex
	size   int64
	head   []byte
	padded [][2]int64 // Sorted and merged.
	bytes  int64
	// Read once enough of the head came: nil ranges with known true means none.
	critical [][2]int64
	known    bool
	decided  bool
	plan     voidPlan // Matroska Voids, or AVI JUNK chunks, placed over the damage.
	mp4Once  sync.Once
	mp4      *mp4Index // An MP4's video samples, read from its moov once there is damage.
}

func (d *contentDamage) learnHead(pos int64, p []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.decided || pos != int64(len(d.head)) || len(p) == 0 {
		return
	}
	d.head = append(d.head, p[:min(len(p), damageHeadBytes-len(d.head))]...)
	if critical, ok := containerCritical(d.head, d.size); ok {
		d.critical, d.known, d.decided = critical, true, true
	} else if len(d.head) >= damageHeadBytes {
		d.decided = true // Not a format known here: only its first article is kept from zeros.
	}
}

// allow says whether [begin, end) of the file may be filled with zeros.
func (d *contentDamage) allow(begin, end int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.known {
		for _, c := range d.critical {
			if begin < c[1] && end > c[0] {
				return errHoleCritical
			}
		}
	} else if begin == 0 {
		return errHoleCritical
	}
	return nil
}

// pad records [begin, end) as filled with zeros.
func (d *contentDamage) pad(begin, end int64) {
	if end <= begin {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	merged := [][2]int64{{begin, end}}
	added := end - begin
	for _, p := range d.padded {
		m := &merged[0]
		if p[1] < m[0] || p[0] > m[1] {
			merged = append(merged, p)
			continue
		}
		added -= max(0, min(m[1], p[1])-max(m[0], p[0]))
		m[0], m[1] = min(m[0], p[0]), max(m[1], p[1])
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i][0] < merged[j][0] })
	d.padded = merged
	d.bytes += max(added, 0)
}

// aviMovi is where the first movi list's chunks lie, once the head shows it.
func (d *contentDamage) aviMovi() [2]int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return aviMovi(d.head)
}

func (d *contentDamage) holes() [][2]int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([][2]int64(nil), d.padded...)
}

// reset forgets what was padded: rebuilt articles hold the real bytes again.
func (d *contentDamage) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.padded, d.bytes = nil, 0
	d.plan = voidPlan{}
}

func isMatroskaName(name string) bool {
	n := strings.ToLower(name)
	for _, ext := range []string{".mkv", ".mka", ".mk3d", ".webm"} {
		if strings.HasSuffix(n, ext) {
			return true
		}
	}
	return false
}

// holeRewrite is how a file's zero-filled bytes are rewritten as it is served.
type holeRewrite int

const (
	rewriteNone holeRewrite = iota
	rewriteMatroska
	rewriteAVI
	rewriteMP4
)

// holeRewriteFor is the rewrite a file of this name gets, by its extension.
func holeRewriteFor(name string) holeRewrite {
	n := strings.ToLower(name)
	switch {
	case isMatroskaName(n):
		return rewriteMatroska
	case strings.HasSuffix(n, ".avi"):
		return rewriteAVI
	case strings.HasSuffix(n, ".mp4") || strings.HasSuffix(n, ".m4v") || strings.HasSuffix(n, ".mov"):
		return rewriteMP4
	}
	return rewriteNone
}

// holeRewriter rewrites one request's bytes: fed the file's bytes in order from
// where the request starts, with the file's padded ranges as known at the time,
// it hands out exactly as many.
type holeRewriter interface {
	feed(input []byte, holes [][2]int64, out func([]byte))
	finish(out func([]byte))
}

type matroskaRewriter struct {
	fill *voidFill
	plan *voidPlan
}

func (m matroskaRewriter) feed(input []byte, holes [][2]int64, out func([]byte)) {
	m.fill.feed(input, holes, m.plan, out)
}

func (m matroskaRewriter) finish(out func([]byte)) { m.fill.finish(out) }

// voidReader serves a file through a hole rewriter: for a Matroska file its
// zero-filled bytes go out as EBML a demuxer skips. Every request has its own.
type voidReader struct {
	src     io.ReadSeeker
	damage  *contentDamage
	size    int64
	newFill func(start int64) holeRewriter
	fill    holeRewriter
	in, out int64 // The next byte to read from src, and the next to hand out.
	ready   []byte
	buf     []byte
	ended   bool
	err     error
}

func newVoidReader(src io.ReadSeeker, damage *contentDamage, size int64) *voidReader {
	return newRewriteReader(src, damage, size, func(start int64) holeRewriter {
		return matroskaRewriter{fill: newVoidFill(start, size), plan: &damage.plan}
	})
}

func newRewriteReader(src io.ReadSeeker, damage *contentDamage, size int64, newFill func(start int64) holeRewriter) *voidReader {
	return &voidReader{src: src, damage: damage, size: size, newFill: newFill}
}

func (v *voidReader) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		off += v.out
	case io.SeekEnd:
		off += v.size
	default:
		return v.out, errors.New("invalid whence")
	}
	if off < 0 {
		return v.out, errors.New("negative seek")
	}
	if off != v.out {
		v.fill, v.ready, v.ended, v.err = nil, nil, false, nil
	}
	v.out = off
	return off, nil
}

func (v *voidReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(v.ready) == 0 {
		if v.err != nil {
			return 0, v.err
		}
		if v.ended {
			return 0, io.EOF
		}
		if v.fill == nil {
			if v.out >= v.size {
				return 0, io.EOF
			}
			if _, err := v.src.Seek(v.out, io.SeekStart); err != nil {
				return 0, err
			}
			v.fill, v.in = v.newFill(v.out), v.out
		}
		if v.buf == nil {
			v.buf = make([]byte, 256<<10)
		}
		n, err := v.src.Read(v.buf)
		emit := func(b []byte) { v.ready = append(v.ready, b...) }
		if n > 0 {
			// Damage found by this read is already recorded: its zeros are rewritten now.
			v.fill.feed(v.buf[:n], v.damage.holes(), emit)
			v.in += int64(n)
		}
		if err != nil || v.in >= v.size {
			v.fill.finish(emit)
			if err == nil || err == io.EOF {
				v.ended = true
			} else {
				v.err = err
			}
		}
	}
	n := copy(p, v.ready)
	v.ready = v.ready[n:]
	v.out += int64(n)
	return n, nil
}
