package engine

// Damaged video frames in an MP4 file rewritten as filler as they are served, so
// a decoder drops them instead of decoding zeros. An MP4 finds every frame by the
// tables in its moov box, not by anything in its mdat, so there is nothing there
// to mark as skippable the way Matroska Voids or AVI JUNK chunks are. Instead each
// H.264 or HEVC frame (sample) with damaged bytes goes out as filler NAL units of
// the same size: units every decoder discards, so the frame is simply missing.
// Frames before the next keyframe may show artifacts; playback goes on.
//
// The sample tables are read from the moov once the file has damage. Samples are
// held whole before they go out, so a damaged one is rewritten from its start;
// the output is always as long as the input, and depends only on the file and
// its damage, so overlapping range requests agree. Audio and other samples, and
// fragmented MP4s, whose samples no moov lists, are served as they are.

import (
	"encoding/binary"
	"errors"
	"io"
	"sort"
)

const (
	// A moov larger than this is not read for its tables.
	mp4MaxMoov = 64 << 20
	// Samples larger than this go out as they come.
	mp4MaxSample = 32 << 20
)

// mp4Sample is a video frame: where it lies, how long its NAL units' length
// prefixes are, and whether they are HEVC's.
type mp4Sample struct {
	off  int64
	size uint32
	nal  uint8
	hevc bool
}

func (s mp4Sample) end() int64 { return s.off + int64(s.size) }

// mp4Index is a file's video samples, by offset.
type mp4Index struct {
	samples []mp4Sample
}

// at is the sample holding off, or else the next one after it.
func (x *mp4Index) at(off int64) (mp4Sample, bool, bool) {
	i := sort.Search(len(x.samples), func(i int) bool { return x.samples[i].end() > off })
	if i == len(x.samples) {
		return mp4Sample{}, false, false
	}
	return x.samples[i], x.samples[i].off <= off, true
}

// mp4Samples reads the content's sample tables once, with load.
func (d *contentDamage) mp4Samples(load func() (*mp4Index, error)) *mp4Index {
	d.mp4Once.Do(func() {
		x, err := load()
		if err != nil || x == nil {
			x = &mp4Index{}
		}
		d.mp4 = x
	})
	return d.mp4
}

type mp4Box struct {
	typ           string
	payload, size int64 // The payload's offset in what was walked, and its length.
}

// mp4Boxes lists the boxes in b.
func mp4Boxes(b []byte) []mp4Box {
	var out []mp4Box
	for at := int64(0); at+8 <= int64(len(b)); {
		n := int64(binary.BigEndian.Uint32(b[at:]))
		head := int64(8)
		switch n {
		case 0:
			n = int64(len(b)) - at
		case 1:
			if at+16 > int64(len(b)) {
				return out
			}
			n, head = int64(binary.BigEndian.Uint64(b[at+8:])), 16
		}
		if n < head || at+n > int64(len(b)) {
			return out
		}
		out = append(out, mp4Box{typ: string(b[at+4 : at+8]), payload: at + head, size: n - head})
		at += n
	}
	return out
}

func mp4Child(b []byte, path ...string) []byte {
	for _, typ := range path {
		found := false
		for _, box := range mp4Boxes(b) {
			if box.typ == typ {
				b, found = b[box.payload:box.payload+box.size], true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return b
}

// loadMP4Index reads the video sample tables of an MP4 of size bytes from r.
func loadMP4Index(r io.ReadSeeker, size int64) (*mp4Index, error) {
	readAt := func(off int64, n int) ([]byte, error) {
		if _, err := r.Seek(off, io.SeekStart); err != nil {
			return nil, err
		}
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err
	}
	for at := int64(0); at+8 <= size; {
		h, err := readAt(at, int(min(16, size-at)))
		if err != nil {
			return nil, err
		}
		n, head := int64(binary.BigEndian.Uint32(h)), int64(8)
		switch n {
		case 0:
			n = size - at
		case 1:
			if len(h) < 16 {
				return nil, errors.New("mp4: short box header")
			}
			n, head = int64(binary.BigEndian.Uint64(h[8:])), 16
		}
		if n < head || at+n > size {
			return nil, errors.New("mp4: bad box size")
		}
		if string(h[4:8]) == "moov" {
			if n-head > mp4MaxMoov {
				return nil, errors.New("mp4: moov too large")
			}
			moov, err := readAt(at+head, int(n-head))
			if err != nil {
				return nil, err
			}
			return mp4ParseMoov(moov), nil
		}
		at += n
	}
	return nil, errors.New("mp4: no moov")
}

// mp4ParseMoov is the H.264 and HEVC video samples a moov's tracks list.
func mp4ParseMoov(moov []byte) *mp4Index {
	x := &mp4Index{}
	for _, box := range mp4Boxes(moov) {
		if box.typ == "trak" {
			x.samples = append(x.samples, mp4TrackSamples(moov[box.payload:box.payload+box.size])...)
		}
	}
	sort.Slice(x.samples, func(i, j int) bool { return x.samples[i].off < x.samples[j].off })
	// Samples that overlap are a misread: none of them is rewritten.
	kept := x.samples[:0]
	for i, s := range x.samples {
		if (i > 0 && x.samples[i-1].end() > s.off) || (i+1 < len(x.samples) && s.end() > x.samples[i+1].off) {
			continue
		}
		kept = append(kept, s)
	}
	x.samples = kept
	return x
}

func mp4TrackSamples(trak []byte) []mp4Sample {
	mdia := mp4Child(trak, "mdia")
	if hdlr := mp4Child(mdia, "hdlr"); len(hdlr) < 12 || string(hdlr[8:12]) != "vide" {
		return nil
	}
	stbl := mp4Child(mdia, "minf", "stbl")
	nal, hevc := mp4NALFormat(mp4Child(stbl, "stsd"))
	if nal == 0 {
		return nil
	}
	sizes := mp4SampleSizes(stbl)
	chunks := mp4ChunkOffsets(stbl)
	stsc := mp4Child(stbl, "stsc")
	if len(sizes) == 0 || len(chunks) == 0 || len(stsc) < 8 {
		return nil
	}
	runs := int(binary.BigEndian.Uint32(stsc[4:]))
	if runs <= 0 || 8+12*runs > len(stsc) {
		return nil
	}
	out := make([]mp4Sample, 0, len(sizes))
	next := 0
	for r := 0; r < runs; r++ {
		e := stsc[8+12*r:]
		first, per := int(binary.BigEndian.Uint32(e)), int(binary.BigEndian.Uint32(e[4:]))
		last := len(chunks)
		if r+1 < runs {
			last = int(binary.BigEndian.Uint32(stsc[8+12*(r+1):])) - 1
		}
		if first < 1 || last > len(chunks) || per < 0 {
			return nil
		}
		for c := first; c <= last; c++ {
			off := chunks[c-1]
			for k := 0; k < per; k++ {
				if next >= len(sizes) {
					return out
				}
				out = append(out, mp4Sample{off: off, size: sizes[next], nal: nal, hevc: hevc})
				off += int64(sizes[next])
				next++
			}
		}
	}
	return out
}

// mp4NALFormat is the length of the NAL unit length prefixes of a track's first
// sample description, and whether it is HEVC; 0 when it is neither H.264 nor HEVC.
func mp4NALFormat(stsd []byte) (uint8, bool) {
	if len(stsd) < 8 {
		return 0, false
	}
	entries := mp4Boxes(stsd[8:])
	if len(entries) == 0 {
		return 0, false
	}
	e := entries[0]
	body := stsd[8+e.payload : 8+e.payload+e.size]
	// A visual sample entry's fields take 78 bytes before its boxes.
	if len(body) < 78 {
		return 0, false
	}
	switch e.typ {
	case "avc1", "avc3":
		if c := mp4Child(body[78:], "avcC"); len(c) >= 5 {
			return c[4]&3 + 1, false
		}
	case "hvc1", "hev1":
		if c := mp4Child(body[78:], "hvcC"); len(c) >= 22 {
			return c[21]&3 + 1, true
		}
	}
	return 0, false
}

func mp4SampleSizes(stbl []byte) []uint32 {
	if b := mp4Child(stbl, "stsz"); len(b) >= 12 {
		fixed, n := binary.BigEndian.Uint32(b[4:]), int(binary.BigEndian.Uint32(b[8:]))
		out := make([]uint32, 0, min(n, 1<<22))
		for i := 0; i < n; i++ {
			if fixed != 0 {
				out = append(out, fixed)
			} else if 12+4*i+4 <= len(b) {
				out = append(out, binary.BigEndian.Uint32(b[12+4*i:]))
			} else {
				return nil
			}
		}
		return out
	}
	if b := mp4Child(stbl, "stz2"); len(b) >= 12 {
		field, n := int(b[7]), int(binary.BigEndian.Uint32(b[8:]))
		out := make([]uint32, 0, min(n, 1<<22))
		for i := 0; i < n; i++ {
			switch field {
			case 4:
				if 12+i/2 >= len(b) {
					return nil
				}
				v := b[12+i/2]
				if i%2 == 0 {
					v >>= 4
				}
				out = append(out, uint32(v&15))
			case 8:
				if 12+i >= len(b) {
					return nil
				}
				out = append(out, uint32(b[12+i]))
			case 16:
				if 12+2*i+2 > len(b) {
					return nil
				}
				out = append(out, uint32(binary.BigEndian.Uint16(b[12+2*i:])))
			default:
				return nil
			}
		}
		return out
	}
	return nil
}

func mp4ChunkOffsets(stbl []byte) []int64 {
	if b := mp4Child(stbl, "stco"); len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:]))
		if 8+4*n > len(b) {
			return nil
		}
		out := make([]int64, n)
		for i := range out {
			out[i] = int64(binary.BigEndian.Uint32(b[8+4*i:]))
		}
		return out
	}
	if b := mp4Child(stbl, "co64"); len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:]))
		if 8+8*n > len(b) {
			return nil
		}
		out := make([]int64, n)
		for i := range out {
			out[i] = int64(binary.BigEndian.Uint64(b[8+8*i:]))
		}
		return out
	}
	return nil
}

// fillerNALs is size bytes of filler data NAL units, each behind a nal-byte
// length prefix: H.264's type 12 or HEVC's type 38, which decoders discard. Nil
// when size can't hold them.
func fillerNALs(size int, nal int, hevc bool) []byte {
	header := []byte{0x0c}
	if hevc {
		header = []byte{0x4c, 0x01}
	}
	least := len(header) + 1 // The header and the trailing bits.
	most := 1<<(8*min(nal, 3)) - 1
	if nal >= 4 {
		most = 1<<31 - 1
	}
	out := make([]byte, 0, size)
	for left := size; left > 0; {
		body := left - nal
		if body < least {
			return nil
		}
		if body > most {
			body = most
			if rest := left - nal - body; rest < nal+least {
				body -= nal + least - rest // Room for one more whole unit.
			}
		}
		for k := nal - 1; k >= 0; k-- {
			out = append(out, byte(body>>(8*k)))
		}
		out = append(out, header...)
		for k := len(header); k < body-1; k++ {
			out = append(out, 0xff)
		}
		out = append(out, 0x80)
		left -= nal + body
	}
	return out
}

// mp4Fill is the rewriter for one request of an MP4 file.
type mp4Fill struct {
	index  func() *mp4Index // Loads the sample tables; asked once there is damage.
	idx    *mp4Index
	cursor int64
	cur    *mp4Sample // The sample being held.
	held   []byte
	heldAt int64
	holes  [][2]int64
	out    func([]byte)
}

func newMP4Fill(start int64, index func() *mp4Index) *mp4Fill {
	return &mp4Fill{cursor: start, index: index}
}

func (f *mp4Fill) feed(input []byte, holes [][2]int64, out func([]byte)) {
	f.out, f.holes = out, holes
	if f.idx == nil {
		if len(holes) == 0 {
			// No damage yet: the file as it is.
			f.emit(input)
			f.cursor += int64(len(input))
			return
		}
		if f.idx = f.index(); f.idx == nil {
			f.idx = &mp4Index{}
		}
	}
	for i := 0; i < len(input); {
		if f.cur != nil {
			k := int(min(f.cur.end()-f.cursor, int64(len(input)-i)))
			f.held = append(f.held, input[i:i+k]...)
			i += k
			f.cursor += int64(k)
			if f.cursor == f.cur.end() {
				f.endSample()
			}
			continue
		}
		s, inside, ok := f.idx.at(f.cursor)
		if inside && s.size <= mp4MaxSample {
			f.cur, f.heldAt = &s, f.cursor
			continue
		}
		stop := len(input)
		if ok {
			if inside {
				stop = min(stop, i+int(min(s.end()-f.cursor, int64(stop-i))))
			} else {
				stop = min(stop, i+int(min(s.off-f.cursor, int64(stop-i))))
			}
		}
		f.emit(input[i:stop])
		f.cursor += int64(stop - i)
		i = stop
	}
}

// endSample sends the sample held whole: as filler when its bytes were damaged.
func (f *mp4Fill) endSample() {
	s := f.cur
	if overlaps(f.holes, s.off, s.end()) {
		if fill := fillerNALs(int(s.size), int(s.nal), s.hevc); fill != nil {
			f.emit(fill[f.heldAt-s.off:])
			f.cur, f.held = nil, nil
			return
		}
	}
	f.emit(f.held)
	f.cur, f.held = nil, nil
}

func (f *mp4Fill) finish(out func([]byte)) {
	f.out = out
	f.emit(f.held)
	f.cur, f.held = nil, nil
}

func (f *mp4Fill) emit(b []byte) {
	if len(b) > 0 {
		f.out(b)
	}
}
