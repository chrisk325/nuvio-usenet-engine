package engine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/http"
	"testing"
)

func riffChunk(id string, payload []byte) []byte {
	out := append([]byte(id), binary.LittleEndian.AppendUint32(nil, uint32(len(payload)))...)
	out = append(out, payload...)
	if len(payload)%2 == 1 {
		out = append(out, 0)
	}
	return out
}

func riffList(id, form string, children ...[]byte) []byte {
	body := []byte(form)
	for _, c := range children {
		body = append(body, c...)
	}
	return riffChunk(id, body)
}

type aviLayout struct {
	data   []byte
	frames [][2]int64 // Each frame chunk, header included.
	ids    []string
	movi   [2]int64
}

// buildAVI is an AVI with a video and an audio stream interleaved in its movi
// list, odd sizes included, and an idx1.
func buildAVI(seed int64, frames, frameSize int) aviLayout {
	rng := rand.New(rand.NewSource(seed))
	random := func(n int) []byte { b := make([]byte, n); rng.Read(b); return b }
	hdrl := riffList("LIST", "hdrl", riffChunk("avih", random(56)),
		riffList("LIST", "strl", riffChunk("strh", random(56)), riffChunk("strf", random(40))))
	var chunks [][]byte
	var ids []string
	for i := 0; i < frames; i++ {
		chunks = append(chunks, riffChunk("00dc", random(frameSize+rng.Intn(frameSize))))
		ids = append(ids, "00dc")
		if i%3 == 0 {
			chunks = append(chunks, riffChunk("01wb", random(300+rng.Intn(99))))
			ids = append(ids, "01wb")
		}
	}
	movi := riffList("LIST", "movi", chunks...)
	idx := riffChunk("idx1", random(16*len(chunks)))
	riff := riffList("RIFF", "AVI ", hdrl, movi, idx)
	l := aviLayout{data: riff, ids: ids}
	at := int64(12 + len(hdrl))
	l.movi = [2]int64{at + 12, at + int64(len(movi))}
	at += 12
	for _, c := range chunks {
		l.frames = append(l.frames, [2]int64{at, at + int64(len(c))})
		at += int64(len(c))
	}
	return l
}

// aviFrames walks an AVI's movi list strictly: every chunk a known one, their
// sizes chaining exactly to the list's end. It returns each chunk's id and range.
func aviFrames(data []byte, movi [2]int64) ([]string, [][2]int64, error) {
	var ids []string
	var at [][2]int64
	for k := movi[0]; k < movi[1]; {
		if k+8 > movi[1] {
			return nil, nil, fmt.Errorf("chunk header cut at %d", k)
		}
		id := data[k : k+4]
		if !riffKnown(id) || riffMaster(id) {
			return nil, nil, fmt.Errorf("unknown chunk %q at %d", id, k)
		}
		size := int64(binary.LittleEndian.Uint32(data[k+4:]))
		end := k + 8 + size + size&1
		if end > movi[1] {
			return nil, nil, fmt.Errorf("chunk at %d runs past movi", k)
		}
		ids = append(ids, string(id))
		at = append(at, [2]int64{k, end})
		k = end
	}
	return ids, at, nil
}

type rewriterFunc func(start int64) holeRewriter

func runRewriter(t *testing.T, data []byte, start int64, holes [][2]int64, newFill rewriterFunc, chunk int) []byte {
	t.Helper()
	in := append([]byte(nil), data[start:]...)
	for _, h := range holes {
		for i := max(h[0], start); i < h[1]; i++ {
			in[i-start] = 0
		}
	}
	var out []byte
	f := newFill(start)
	for i := 0; i < len(in); i += chunk {
		f.feed(in[i:min(len(in), i+chunk)], holes, func(b []byte) { out = append(out, b...) })
	}
	f.finish(func(b []byte) { out = append(out, b...) })
	if len(out) != len(in) {
		t.Fatalf("rewriter changed the length: %d in, %d out", len(in), len(out))
	}
	return out
}

func TestJunkFillRewritesDamageIntoValidAVI(t *testing.T) {
	l := buildAVI(1, 40, 900)
	f := l.frames
	for _, tc := range []struct {
		name  string
		holes [][2]int64
	}{
		{name: "inside one frame", holes: [][2]int64{{f[10][0] + 20, f[10][1] - 20}}},
		{name: "over a header", holes: [][2]int64{{f[10][1] - 30, f[11][0] + 30}}},
		{name: "over many frames", holes: [][2]int64{{f[10][0] + 50, f[25][0] + 3}}},
		{name: "to the end of movi", holes: [][2]int64{{f[len(f)-3][0] + 4, l.movi[1]}}},
		{name: "two holes", holes: [][2]int64{{f[5][0] + 2, f[6][0] + 1}, {f[30][0] + 100, f[30][0] + 200}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, chunk := range []int{7, 777, 1 << 20} {
				plan := &voidPlan{}
				newFill := func(start int64) holeRewriter { return newRiffFill(start, int64(len(l.data)), l.movi, plan) }
				got := runRewriter(t, l.data, 0, tc.holes, newFill, chunk)
				ids, at, err := aviFrames(got, l.movi)
				if err != nil {
					t.Fatalf("chunk=%d: %v", chunk, err)
				}
				// Every frame left is whole and undamaged; every damaged one is gone.
				kept := 0
				for i, id := range ids {
					if id == "JUNK" {
						continue
					}
					if overlaps(tc.holes, at[i][0], at[i][1]) || !bytes.Equal(got[at[i][0]:at[i][1]], l.data[at[i][0]:at[i][1]]) {
						t.Fatalf("chunk=%d: frame %q at %d served damaged", chunk, id, at[i][0])
					}
					kept++
				}
				damaged := 0
				for _, fr := range f {
					if overlaps(tc.holes, fr[0], fr[1]) {
						damaged++
					}
				}
				if kept != len(f)-damaged {
					t.Fatalf("chunk=%d: %d frames kept, want %d", chunk, kept, len(f)-damaged)
				}
				first := tc.holes[0][0]
				for _, fr := range f {
					if overlaps(tc.holes, fr[0], fr[1]) {
						first = fr[0]
						break
					}
				}
				if !bytes.Equal(got[:first], l.data[:first]) {
					t.Fatal("bytes before the first damaged frame changed")
				}
				// A range starting at a frame before the damage, or at a JUNK placed over
				// it, reads what the whole file does from there.
				for i, id := range ids {
					if id == "JUNK" || i == 3 {
						tail := runRewriter(t, l.data, at[i][0], tc.holes, newFill, chunk)
						if !bytes.Equal(tail, got[at[i][0]:]) {
							t.Fatalf("chunk=%d: a range from %d (%s) disagrees with the whole file", chunk, at[i][0], id)
						}
					}
				}
			}
		})
	}
}

func TestJunkFillSyncsFromInsideTheFile(t *testing.T) {
	l := buildAVI(2, 40, 900)
	holes := [][2]int64{{l.frames[20][0] + 30, l.frames[22][0] + 30}}
	plan := &voidPlan{}
	newFill := func(start int64) holeRewriter { return newRiffFill(start, int64(len(l.data)), [2]int64{}, plan) }
	whole := runRewriter(t, l.data, 0, holes, newFill, 4096)
	// A range starting in the middle of a frame, before the damage, follows the
	// chunks again and rewrites the damage as the whole file does.
	from := l.frames[12][0] + 77
	got := runRewriter(t, l.data, from, holes, newFill, 4096)
	if !bytes.Equal(got, whole[from:]) {
		t.Fatal("a range from inside a frame disagrees with the whole file")
	}
	if _, _, err := aviFrames(whole, l.movi); err != nil {
		t.Fatal(err)
	}
}

func TestJunkHeaderSpansExactly(t *testing.T) {
	for _, span := range []int64{8, 10, 1002, 1 << 20} {
		h := junkHeader(span)
		size := int64(binary.LittleEndian.Uint32(h[4:]))
		if 8+size+size&1 != span {
			t.Fatalf("span %d: JUNK of size %d", span, size)
		}
	}
	if junkHeader(7) != nil || junkHeader(9) != nil {
		t.Fatal("a JUNK chunk in 7 or 9 bytes")
	}
}

func mkMP4Box(typ string, payload ...[]byte) []byte {
	body := bytes.Join(payload, nil)
	return append(binary.BigEndian.AppendUint32(nil, uint32(8+len(body))), append([]byte(typ), body...)...)
}

func u32s(v ...uint32) []byte {
	var out []byte
	for _, x := range v {
		out = binary.BigEndian.AppendUint32(out, x)
	}
	return out
}

type mp4Layout struct {
	data  []byte
	video [][2]int64
	audio [][2]int64
}

// buildMP4 is an MP4 with an H.264 track (4-byte NAL lengths) and an audio
// track interleaved in its mdat, with its moov first or last.
func buildMP4(seed int64, frames int, moovLast bool) mp4Layout {
	rng := rand.New(rand.NewSource(seed))
	var vSamples, aSamples [][]byte
	for i := 0; i < frames; i++ {
		var s []byte
		for n := 0; n < 1+rng.Intn(3); n++ {
			nal := make([]byte, 50+rng.Intn(700))
			rng.Read(nal)
			nal[0] = 0x41
			s = append(s, u32s(uint32(len(nal)))...)
			s = append(s, nal...)
		}
		vSamples = append(vSamples, s)
		a := make([]byte, 100+rng.Intn(200))
		rng.Read(a)
		aSamples = append(aSamples, a)
	}
	build := func(mdatAt int64) ([]byte, mp4Layout) {
		var l mp4Layout
		var mdat []byte
		var vChunks, aChunks []uint32
		at := mdatAt + 8
		for i := 0; i < frames; i += 2 {
			vChunks = append(vChunks, uint32(at))
			for k := i; k < min(i+2, frames); k++ {
				l.video = append(l.video, [2]int64{at, at + int64(len(vSamples[k]))})
				mdat = append(mdat, vSamples[k]...)
				at += int64(len(vSamples[k]))
			}
			aChunks = append(aChunks, uint32(at))
			for k := i; k < min(i+2, frames); k++ {
				l.audio = append(l.audio, [2]int64{at, at + int64(len(aSamples[k]))})
				mdat = append(mdat, aSamples[k]...)
				at += int64(len(aSamples[k]))
			}
		}
		trak := func(handler string, entry []byte, samples [][]byte, chunks []uint32) []byte {
			sizes := []uint32{0, 0, uint32(len(samples))}
			for _, s := range samples {
				sizes = append(sizes, uint32(len(s)))
			}
			return mkMP4Box("trak", mkMP4Box("mdia",
				mkMP4Box("hdlr", u32s(0, 0), []byte(handler), make([]byte, 12)),
				mkMP4Box("minf", mkMP4Box("stbl",
					mkMP4Box("stsd", u32s(0, 1), entry),
					mkMP4Box("stsz", u32s(sizes...)),
					mkMP4Box("stsc", u32s(0, 1, 1, 2, 1)),
					mkMP4Box("stco", u32s(0, uint32(len(chunks))), u32s(chunks...)),
				))))
		}
		avc1 := mkMP4Box("avc1", make([]byte, 78), mkMP4Box("avcC", []byte{1, 0x64, 0, 0x28, 0xff, 0xe1}))
		mp4a := mkMP4Box("mp4a", make([]byte, 28))
		moov := mkMP4Box("moov", trak("vide", avc1, vSamples, vChunks), trak("soun", mp4a, aSamples, aChunks))
		return append(mkMP4Box("mdat", mdat), moov...), l
	}
	ftyp := mkMP4Box("ftyp", []byte("isom"), u32s(0))
	if moovLast {
		body, l := build(int64(len(ftyp)))
		l.data = append(append([]byte(nil), ftyp...), body...)
		return l
	}
	// The moov's size doesn't depend on where mdat lies: build twice.
	body, _ := build(0)
	var moovLen int64
	for _, b := range mp4Boxes(body) {
		if b.typ == "moov" {
			moovLen = b.size + 8
		}
	}
	body, l := build(int64(len(ftyp)) + moovLen)
	boxes := mp4Boxes(body)
	mdat := body[boxes[0].payload-8 : boxes[0].payload+boxes[0].size]
	moov := body[boxes[1].payload-8 : boxes[1].payload+boxes[1].size]
	l.data = append(append(append([]byte(nil), ftyp...), moov...), mdat...)
	return l
}

func TestMP4IndexFindsTheVideoSamples(t *testing.T) {
	for _, last := range []bool{false, true} {
		l := buildMP4(3, 30, last)
		x, err := loadMP4Index(bytes.NewReader(l.data), int64(len(l.data)))
		if err != nil {
			t.Fatalf("moovLast=%v: %v", last, err)
		}
		if len(x.samples) != len(l.video) {
			t.Fatalf("moovLast=%v: %d samples, want %d", last, len(x.samples), len(l.video))
		}
		for i, s := range x.samples {
			if s.off != l.video[i][0] || s.end() != l.video[i][1] || s.nal != 4 || s.hevc {
				t.Fatalf("moovLast=%v: sample %d = %+v, want %v", last, i, s, l.video[i])
			}
		}
	}
}

// nalUnits checks b is NAL units behind nal-byte lengths, filling it exactly,
// and returns their types.
func nalUnits(t *testing.T, b []byte, nal int, hevc bool) []int {
	t.Helper()
	var types []int
	for at := 0; at < len(b); {
		if at+nal > len(b) {
			t.Fatalf("length prefix cut at %d", at)
		}
		n := 0
		for _, c := range b[at : at+nal] {
			n = n<<8 | int(c)
		}
		at += nal
		if n == 0 || at+n > len(b) {
			t.Fatalf("NAL unit of %d bytes at %d in %d", n, at, len(b))
		}
		if hevc {
			types = append(types, int(b[at]>>1&0x3f))
		} else {
			types = append(types, int(b[at]&0x1f))
		}
		if b[at+n-1] != 0x80 && (types[len(types)-1] == 12 || types[len(types)-1] == 38) {
			t.Fatalf("filler without trailing bits")
		}
		at += n
	}
	return types
}

func TestFillerNALsFillExactly(t *testing.T) {
	for _, tc := range []struct {
		size, nal int
		hevc      bool
	}{{100, 4, false}, {6, 4, false}, {7, 4, true}, {70000, 2, false}, {65537 + 2 + 2, 2, true}, {1000, 1, false}, {258, 1, false}} {
		b := fillerNALs(tc.size, tc.nal, tc.hevc)
		if len(b) != tc.size {
			t.Fatalf("%+v: %d bytes", tc, len(b))
		}
		want := 12
		if tc.hevc {
			want = 38
		}
		for _, typ := range nalUnits(t, b, tc.nal, tc.hevc) {
			if typ != want {
				t.Fatalf("%+v: NAL type %d", tc, typ)
			}
		}
	}
	if fillerNALs(5, 4, false) != nil {
		t.Fatal("filler in 5 bytes with 4-byte lengths")
	}
}

func TestMP4FillRewritesDamagedFramesAsFiller(t *testing.T) {
	l := buildMP4(4, 30, false)
	v, a := l.video, l.audio
	holes := [][2]int64{{v[9][0] + 30, v[11][0] + 5}, {a[20][0] + 10, a[20][0] + 50}}
	index := func() *mp4Index {
		x, err := loadMP4Index(bytes.NewReader(l.data), int64(len(l.data)))
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	newFill := func(start int64) holeRewriter { return newMP4Fill(start, index) }
	for _, chunk := range []int{5, 1000, 1 << 20} {
		got := runRewriter(t, l.data, 0, holes, newFill, chunk)
		for i, s := range v {
			frame := got[s[0]:s[1]]
			switch {
			case overlaps(holes, s[0], s[1]):
				for _, typ := range nalUnits(t, frame, 4, false) {
					if typ != 12 {
						t.Fatalf("chunk=%d: damaged frame %d holds NAL type %d", chunk, i, typ)
					}
				}
			case !bytes.Equal(frame, l.data[s[0]:s[1]]):
				t.Fatalf("chunk=%d: undamaged frame %d changed", chunk, i)
			}
		}
		// Audio is served as it was, zeros included.
		if !bytes.Equal(got[a[20][0]:a[20][1]], append(append(append([]byte(nil), l.data[a[20][0]:a[20][0]+10]...), make([]byte, 40)...), l.data[a[20][0]+50:a[20][1]]...)) {
			t.Fatalf("chunk=%d: damaged audio was rewritten", chunk)
		}
		// A range starting inside a damaged frame reads what the whole file does.
		from := v[10][0] + 17
		if tail := runRewriter(t, l.data, from, holes, newFill, chunk); !bytes.Equal(tail, got[from:]) {
			t.Fatalf("chunk=%d: a range from inside a damaged frame disagrees", chunk)
		}
	}
	// Without damage the index is never read and the file goes out as it is.
	read := false
	clean := runRewriter(t, l.data, 0, nil, func(start int64) holeRewriter {
		return newMP4Fill(start, func() *mp4Index { read = true; return index() })
	}, 4096)
	if read || !bytes.Equal(clean, l.data) {
		t.Fatal("an undamaged file was rewritten")
	}
}

func TestServerRewritesAVIAndMP4Holes(t *testing.T) {
	for _, format := range []string{"avi", "mp4"} {
		t.Run(format, func(t *testing.T) {
			var data []byte
			var frames [][2]int64
			var movi [2]int64
			rewrite := rewriteAVI
			if format == "avi" {
				l := buildAVI(7, 120, 900)
				data, frames, movi = l.data, l.frames, l.movi
			} else {
				l := buildMP4(8, 120, false)
				data, frames, rewrite = l.data, l.video, rewriteMP4
			}
			article := 20000
			var sizes []int
			for left := len(data); left > 0; left -= article {
				sizes = append(sizes, min(article, left))
			}
			lost := 3
			cfg := Config{HoleFilling: true, MaxMissingArticles: 2, MaxConsecutiveMissing: 1}
			sess, _, srv, want := brokenStreamWithPayload(t, data, sizes, []int{lost}, cfg)
			sess.rewrite = rewrite
			from, to := int64(lost*article), int64((lost+1)*article)
			resp, got, err := requestRange(t, srv, "bytes=0-")
			if err != nil || resp.StatusCode != http.StatusPartialContent || len(got) != len(want) {
				t.Fatalf("status=%d bytes=%d err=%v", resp.StatusCode, len(got), err)
			}
			damaged := 0
			for _, f := range frames {
				frame := got[f[0]:f[1]]
				if f[1] <= from || f[0] >= to {
					if !bytes.Equal(frame, want[f[0]:f[1]]) {
						t.Fatalf("undamaged frame at %d changed", f[0])
					}
					continue
				}
				damaged++
				if bytes.Equal(frame, want[f[0]:f[1]]) {
					t.Fatalf("damaged frame at %d served as it was", f[0])
				}
			}
			if format == "avi" {
				ids, _, err := aviFrames(got, movi)
				if err != nil {
					t.Fatalf("served file: %v", err)
				}
				junk := 0
				for _, id := range ids {
					if id == "JUNK" {
						junk++
					}
				}
				if junk == 0 {
					t.Fatal("no JUNK over the damage")
				}
			}
			if damaged == 0 {
				t.Fatal("the lost article held no frame: the test tests nothing")
			}
		})
	}
}
