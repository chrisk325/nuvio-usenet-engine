package engine

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"testing"
)

// mkvElement encodes an element with a known size, its size in the fewest bytes.
func mkvElement(id uint32, payload []byte) []byte {
	var out []byte
	for shift := 24; shift >= 0; shift -= 8 {
		if b := byte(id >> shift); b != 0 || len(out) > 0 {
			out = append(out, b)
		}
	}
	size := uint64(len(payload))
	n := 1
	for size >= (uint64(1)<<(7*n))-1 {
		n++
	}
	for k := n - 1; k >= 0; k-- {
		b := byte(size >> (8 * k))
		if k == n-1 {
			b |= 0x80 >> (n - 1)
		}
		out = append(out, b)
	}
	return append(out, payload...)
}

type mkvLayout struct {
	data     []byte
	tracks   [2]int64   // The Tracks element.
	clusters [][2]int64 // Each Cluster.
	blocks   [][2]int64 // Each SimpleBlock's payload.
}

// buildMKV is a Matroska file: header, an unknown-size Segment, Info, Tracks
// (with trackPrivate bytes of codec data), then clusters of SimpleBlocks.
func buildMKV(seed int64, clusters, blocks, frame, trackPrivate int) mkvLayout {
	rng := rand.New(rand.NewSource(seed))
	var l mkvLayout
	l.data = append(l.data, mkvElement(ebmlHeaderID, mkvElement(0x4282, []byte("matroska")))...)
	l.data = append(l.data, 0x18, 0x53, 0x80, 0x67, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	l.data = append(l.data, mkvElement(ebmlInfo, mkvElement(0x2ad7b1, []byte{0x0f, 0x42, 0x40}))...)
	private := make([]byte, trackPrivate)
	rng.Read(private)
	entry := append(mkvElement(0xd7, []byte{1}), mkvElement(0x63a2, private)...)
	tracks := mkvElement(ebmlTracks, mkvElement(0xae, entry))
	l.tracks = [2]int64{int64(len(l.data)), int64(len(l.data) + len(tracks))}
	l.data = append(l.data, tracks...)
	for c := 0; c < clusters; c++ {
		body := mkvElement(ebmlTimestamp, []byte{byte(c >> 8), byte(c)})
		var offsets []int
		for b := 0; b < blocks; b++ {
			payload := make([]byte, 4+frame)
			payload[0], payload[1], payload[2], payload[3] = 0x81, 0, byte(b), 0x80
			rng.Read(payload[4:])
			el := mkvElement(ebmlSimple, payload)
			offsets = append(offsets, len(body)+len(el)-len(payload))
			body = append(body, el...)
		}
		el := mkvElement(ebmlCluster, body)
		start := int64(len(l.data))
		head := int64(len(el) - len(body))
		for _, o := range offsets {
			l.blocks = append(l.blocks, [2]int64{start + head + int64(o), start + head + int64(o) + int64(4+frame)})
		}
		l.clusters = append(l.clusters, [2]int64{start, start + int64(len(el))})
		l.data = append(l.data, el...)
	}
	return l
}

// validateMKV checks that data parses as Matroska a strict demuxer accepts: every
// element whole inside its parent, and every SimpleBlock naming a track.
func validateMKV(data []byte) error {
	var walk func(from, to int, depth int, parent uint32) error
	walk = func(from, to int, depth int, parent uint32) error {
		at := from
		for at < to {
			id, idLen, st := ebmlReadID(data, at)
			if st != vintOK {
				return fmt.Errorf("bad id at %d under %x", at, parent)
			}
			size, unknown, sizeLen, st := ebmlReadSize(data, at+idLen)
			if st != vintOK {
				return fmt.Errorf("bad size at %d (id %x)", at, id)
			}
			body := at + idLen + sizeLen
			end := to
			if !unknown {
				if uint64(to-body) < size {
					return fmt.Errorf("element %x at %d runs past its parent", id, at)
				}
				end = body + int(size)
			} else if id != ebmlSegment {
				return fmt.Errorf("unknown-size %x at %d", id, at)
			}
			switch id {
			case ebmlSegment, ebmlCluster, ebmlBlockGroup:
				if err := walk(body, end, depth+1, id); err != nil {
					return err
				}
			case ebmlSimple, ebmlBlock:
				if end == body || data[body]&0x80 == 0 {
					return fmt.Errorf("block at %d names no track", at)
				}
			}
			at = end
		}
		return nil
	}
	return walk(0, len(data), 0, 0)
}

func runFill(t *testing.T, data []byte, start int64, holes [][2]int64, plan *voidPlan, chunk int) []byte {
	t.Helper()
	in := append([]byte(nil), data[start:]...)
	for _, h := range holes {
		for i := max(h[0], start); i < h[1]; i++ {
			in[i-start] = 0
		}
	}
	var out []byte
	f := newVoidFill(start, int64(len(data)))
	for i := 0; i < len(in); i += chunk {
		f.feed(in[i:min(len(in), i+chunk)], holes, plan, func(b []byte) { out = append(out, b...) })
	}
	f.finish(func(b []byte) { out = append(out, b...) })
	if len(out) != len(in) {
		t.Fatalf("rewriter changed the length: %d in, %d out", len(in), len(out))
	}
	return out
}

func TestVoidFillRewritesDamageIntoValidMatroska(t *testing.T) {
	l := buildMKV(1, 8, 12, 900, 64)
	b, c := l.blocks, l.clusters
	for _, tc := range []struct {
		name  string
		holes [][2]int64
		// Zeros at a block's payload start become its track number.
		track int64
	}{
		{name: "inside one frame", holes: [][2]int64{{b[14][0] + 10, b[14][1] - 10}}, track: -1},
		{name: "at a block's payload", holes: [][2]int64{{b[14][0], b[14][0] + 200}}, track: b[14][0]},
		{name: "across blocks", holes: [][2]int64{{b[14][0] + 100, b[17][0] + 50}}, track: -1},
		{name: "to the cluster's end", holes: [][2]int64{{b[20][0] + 100, c[1][1]}}, track: -1},
		{name: "across clusters", holes: [][2]int64{{b[20][0] + 100, c[3][0] + 500}}, track: -1},
		{name: "two holes", holes: [][2]int64{{b[3][0] + 10, b[5][0] + 10}, {b[60][0] + 1, c[6][0] + 40}}, track: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateMKV(l.data); err != nil {
				t.Fatalf("fixture: %v", err)
			}
			for _, chunk := range []int{len(l.data), 4096, 7} {
				out := runFill(t, l.data, 0, tc.holes, &voidPlan{}, chunk)
				if err := validateMKV(out); err != nil {
					t.Fatalf("chunks of %d: %v", chunk, err)
				}
				first := tc.holes[0][0]
				if !bytes.Equal(out[:first], l.data[:first]) {
					t.Fatalf("chunks of %d: bytes before the damage changed", chunk)
				}
				// Everything after the last damaged Cluster rides through untouched.
				last := tc.holes[len(tc.holes)-1][1]
				for _, cl := range c {
					if cl[0] >= last {
						if !bytes.Equal(out[cl[0]:], l.data[cl[0]:]) {
							t.Fatalf("chunks of %d: the Clusters after the damage changed", chunk)
						}
						break
					}
				}
				if tc.track >= 0 && out[tc.track] != 0x81 {
					t.Fatalf("chunks of %d: block payload starts %#x", chunk, out[tc.track])
				}
			}
			// Unrewritten, the zeros break the file.
			if len(tc.holes[0]) > 0 && tc.name != "inside one frame" {
				zeroed := append([]byte(nil), l.data...)
				for _, h := range tc.holes {
					clear(zeroed[h[0]:h[1]])
				}
				if validateMKV(zeroed) == nil {
					t.Fatal("zeros alone left the fixture valid: the case tests nothing")
				}
			}
		})
	}
}

func TestVoidFillRangeAtAPlacedVoidGetsTheSameVoid(t *testing.T) {
	l := buildMKV(2, 6, 10, 700, 32)
	holes := [][2]int64{{l.blocks[12][0] + 50, l.clusters[3][0] + 100}}
	plan := &voidPlan{}
	whole := runFill(t, l.data, 0, holes, plan, 4096)
	if len(plan.voids) != 1 {
		t.Fatalf("Segment-level Voids placed: %v", plan.voids)
	}
	for start := range plan.voids {
		part := runFill(t, l.data, start, holes, plan, 1000)
		if !bytes.Equal(part, whole[start:]) {
			t.Fatal("a range from the Void's start differs from the whole file's bytes there")
		}
	}
	// A range starting inside damage no Void was placed at seeks the next Cluster.
	fresh := &voidPlan{}
	at := holes[0][0] + 1000
	part := runFill(t, l.data, at, holes, fresh, 333)
	next := l.clusters[3][1]
	if !bytes.Equal(part[next-at:], l.data[next:]) {
		t.Fatal("the Clusters after the damage changed")
	}
	if end, ok := fresh.voidAt(at); !ok || end <= at {
		t.Fatalf("no Void placed for a range starting in damage: %v", fresh.voids)
	}
}

func TestVoidHeaderSpansExactly(t *testing.T) {
	for _, span := range []uint64{2, 3, 127, 128, 129, 16384, 1 << 20, 1 << 33} {
		h := voidHeader(span)
		if h == nil {
			t.Fatalf("no header for %d", span)
		}
		id, idLen, _ := ebmlReadID(h, 0)
		size, unknown, sizeLen, st := ebmlReadSize(h, idLen)
		if id != ebmlVoid || st != vintOK || unknown || uint64(idLen+sizeLen)+size != span {
			t.Fatalf("span %d: header %x", span, h)
		}
	}
	if voidHeader(1) != nil {
		t.Fatal("a 1-byte Void")
	}
}

func TestContainerCriticalRanges(t *testing.T) {
	l := buildMKV(3, 1, 1, 10, 100)
	got, ok := containerCritical(l.data, int64(len(l.data)))
	if !ok || len(got) != 1 || got[0] != [2]int64{0, l.tracks[1]} {
		t.Fatalf("matroska: %v %v, tracks end at %d", got, ok, l.tracks[1])
	}
	if _, ok := containerCritical(l.data[:l.tracks[0]+3], int64(len(l.data))); ok {
		t.Fatal("a head that doesn't reach Tracks decided")
	}
	box := func(kind string, n int) []byte {
		b := make([]byte, n)
		b[0], b[1], b[2], b[3] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
		copy(b[4:], kind)
		return b
	}
	front := append(box("ftyp", 24), box("moov", 1000)...)
	if got, ok := containerCritical(front, 50000); !ok || len(got) != 2 || got[1] != [2]int64{24, 1024} {
		t.Fatalf("mp4 moov first: %v %v", got, ok)
	}
	back := append(box("ftyp", 24), box("mdat", 40000)[:16]...)
	if got, ok := containerCritical(back, 50000); !ok || got[1] != [2]int64{40024, 50000} {
		t.Fatalf("mp4 moov last: %v %v", got, ok)
	}
	avi := []byte("RIFF\x00\x00\x00\x00AVI LIST\x10\x00\x00\x00hdrl............LIST\x00\x10\x00\x00movi")
	if got, ok := containerCritical(avi, 1<<20); !ok || got[0] != [2]int64{0, 48} {
		t.Fatalf("avi: %v %v", got, ok)
	}
	if _, ok := containerCritical([]byte("not a container at all"), 100); ok {
		t.Fatal("unknown format decided")
	}
	d := &contentDamage{size: int64(len(l.data))}
	d.learnHead(0, l.data[:200])
	if d.allow(l.tracks[0]+5, l.tracks[0]+50) == nil {
		t.Fatal("damage inside Tracks allowed")
	}
	if err := d.allow(l.tracks[1]+5, l.tracks[1]+50); err != nil {
		t.Fatal(err)
	}
	unknown := &contentDamage{size: 1000}
	if unknown.allow(0, 10) == nil || unknown.allow(10, 20) != nil {
		t.Fatal("an unread head keeps only the first bytes from zeros")
	}
}

// Playback through a session: an article lost in the middle of a Matroska file
// is served as EBML a demuxer skips, not as zeros it fails on.
func TestServerRewritesMatroskaHoles(t *testing.T) {
	l := buildMKV(4, 10, 20, 1000, 64)
	article := 20000
	var sizes []int
	for left := len(l.data); left > 0; left -= article {
		sizes = append(sizes, min(article, left))
	}
	lost := 5
	cfg := Config{HoleFilling: true, MaxMissingArticles: 2, MaxConsecutiveMissing: 1}
	sess, _, srv, want := brokenStreamWithPayload(t, l.data, sizes, []int{lost}, cfg)
	sess.rewrite = rewriteMatroska
	from, to := lost*article, (lost+1)*article
	zeroed := append([]byte(nil), want...)
	clear(zeroed[from:to])
	if validateMKV(zeroed) == nil {
		t.Fatal("the lost article leaves the file valid: the test tests nothing")
	}
	resp, got, err := requestRange(t, srv, "bytes=0-")
	if err != nil || resp.StatusCode != http.StatusPartialContent || len(got) != len(want) {
		t.Fatalf("status=%d bytes=%d err=%v", resp.StatusCode, len(got), err)
	}
	if err := validateMKV(got); err != nil {
		t.Fatalf("served file: %v", err)
	}
	if !bytes.Equal(got[:from], want[:from]) {
		t.Fatal("bytes before the hole changed")
	}
	if padded := sess.content.damageState().holes(); len(padded) != 1 || padded[0] != [2]int64{int64(from), int64(to)} {
		t.Fatalf("recorded damage: %v", padded)
	}
	// A seek past the damage reads the file as it is.
	tail := l.clusters[len(l.clusters)-2][0]
	resp, got, err = requestRange(t, srv, fmt.Sprintf("bytes=%d-", tail))
	if err != nil || !bytes.Equal(got, want[tail:]) {
		t.Fatalf("range after the damage: status=%d err=%v", resp.StatusCode, err)
	}
}

// What a player needs before any frame is never filled with zeros: an article
// lost inside Tracks fails the stream as a missing article.
func TestServerRefusesZerosInTracks(t *testing.T) {
	l := buildMKV(5, 4, 10, 1000, 30000)
	article := 20000
	var sizes []int
	for left := len(l.data); left > 0; left -= article {
		sizes = append(sizes, min(article, left))
	}
	if l.tracks[1] <= int64(article) {
		t.Fatalf("Tracks end at %d, inside the first article", l.tracks[1])
	}
	cfg := Config{HoleFilling: true, MaxMissingArticles: 5, MaxConsecutiveMissing: 2}
	sess, _, srv, _ := brokenStreamWithPayload(t, l.data, sizes, []int{1}, cfg)
	sess.rewrite = rewriteMatroska
	resp, _, err := requestRange(t, srv, "bytes=0-")
	if err == nil && resp.StatusCode == http.StatusPartialContent {
		t.Fatal("a file missing part of its Tracks played")
	}
	if kind := sess.failure.get(); kind != "missing-article" {
		t.Fatalf("failure %q", kind)
	}
}

func TestVoidReaderSeeksAndReadsLikeTheFile(t *testing.T) {
	l := buildMKV(6, 3, 5, 300, 16)
	d := &contentDamage{size: int64(len(l.data))}
	v := newVoidReader(bytes.NewReader(l.data), d, int64(len(l.data)))
	if n, _ := v.Seek(0, io.SeekEnd); n != int64(len(l.data)) {
		t.Fatalf("size %d", n)
	}
	v.Seek(100, io.SeekStart)
	got, err := io.ReadAll(v)
	if err != nil || !bytes.Equal(got, l.data[100:]) {
		t.Fatalf("undamaged file read differently: %v", err)
	}
}
