package nntppool

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"testing"
)

// slabWriter decodes into memory of its own, declining some chunks.
type slabWriter struct {
	t               *testing.T
	data            []byte // spare capacity past the body stays 0xa5
	written         int
	decline         func() bool
	direct, through int
}

func (w *slabWriter) Write(p []byte) (int, error) {
	w.through++
	w.written += copy(w.data[w.written:], p)
	return len(p), nil
}

func (w *slabWriter) WriteYEnc(chunk *YEncChunk) {
	if w.decline() || len(w.data)-w.written < chunk.Len() {
		return
	}
	guard := bytes.Clone(w.data[w.written+chunk.Len():])
	n := chunk.DecodeInto(w.data[w.written:])
	if !bytes.Equal(w.data[w.written+chunk.Len():], guard) {
		w.t.Fatal("decoding wrote past the chunk's length")
	}
	if chunk.DecodeInto(w.data[w.written:]) != 0 {
		w.t.Fatal("a chunk decoded twice")
	}
	w.written += n
	w.direct++
}

// yencWire is data as an article: escapes, dot-stuffing and lines of 128, with
// another reply behind it as pipelining leaves it.
func yencWire(data []byte, line int) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "222 0 <a@b>\r\n=ybegin part=1 total=1 line=%d size=%d name=x\r\n=ypart begin=1 end=%d\r\n", line, len(data), len(data))
	column := 0
	for _, c := range data {
		c += 42
		escape := c == 0 || c == '\r' || c == '\n' || c == '='
		if column == 0 && c == '.' {
			b.WriteByte('.')
		}
		if escape {
			b.WriteByte('=')
			c += 64
			column++
		}
		b.WriteByte(c)
		if column++; column >= line {
			b.WriteString("\r\n")
			column = 0
		}
	}
	if column > 0 {
		b.WriteString("\r\n")
	}
	fmt.Fprintf(&b, "=yend size=%d part=1 pcrc32=%08x\r\n.\r\n", len(data), crc32.ChecksumIEEE(data))
	return b.Bytes()
}

// feedPieces feeds wire in pieces ending at each of ends, keeping what the
// decoder didn't consume as the read buffer does. It returns how much of wire
// the reply took.
func feedPieces(t *testing.T, r *NNTPResponse, wire []byte, ends []int, w *slabWriter) int {
	t.Helper()
	out := &writerRef{w: w}
	var window []byte
	from, total := 0, 0
	for _, end := range ends {
		window = append(window, wire[from:end]...)
		from = end
		for len(window) > 0 {
			n, done, err := r.Feed(window, out)
			if err != nil {
				t.Fatal(err)
			}
			total += n
			window = bytes.Clone(window[n:])
			if done {
				return total
			}
			if n == 0 {
				break
			}
		}
	}
	t.Fatal("reply never ended")
	return 0
}

// Data decoded straight into the writer's memory is what decoding in the read
// buffer and copying gives, wherever reads split it and whichever pieces the
// writer takes.
func TestYEncWriterMatchesWrite(t *testing.T) {
	random := rand.New(rand.NewPCG(5, 6))
	// Mostly bytes that encode to line ends, dots, escapes and 'y'.
	awkward := []byte{256 + '\r' - 42, 256 + '\n' - 42, '.' - 42, '=' - 42, 256 - 42, 'y' - 42}
	direct, through := 0, 0
	for trial := range 1500 {
		data := make([]byte, 1+random.IntN(6000))
		for i := range data {
			if data[i] = byte(random.Uint32()); trial%2 == 0 && random.IntN(3) > 0 {
				data[i] = awkward[random.IntN(len(awkward))]
			}
		}
		reply := yencWire(data, 64+random.IntN(200))
		wire := append(bytes.Clone(reply), "430 no such article\r\n"...)
		var ends []int
		for at, most := 0, 1+random.IntN(3000); at < len(wire); {
			at = min(at+1+random.IntN(most), len(wire))
			ends = append(ends, at)
		}
		run := func(decline func() bool) (NNTPResponse, []byte, *slabWriter) {
			w := &slabWriter{t: t, data: bytes.Repeat([]byte{0xa5}, len(data)+random.IntN(2)*8000), decline: decline}
			var r NNTPResponse
			if n := feedPieces(t, &r, wire, ends, w); n != len(reply) {
				t.Fatalf("trial %d: consumed %d of %d", trial, n, len(reply))
			}
			return r, w.data[:w.written], w
		}
		copied, want, _ := run(func() bool { return true })
		if !bytes.Equal(want, data) {
			t.Fatalf("trial %d: copying path decoded wrong", trial)
		}
		for _, decline := range []func() bool{func() bool { return false }, func() bool { return random.IntN(2) == 0 }} {
			r, got, w := run(decline)
			if !bytes.Equal(got, data) {
				t.Fatalf("trial %d: %d bytes decoded wrong", trial, len(data))
			}
			if r.CRC != copied.CRC || r.CRC != r.ExpectedCRC || r.BytesDecoded != copied.BytesDecoded ||
				r.BytesConsumed != copied.BytesConsumed || r.State != copied.State || r.EndSize != copied.EndSize {
				t.Fatalf("trial %d: response differs: %+v, copied %+v", trial, r, copied)
			}
			direct, through = direct+w.direct, through+w.through
		}
	}
	if direct == 0 || through == 0 {
		t.Fatalf("paths untested: %d direct, %d copied", direct, through)
	}
}
