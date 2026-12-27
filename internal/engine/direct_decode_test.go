package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/NuvioMedia/nuvio-usenet-engine/internal/testsupport/nntpserver"
	"github.com/javi11/nntppool/v4"
)

// countingClient counts what reaches the store's articles as copies, and can
// have each article's first attempts break off part-way.
type countingClient struct {
	bodyClient
	copied, direct atomic.Int64
	breaks         atomic.Int32
}

type countingWriter struct {
	io.Writer
	client *countingClient
	left   int // chunks until the connection "breaks"; negative never does
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.client.copied.Add(int64(len(p)))
	return w.Writer.Write(p)
}

func (w *countingWriter) WriteYEnc(chunk *nntppool.YEncChunk) {
	if w.left--; w.left == 0 {
		w.Writer = io.Discard
		return
	}
	if direct, ok := w.Writer.(nntppool.YEncWriter); ok {
		w.client.direct.Add(1)
		direct.WriteYEnc(chunk)
	}
}

func (c *countingClient) BodyStream(ctx context.Context, id string, w io.Writer, meta ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error) {
	left := -1
	if c.breaks.Add(-1) >= 0 {
		left = 3
	}
	writer := &countingWriter{Writer: w, client: c, left: left}
	body, err := c.bodyClient.BodyStream(ctx, id, writer, meta...)
	if left > 0 && err == nil {
		return nil, errors.New("connection broke")
	}
	return body, err
}

func (c *countingClient) BodyStreamPriority(ctx context.Context, id string, w io.Writer, meta ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error) {
	return c.BodyStream(ctx, id, w, meta...)
}

// Articles are decoded into the store's own memory, so all but their ends skip
// a copy, and one retried after part of it was published continues past that.
func TestArticlesDecodeIntoTheirSlabs(t *testing.T) {
	for _, breaks := range []int32{0, 6} {
		data := payload(12 * 700_000)
		sizes := make([]int, 12)
		for i := range sizes {
			sizes[i] = 700_000
		}
		xml, articles := fixture([]inputFile{{"movie.mkv", data, sizes}})
		s, err := nntpserver.New(nntpserver.Config{Articles: articles})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		providers, err := Providers([]string{"nntp://" + s.Addr() + "/4"}, Config{AllowPrivateNetwork: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var pools providerPools
		lease, err := pools.acquire(context.Background(), providers)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Close()
		client := &countingClient{bodyClient: lease}
		client.breaks.Store(breaks)
		store := NewStore(context.Background(), client, 32<<20)
		defer store.Close()
		files, err := ParseNZB(strings.NewReader(xml), store)
		if err != nil {
			t.Fatal(err)
		}
		content, err := Select(context.Background(), files, Selection{})
		if err != nil {
			t.Fatal(err)
		}
		r := content.Reader(context.Background(), 4)
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%d breaks: read %d bytes, equal %v: %v", breaks, len(got), bytes.Equal(got, data), err)
		}
		copied, direct := client.copied.Load(), client.direct.Load()
		t.Logf("%d breaks: %d of %d bytes copied, %d chunks decoded in place", breaks, copied, len(data), direct)
		if direct == 0 || breaks == 0 && copied > int64(len(data))/2 {
			t.Fatalf("%d of %d bytes were copied, %d chunks decoded in place", copied, len(data), direct)
		}
	}
}
