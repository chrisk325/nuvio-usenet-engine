package engine

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/javi11/nntppool/v4"
)

// crawlingBody sends part of an article and then nothing until it is given up,
// the first time; later requests are answered whole.
type crawlingBody struct {
	mu       sync.Mutex
	payload  []byte
	calls    int
	priority int
}

func (c *crawlingBody) serve(ctx context.Context, w io.Writer, priority bool, meta []func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error) {
	c.mu.Lock()
	c.calls++
	first := c.calls == 1
	if priority {
		c.priority++
	}
	c.mu.Unlock()
	meta[0](nntppool.YEncMeta{FileSize: int64(len(c.payload))})
	if first {
		w.Write(c.payload[:1000])
		<-ctx.Done()
		return nil, ctx.Err()
	}
	w.Write(c.payload)
	return &nntppool.ArticleBody{Encoding: nntppool.EncodingYEnc}, nil
}

func (c *crawlingBody) BodyStream(ctx context.Context, _ string, w io.Writer, meta ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error) {
	return c.serve(ctx, w, false, meta)
}

func (c *crawlingBody) BodyStreamPriority(ctx context.Context, _ string, w io.Writer, meta ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error) {
	return c.serve(ctx, w, true, meta)
}

// An article that crawls while a reader waits for it is fetched again, and the
// reader gets its bytes once and intact.
func TestCrawlingArticleIsRestartedForItsReader(t *testing.T) {
	client := &crawlingBody{payload: payload(700 << 10)}
	store := NewStore(context.Background(), client, 32<<20)
	defer store.Close()
	store.typicalFetch.Store(int64(100 * time.Millisecond))
	a := store.acquire("slow@test", true)
	if a == nil {
		t.Fatal("read-ahead was refused")
	}
	defer store.release(a)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := a.metadata(ctx); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(client.payload))
	for off := 0; off < len(got); {
		n, err := a.readAt(ctx, got[off:], int64(off))
		if err != nil {
			t.Fatalf("read at %d: %v", off, err)
		}
		off += n
	}
	if !bytes.Equal(got, client.payload) {
		t.Fatal("a restarted article changed its bytes")
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.calls != 2 || client.priority != 1 {
		t.Fatalf("calls=%d priority=%d, want one restart on the priority lane", client.calls, client.priority)
	}
}

func TestOnlyAnOutlierIsTooSlow(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name             string
		typical, elapsed time.Duration
		written          int
		want             bool
	}{
		{"crawling", time.Second, 3 * time.Second, 100 << 10, true},
		{"nearly done", time.Second, 3 * time.Second, 690 << 10, false},
		{"within twice the usual time", 2 * time.Second, 3 * time.Second, 100 << 10, false},
		{"within the minimum", 100 * time.Millisecond, time.Second, 100 << 10, false},
		{"nothing sent yet", time.Second, 5 * time.Second, 0, false},
		{"nothing to compare with", 0, 5 * time.Second, 100 << 10, false},
	} {
		store := &Store{}
		store.typicalFetch.Store(int64(tc.typical))
		a := &article{store: store, written: tc.written, attemptAt: now.Add(-tc.elapsed), attemptCancel: func() {},
			meta: nntppool.YEncMeta{FileSize: 700 << 10}}
		if got := a.tooSlowLocked(now); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSlabsWasteLessThanOneUnit(t *testing.T) {
	for size, want := range map[int64]int64{
		1: 64 << 10, 64 << 10: 64 << 10, 64<<10 + 1: 128 << 10,
		716800: 704 << 10, 1 << 20: 1 << 20, maxArticleBytes: maxArticleBytes,
	} {
		if got := slabSize(size); got != want {
			t.Errorf("slabSize(%d)=%d, want %d", size, got, want)
		}
	}
}
