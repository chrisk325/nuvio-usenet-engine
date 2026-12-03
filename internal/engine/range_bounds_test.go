package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NuvioMedia/nuvio-usenet-engine/internal/testsupport/nntpserver"
)

func TestBoundedRangeEnd(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   int64
	}{
		{"", 0},
		{"bytes=0-", 0},
		{"bytes=100-", 0},
		{"bytes=-500", 0},
		{"bytes=0-99,200-299", 0},
		{"bytes=9-3", 0},
		{"items=0-99", 0},
		{"bytes=x-99", 0},
		{"bytes=0-99", 100},
		{"bytes=16777216-33554431", 33554432},
		{"bytes= 5 - 9 ", 10},
	} {
		r := httptest.NewRequest("GET", "/stream/x/movie.mkv", nil)
		if tc.header != "" {
			r.Header.Set("Range", tc.header)
		}
		if got := boundedRangeEnd(r); got != tc.want {
			t.Errorf("%q: %d, want %d", tc.header, got, tc.want)
		}
	}
}

// rangeSession opens files through the HTTP server, as the app does, and
// returns the stream URL and the provider.
func rangeSession(t *testing.T, files []inputFile) (string, *nntpserver.Server) {
	t.Helper()
	xml, articles := fixture(files)
	nntp, err := nntpserver.New(nntpserver.Config{Articles: articles, RTT: 5 * time.Millisecond, RequireAuth: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nntp.Close() })
	nzb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, xml) }))
	t.Cleanup(nzb.Close)
	app := NewServer(context.Background(), "range-token", nil, http.DefaultClient)
	t.Cleanup(func() { app.Close() })
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	body, _ := json.Marshal(OpenRequest{NZBURL: nzb.URL, Servers: []string{"nntp://user:pass@" + nntp.Addr() + "/16"}, Config: Config{AllowPrivateNetwork: true}})
	req, _ := http.NewRequest("POST", srv.URL+"/sessions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer range-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var session struct{ Path string }
	err = json.NewDecoder(resp.Body).Decode(&session)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("open: %d %v", resp.StatusCode, err)
	}
	return srv.URL + session.Path, nntp
}

// bodiesFor reads [off, off+n) with the given Range header and reports how
// many BODY commands the request caused, read-ahead included.
func bodiesFor(t *testing.T, url string, nntp *nntpserver.Server, want []byte, off int64, rangeHeader string) int64 {
	t.Helper()
	time.Sleep(200 * time.Millisecond) // let session-open discovery settle
	before := nntp.Counters().Bodies
	r, _ := http.NewRequest("GET", url, nil)
	r.Header.Set("Range", rangeHeader)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	_, err = io.ReadFull(res.Body, got)
	if err != nil || !bytes.Equal(got, want) {
		res.Body.Close()
		t.Fatalf("%s: wrong bytes: %v", rangeHeader, err)
	}
	// Hold the response as a player still reading would, so read-ahead the
	// request started is counted before closing cancels what is queued.
	time.Sleep(300 * time.Millisecond)
	bodies := nntp.Counters().Bodies - before
	res.Body.Close()
	return bodies
}

// A parallel-chunk player names each chunk's end. Prefetching past it only
// duplicates the next chunk's request and holds the store memory it needs.
func TestBoundedRangeStopsReadAheadAtItsEnd(t *testing.T) {
	const article = 768 << 10
	data := payload(40 * article)
	sizes := make([]int, 40)
	for i := range sizes {
		sizes[i] = article
	}
	files := []inputFile{{"movie.mkv", data, sizes}}
	n := int64(2 * article)

	url, nntp := rangeSession(t, files)
	bounded := bodiesFor(t, url, nntp, data[:n], 0, fmt.Sprintf("bytes=0-%d", n-1))
	if bounded > 4 {
		t.Fatalf("a 2-article bounded range fetched %d articles", bounded)
	}

	url, nntp = rangeSession(t, files)
	open := bodiesFor(t, url, nntp, data[:n], 0, "bytes=0-")
	if open < 10 {
		t.Fatalf("an open-ended range lost its read-ahead: %d articles", open)
	}
}

// A bounded range that crosses into the next RAR volume reads ahead there only
// as far as its end; the boundary reader takes the range's limit too.
func TestBoundedRangeAcrossVolumesStopsAtItsEnd(t *testing.T) {
	const volume = 8 << 20
	data := payload(3 * volume)
	var files []inputFile
	for i := 0; i < 3; i++ {
		var flags uint16
		if i > 0 {
			flags |= 1
		}
		if i < 2 {
			flags |= 2
		}
		v := rar4Volume("movie.mkv", data[i*volume:(i+1)*volume], len(data), flags, false)
		var sizes []int
		for left := len(v); left > 0; left -= min(left, 768<<10) {
			sizes = append(sizes, min(left, 768<<10))
		}
		files = append(files, inputFile{fmt.Sprintf("movie.part%d.rar", i+1), v, sizes})
	}
	// The last MiB of volume 1 and the first MiB of volume 2.
	off, n := int64(volume-(1<<20)), int64(2<<20)

	url, nntp := rangeSession(t, files)
	bounded := bodiesFor(t, url, nntp, data[off:off+n], off, fmt.Sprintf("bytes=%d-%d", off, off+n-1))
	if bounded > 7 {
		t.Fatalf("a 2 MiB range across a volume boundary fetched %d articles", bounded)
	}

	url, nntp = rangeSession(t, files)
	open := bodiesFor(t, url, nntp, data[off:off+n], off, fmt.Sprintf("bytes=%d-", off))
	if open < 12 {
		t.Fatalf("an open-ended range across a volume boundary lost its read-ahead: %d articles", open)
	}
}
