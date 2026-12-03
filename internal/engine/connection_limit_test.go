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

// A provider counts a closed socket against the account for a moment. When a
// player's startup probes and a seek abandoned a read-ahead window, the engine
// used to close and redial each of those sockets: at the account limit every
// redial was refused, the pool throttled itself, and buffering stalled for tens
// of seconds. Abandoned articles must drain on their sockets instead.
func TestSeeksAtProviderConnectionLimitDoNotRedial(t *testing.T) {
	const conns = 16
	data := payload(24 << 20)
	var files []inputFile
	for off, i := 0, 1; off < len(data); i++ {
		end := min(len(data), off+8<<20)
		var flags uint16
		if off > 0 {
			flags |= 1
		}
		if end < len(data) {
			flags |= 2
		}
		volume := rar4Volume("movie.mkv", data[off:end], len(data), flags, false)
		var sizes []int
		for left := len(volume); left > 0; left -= min(left, 768<<10) {
			sizes = append(sizes, min(left, 768<<10))
		}
		files = append(files, inputFile{fmt.Sprintf("movie.part%d.rar", i), volume, sizes})
		off = end
	}
	xml, articles := fixture(files)
	nntp, err := nntpserver.New(nntpserver.Config{Articles: articles, RTT: 20 * time.Millisecond, BandwidthPerConn: 1 << 20,
		AggregateBandwidth: 24 << 20, RequireAuth: true, MaxConns: conns, CloseLag: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer nntp.Close()
	nzb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, xml) }))
	defer nzb.Close()
	app := NewServer(context.Background(), "limit-token", nil, http.DefaultClient)
	defer app.Close()
	srv := httptest.NewServer(app)
	defer srv.Close()
	body, _ := json.Marshal(OpenRequest{NZBURL: nzb.URL, Servers: []string{fmt.Sprintf("nntp://user:pass@%s/%d", nntp.Addr(), conns)}, Config: Config{AllowPrivateNetwork: true}})
	req, _ := http.NewRequest("POST", srv.URL+"/sessions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer limit-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var session struct{ ID, Path string }
	err = json.NewDecoder(resp.Body).Decode(&session)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("open: %d %v", resp.StatusCode, err)
	}
	read := func(off int64, n int) {
		t.Helper()
		r, _ := http.NewRequest("GET", srv.URL+session.Path, nil)
		r.Header.Set("Range", fmt.Sprintf("bytes=%d-", off))
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]byte, n)
		_, err = io.ReadFull(res.Body, got)
		res.Body.Close() // Open-ended range closed early, as a player does.
		if err != nil || !bytes.Equal(got, data[off:off+int64(n)]) {
			t.Fatalf("range %d: %v", off, err)
		}
	}
	read(0, 64<<10)                        // container header
	read(int64(len(data))-(1<<20), 32<<10) // index near EOF
	read(64<<10, 6<<20)                    // playback
	read(16<<20, 2<<20)                    // a seek past the read-ahead window
	if c := nntp.Counters(); c.Rejected != 0 || c.Conns > conns {
		t.Fatalf("redialed past the account limit: %d connections dialed, %d refused as too many", c.Conns, c.Rejected)
	}
}
