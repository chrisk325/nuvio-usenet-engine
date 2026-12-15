package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/NuvioMedia/nuvio-usenet-engine/internal/testsupport/nntpserver"
)

// The path an app takes when a stream's first article is lost, over a slow
// link with a provider's connection limit: the open answers "repairing", and
// the repair reads only what the narrow read needs, without a census.
func TestServerRepairFirstArticleLost(t *testing.T) {
	const part, slice = 50_000, 1_000_000
	seed := uint64(5)
	movie := xorshiftBytes(&seed, 12_000_000)
	exps := []uint32{0, 1, 2, 3, 4, 5}
	index, volume := makePar2([]par2TestFile{{"Movie.2025.mkv", movie}}, slice, exps)
	xml, articles := fixture([]inputFile{
		{"Movie.2025.mkv", movie, evenSizes(len(movie), part)},
		{"Movie.2025.par2", index, evenSizes(len(index), part)},
		{"Movie.2025.vol00+06.par2", volume, evenSizes(len(volume), part)},
	})
	missing := map[string]struct{}{"f0-s0@test": {}}
	delete(articles, "f0-s0@test")
	provider, err := nntpserver.New(nntpserver.Config{Articles: articles, Missing: missing, RTT: 20 * time.Millisecond,
		AggregateBandwidth: 4 << 20, MaxConns: 4, CloseLag: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	nzb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, xml) }))
	ctx, cancel := context.WithCancel(context.Background())
	app := NewServer(ctx, "secret", nil, nzb.Client())
	app.SetNZBCacheDir(filepath.Join(t.TempDir(), "usenet-nzb"))
	srv := httptest.NewServer(app)
	t.Cleanup(func() { srv.Close(); app.Close(); cancel(); nzb.Close(); provider.Close() })
	f := &repairWaitFixture{t: t, srv: srv, movie: movie, article: part}
	cfg := Config{Par2Repair: true, Par2RepairWait: true, HoleFilling: true, AllowPrivateNetwork: true}
	b, _ := json.Marshal(OpenRequest{NZBURL: nzb.URL, Servers: []string{"nntp://" + provider.Addr() + "/4"},
		Selection: Selection{FileMustInclude: "Movie.2025.mkv"}, Config: cfg})
	resp := f.control(http.MethodPost, "/sessions", b)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("X-Usenet-Failure") != "repairing" {
		t.Fatalf("open = %d %q", resp.StatusCode, resp.Header.Get("X-Usenet-Failure"))
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		r := f.control(http.MethodGet, "/repairs", nil)
		var m struct{ Repairs map[string]repairState }
		json.NewDecoder(r.Body).Decode(&m)
		r.Body.Close()
		if len(m.Repairs) != 1 {
			t.Fatalf("repairs = %+v", m.Repairs)
		}
		var st repairState
		for _, st = range m.Repairs {
		}
		if st.Finished {
			if !st.OK || st.Result == nil || st.Result.Articles != 1 {
				t.Fatalf("repair = %+v", st)
			}
			if p := st.Progress; p.Read != st.Result.Read || p.Articles == 0 || p.Missing == 0 || p.Errors != 0 || p.Step != RepairStepSolving {
				t.Fatalf("the progress's counts = %+v", p)
			}
			if c := provider.Counters(); c.Stats != 0 {
				t.Fatalf("the repair ran a census: %+v", c)
			}
			if st.Result.Read >= int64(len(movie))/2 {
				t.Fatalf("read %d bytes of a %d-byte release", st.Result.Read, len(movie))
			}
			t.Logf("repair read %d bytes of a %d-byte release", st.Result.Read, len(movie))
			break
		}
		if !st.Finished && !st.Queued && st.Progress.Step == "" {
			t.Fatalf("a running repair names no step: %+v", st)
		}
		if time.Now().After(deadline) {
			t.Fatalf("repair stuck: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The app opens again, and the movie plays whole.
	resp = f.control(http.MethodPost, "/sessions", b)
	var opened struct{ Path string }
	json.NewDecoder(resp.Body).Decode(&opened)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("open after the repair = %d", resp.StatusCode)
	}
	f.path = opened.Path
	resp, got := f.get("")
	if resp.StatusCode != http.StatusOK || string(got) != string(movie) {
		t.Fatalf("movie after the repair = %d, %d bytes", resp.StatusCode, len(got))
	}
}
