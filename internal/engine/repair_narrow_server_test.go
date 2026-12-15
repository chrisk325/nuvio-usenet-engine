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

// The path an app takes, with a release the narrow read applies to: playback
// reaches a lost article, the read answers "repairing", the repair runs
// without a census, and the session then reads the movie whole.
func TestServerNarrowRepair(t *testing.T) {
	const part, slice = 10_000, 200_000
	seed := uint64(5)
	movie := xorshiftBytes(&seed, 4_000_000)
	exps := []uint32{0, 1, 2, 3, 4, 5, 6, 7}
	index, volume := makePar2([]par2TestFile{{"Movie.2025.mkv", movie}}, slice, exps)
	xml, articles := fixture([]inputFile{
		{"Movie.2025.mkv", movie, evenSizes(len(movie), part)},
		{"Movie.2025.par2", index, evenSizes(len(index), part)},
		{"Movie.2025.vol00+08.par2", volume, evenSizes(len(volume), part)},
	})
	missing := map[string]struct{}{"f0-s13@test": {}}
	delete(articles, "f0-s13@test")
	provider, err := nntpserver.New(nntpserver.Config{Articles: articles, Missing: missing})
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
	var opened struct{ Path, Repair string }
	json.NewDecoder(resp.Body).Decode(&opened)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || opened.Repair == "" {
		t.Fatalf("open = %d, repair %q", resp.StatusCode, opened.Repair)
	}
	f.path, f.repair = opened.Path, opened.Repair
	// The session's read-ahead can reach the lost article first, and the
	// repair it starts can be done before this read: then the read is served.
	resp, _ = f.get("bytes=" + itoa(13*part+7) + "-")
	repairing := resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("X-Usenet-Failure") == "repairing"
	if !repairing && resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("read in the lost article = %d %q", resp.StatusCode, resp.Header.Get("X-Usenet-Failure"))
	}
	deadline := time.Now().Add(20 * time.Second)
	var st repairState
	for {
		r := f.control(http.MethodGet, "/repairs/"+f.repair, nil)
		st = repairState{}
		json.NewDecoder(r.Body).Decode(&st)
		r.Body.Close()
		if st.Finished {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("repair stuck: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !st.OK || st.Result == nil || st.Result.Articles != 1 {
		t.Fatalf("repair = %+v", st)
	}
	t.Logf("repair read %d bytes of a %d-byte release", st.Result.Read, len(movie))
	resp, got := f.get("")
	if resp.StatusCode != http.StatusOK || string(got) != string(movie) {
		t.Fatalf("movie after the repair = %d, %d bytes", resp.StatusCode, len(got))
	}
}
