package engine

import (
	"bytes"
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

type repairWaitFixture struct {
	t       *testing.T
	srv     *httptest.Server
	movie   []byte
	path    string
	repair  string
	article int
}

// newRepairWaitFixture opens a session of a release whose movie lost its sixth
// article, with recovery blocks for it when recovery is set.
func newRepairWaitFixture(t *testing.T, cfg Config, recovery []uint32) *repairWaitFixture {
	t.Helper()
	movie := payload(1_000_003)
	seed := uint64(11)
	sample := xorshiftBytes(&seed, 70_001)
	index, volume := makePar2([]par2TestFile{{"Movie.2025.mkv", movie}, {"Movie.2025.sample.mkv", sample}}, 40_000, recovery)
	files := []inputFile{
		{"Movie.2025.mkv", movie, []int{100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_003}},
		{"Movie.2025.sample.mkv", sample, nil},
		{"Movie.2025.par2", index, nil},
	}
	if len(recovery) > 0 {
		files = append(files, inputFile{"Movie.2025.vol00+08.par2", volume, nil})
	}
	xml, articles := fixture(files)
	missing := map[string]struct{}{"f0-s5@test": {}}
	delete(articles, "f0-s5@test")
	// A slow link, so the repair (which downloads the whole release) is still
	// running when the test's first read reaches the lost article.
	provider, err := nntpserver.New(nntpserver.Config{Articles: articles, Missing: missing, AggregateBandwidth: 3 << 20})
	if err != nil {
		t.Fatal(err)
	}
	nzb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, xml) }))
	ctx, cancel := context.WithCancel(context.Background())
	app := NewServer(ctx, "secret", nil, nzb.Client())
	app.SetNZBCacheDir(filepath.Join(t.TempDir(), "usenet-nzb"))
	srv := httptest.NewServer(app)
	t.Cleanup(func() { srv.Close(); app.Close(); cancel(); nzb.Close(); provider.Close() })
	f := &repairWaitFixture{t: t, srv: srv, movie: movie, article: 100_000}
	cfg.AllowPrivateNetwork = true
	b, _ := json.Marshal(OpenRequest{NZBURL: nzb.URL, Servers: []string{"nntp://" + provider.Addr() + "/4"},
		Selection: Selection{FileMustInclude: "Movie.2025.mkv"}, Config: cfg})
	resp := f.control(http.MethodPost, "/sessions", b)
	var opened struct{ Path, Repair string }
	json.NewDecoder(resp.Body).Decode(&opened)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("open = %d", resp.StatusCode)
	}
	f.path, f.repair = opened.Path, opened.Repair
	return f
}

func (f *repairWaitFixture) control(method, path string, body []byte) *http.Response {
	r, _ := http.NewRequest(method, f.srv.URL+path, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	resp, err := f.srv.Client().Do(r)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp
}

func (f *repairWaitFixture) get(rangeHeader string) (*http.Response, []byte) {
	r, _ := http.NewRequest(http.MethodGet, f.srv.URL+f.path, nil)
	if rangeHeader != "" {
		r.Header.Set("Range", rangeHeader)
	}
	resp, err := f.srv.Client().Do(r)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// await polls the repair the way an app does, until it finishes.
func (f *repairWaitFixture) await(key string) repairState {
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp := f.control(http.MethodGet, "/repairs/"+key, nil)
		var st repairState
		json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			f.t.Fatalf("repair status = %d", resp.StatusCode)
		}
		if st.Finished {
			return st
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("repair never finished: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A read that reaches articles a repair will rebuild answers "repairing" rather
// than failing the session or filling the hole; once the repair is done the
// same session reads the file whole.
func TestReadsWaitForTheRepairThatRebuildsThem(t *testing.T) {
	f := newRepairWaitFixture(t, Config{Par2Repair: true, Par2RepairWait: true, HoleFilling: true}, []uint32{0, 1, 2, 3, 4, 5, 6, 7})
	if f.repair == "" {
		t.Fatal("the open names no repair key")
	}
	start := 5*f.article + 123
	resp, _ := f.get("bytes=" + itoa(start) + "-")
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("X-Usenet-Failure") != "repairing" {
		t.Fatalf("read in the lost article = %d %q", resp.StatusCode, resp.Header.Get("X-Usenet-Failure"))
	}
	if key := resp.Header.Get("X-Usenet-Repair"); key != f.repair {
		t.Fatalf("repair key %q, opened with %q", key, f.repair)
	}
	if st := f.await(f.repair); !st.OK || st.Result == nil || st.Result.Articles != 1 {
		t.Fatalf("repair = %+v", st)
	}
	resp, got := f.get("")
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, f.movie) {
		t.Fatalf("after the repair: status %d, %d bytes, whole=%v", resp.StatusCode, len(got), bytes.Equal(got, f.movie))
	}
	resp, got = f.get("bytes=" + itoa(start) + "-")
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(got, f.movie[start:]) {
		t.Fatalf("the rebuilt range: status %d", resp.StatusCode)
	}
}

// A repair that can't rebuild the article leaves reads to do what they did
// without waiting: here, fill the hole.
func TestReadsFillWhenTheRepairFails(t *testing.T) {
	f := newRepairWaitFixture(t, Config{Par2Repair: true, Par2RepairWait: true, HoleFilling: true, MaxMissingArticles: 2, MaxConsecutiveMissing: 1}, []uint32{0})
	start := 5*f.article + 10
	key := f.repair
	// The repair can fail before any read reaches the hole; a read during it
	// waits like any other.
	if resp, _ := f.get("bytes=" + itoa(start) + "-"); resp.StatusCode == http.StatusServiceUnavailable {
		key = resp.Header.Get("X-Usenet-Repair")
	}
	if key == "" {
		t.Fatal("no repair was started")
	}
	if st := f.await(key); st.OK {
		t.Fatalf("a repair with one recovery block for three lost slices succeeded: %+v", st)
	}
	resp, got := f.get("bytes=" + itoa(start) + "-")
	if resp.StatusCode != http.StatusPartialContent || len(got) != len(f.movie)-start {
		t.Fatalf("after the failed repair: status %d, %d bytes", resp.StatusCode, len(got))
	}
	if !bytes.Equal(got[6*f.article-start:], f.movie[6*f.article:]) || bytes.Count(got[:f.article-10], []byte{0}) != f.article-10 {
		t.Fatal("the hole was not filled with zeros, or the rest of the file shifted")
	}
}

// Without waiting, nothing changes: the read fails as a missing article.
func TestReadsDoNotWaitUnlessAsked(t *testing.T) {
	f := newRepairWaitFixture(t, Config{Par2Repair: true}, []uint32{0, 1, 2, 3, 4, 5, 6, 7})
	resp, _ := f.get("bytes=" + itoa(5*f.article) + "-")
	if resp.StatusCode != http.StatusGone || resp.Header.Get("X-Usenet-Failure") != "missing-article" {
		t.Fatalf("read = %d %q", resp.StatusCode, resp.Header.Get("X-Usenet-Failure"))
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
