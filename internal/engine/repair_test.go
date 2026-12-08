package engine

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NuvioMedia/nuvio-usenet-engine/internal/testsupport/nntpserver"
	"github.com/javi11/nntppool/v4"
)

// clientFetcher reads a repair's articles straight from one pool.
type clientFetcher struct{ c *nntppool.Client }

func (f clientFetcher) bodyBackground(ctx context.Context, id string) (*nntppool.ArticleBody, error) {
	return f.c.BodyBackground(ctx, id)
}
func (f clientFetcher) statBackground(ctx context.Context, id string) error {
	_, err := f.c.StatBackground(ctx, id)
	return err
}

func par2Packet(setID [16]byte, kind []byte, body []byte) []byte {
	p := make([]byte, 64+len(body))
	copy(p, par2Magic)
	binary.LittleEndian.PutUint64(p[8:], uint64(len(p)))
	copy(p[32:], setID[:])
	copy(p[48:], kind)
	copy(p[64:], body)
	sum := md5.Sum(p[32:])
	copy(p[16:], sum[:])
	return p
}

type par2TestFile struct {
	name string
	data []byte
}

// makePar2 builds a PAR2 index and one recovery volume of blocks for files,
// the way par2cmdline lays them out.
func makePar2(files []par2TestFile, slice int, exponents []uint32) (index, volume []byte) {
	var setID [16]byte
	copy(setID[:], "test-recovery-01")
	var ids [][16]byte
	var slices [][]byte
	var descs, sums [][]byte
	for i, f := range files {
		var id [16]byte
		copy(id[:], fmt.Sprintf("file-id-%07d", i))
		ids = append(ids, id)
		whole := md5.Sum(f.data)
		head := md5.Sum(f.data[:min(len(f.data), 16<<10)])
		name := []byte(f.name)
		for len(name)%4 != 0 {
			name = append(name, 0)
		}
		d := append(append(append(append(id[:0:0], id[:]...), whole[:]...), head[:]...), make([]byte, 8)...)
		binary.LittleEndian.PutUint64(d[48:], uint64(len(f.data)))
		descs = append(descs, append(d, name...))
		ifsc := append([]byte(nil), id[:]...)
		for off := 0; off < len(f.data); off += slice {
			s := make([]byte, slice)
			copy(s, f.data[off:min(off+slice, len(f.data))])
			slices = append(slices, s)
			sum := md5.Sum(s)
			ifsc = append(ifsc, sum[:]...)
			ifsc = binary.LittleEndian.AppendUint32(ifsc, crc32.ChecksumIEEE(s))
		}
		sums = append(sums, ifsc)
	}
	main := binary.LittleEndian.AppendUint64(nil, uint64(slice))
	main = binary.LittleEndian.AppendUint32(main, uint32(len(ids)))
	for _, id := range ids {
		main = append(main, id[:]...)
	}
	var meta []byte
	meta = append(meta, par2Packet(setID, par2MainType, main)...)
	for i := range files {
		meta = append(meta, par2Packet(setID, par2FileDescType, descs[i])...)
		meta = append(meta, par2Packet(setID, par2IFSCType, sums[i])...)
	}
	index = meta
	for _, e := range exponents {
		body := binary.LittleEndian.AppendUint32(nil, e)
		volume = append(volume, par2Packet(setID, par2RecoveryType, append(body, par2Block(slices, e)...))...)
	}
	volume = append(volume, meta...)
	return index, volume
}

type repairFixture struct {
	files    []*File
	store    *Store
	client   *nntppool.Client
	articles map[string][]byte
	movie    []byte
	sample   []byte
}

func newRepairFixture(t *testing.T, lose []string, blocks int) *repairFixture {
	t.Helper()
	movie := payload(1_000_003)
	seed := uint64(7)
	sample := xorshiftBytes(&seed, 70_001)
	const slice = 40_000
	exps := make([]uint32, blocks)
	for i := range exps {
		exps[i] = uint32(i)
	}
	index, volume := makePar2([]par2TestFile{{"Movie.2025.mkv", movie}, {"Movie.2025.sample.mkv", sample}}, slice, exps)
	xml, articles := fixture([]inputFile{
		{"Movie.2025.mkv", movie, []int{100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_003}},
		{"Movie.2025.sample.mkv", sample, []int{35_000, 35_001}},
		{"Movie.2025.par2", index, nil},
		{fmt.Sprintf("Movie.2025.vol00+%02d.par2", blocks), volume, []int{90_000, len(volume) - 90_000}},
	})
	kept := map[string][]byte{}
	for id, a := range articles {
		kept[id] = a
	}
	missing := map[string]struct{}{}
	for _, id := range lose {
		delete(kept, id)
		missing[id] = struct{}{}
	}
	s, err := nntpserver.New(nntpserver.Config{Articles: kept, Missing: missing})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := nntppool.NewClient(context.Background(), []nntppool.Provider{{Host: s.Addr(), Connections: 4, Inflight: 4, StreamInflight: 4, SkipPing: true}}, nntppool.WithStatProbe(false))
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(context.Background(), pool, 32<<20)
	t.Cleanup(func() { store.Close(); pool.Close(); s.Close() })
	files, err := ParseNZB(strings.NewReader(xml), store)
	if err != nil {
		t.Fatal(err)
	}
	return &repairFixture{files: files, store: store, client: pool, articles: articles, movie: movie, sample: sample}
}

func (fx *repairFixture) repair(t *testing.T, known map[string]bool, room int64) (*repairResult, map[string]repairedArticle, error) {
	t.Helper()
	rel, err := snapshotRelease(fx.files, known)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	job := &repairJob{ctx: ctx, fetch: clientFetcher{fx.client}, rel: rel, window: repairWindow}
	if err := job.check(); err != nil {
		t.Fatal(err)
	}
	kept := map[string]repairedArticle{}
	result, err := job.run(room, t.TempDir(), "test", func(a repairedArticle) error { kept[a.id] = a; return nil })
	return result, kept, err
}

// part is the decoded bytes of article id of the fixture.
func (fx *repairFixture) part(file, seg int) []byte {
	sizes := map[int][]int{0: {100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_003}, 1: {35_000, 35_001}}[file]
	data := map[int][]byte{0: fx.movie, 1: fx.sample}[file]
	off := 0
	for _, n := range sizes[:seg] {
		off += n
	}
	return data[off : off+sizes[seg]]
}

func TestRepairRebuildsLostArticles(t *testing.T) {
	for _, tc := range []struct {
		name string
		room int64
	}{{"one pass", 64 << 20}, {"windowed passes", 160 << 10}} {
		t.Run(tc.name, func(t *testing.T) {
			lose := []string{"f0-s3@test", "f0-s9@test", "f1-s1@test"}
			fx := newRepairFixture(t, lose, 12)
			// Playback found one; the check finds the rest.
			result, kept, err := fx.repair(t, map[string]bool{"f0-s3@test": true}, tc.room)
			if err != nil {
				t.Fatal(err)
			}
			if result.Articles != 3 || len(kept) != 3 {
				t.Fatalf("rebuilt %d articles (%v), want 3", result.Articles, result.rebuilt)
			}
			for id, want := range map[string][]byte{"f0-s3@test": fx.part(0, 3), "f0-s9@test": fx.part(0, 9), "f1-s1@test": fx.part(1, 1)} {
				a, ok := kept[id]
				if !ok || !bytes.Equal(a.data, want) {
					t.Fatalf("%s not rebuilt", id)
				}
				if a.crc != crc32.ChecksumIEEE(want) || a.meta.PartSize != int64(len(want)) {
					t.Fatalf("%s: wrong metadata %+v", id, a.meta)
				}
			}
		})
	}
}

func TestRepairRefusesTooMuchDamage(t *testing.T) {
	fx := newRepairFixture(t, []string{"f0-s1@test", "f0-s2@test", "f0-s3@test", "f0-s4@test"}, 4)
	_, _, err := fx.repair(t, nil, 64<<20)
	var damage repairDamageError
	if !errors.As(err, &damage) {
		t.Fatalf("err = %v, want too much damage", err)
	}
}

func TestRepairNeedsMemoryForItsRows(t *testing.T) {
	fx := newRepairFixture(t, []string{"f0-s3@test"}, 12)
	_, _, err := fx.repair(t, nil, 1<<10)
	var memory repairMemoryError
	if !errors.As(err, &memory) {
		t.Fatalf("err = %v, want a memory error", err)
	}
}

// A session reads rebuilt articles as if a provider had them, through the
// kept store, and plays the file whole.
func TestRepairedArticlesPlay(t *testing.T) {
	lose := []string{"f0-s3@test", "f0-s9@test"}
	fx := newRepairFixture(t, lose, 12)
	_, kept, err := fx.repair(t, nil, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	local := openRepairedStore(t.TempDir(), repairedStoreLimit)
	for _, a := range kept {
		if err := local.put(a); err != nil {
			t.Fatal(err)
		}
	}
	// Reopened, as after a restart.
	local = openRepairedStore(local.dir, repairedStoreLimit)
	store := NewStore(context.Background(), repairedClient{bodyClient: fx.client, local: local}, 32<<20)
	defer store.Close()
	for _, f := range fx.files {
		f.store = store
	}
	r := fx.files[0].Reader(context.Background(), 4)
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, fx.movie) {
		t.Fatal("repaired movie differs")
	}
}

func TestRepairManagerQueuesOnce(t *testing.T) {
	m := newRepairManager(context.Background(), &providerPools{}, t.TempDir())
	if !m.wants("a") {
		t.Fatal("a fresh release is not repairable")
	}
	m.mu.Lock()
	m.states["a"] = &repairState{Finished: true, OK: false}
	m.states["b"] = &repairState{Finished: true, OK: true}
	m.states["c"] = &repairState{Queued: true}
	m.mu.Unlock()
	if m.wants("a") || m.wants("c") || !m.wants("b") {
		t.Fatal("a failed or running repair is queued again, or a finished one is not")
	}
}

// Playback that finds articles missing everywhere queues a repair; once it
// finishes, the same session reads the release whole.
func TestServerRepairsWhatPlaybackFindsMissing(t *testing.T) {
	movie := payload(1_000_003)
	seed := uint64(7)
	sample := xorshiftBytes(&seed, 70_001)
	index, volume := makePar2([]par2TestFile{{"Movie.2025.mkv", movie}, {"Movie.2025.sample.mkv", sample}}, 40_000, []uint32{0, 1, 2, 3, 4, 5, 6, 7})
	xml, articles := fixture([]inputFile{
		{"Movie.2025.mkv", movie, []int{100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_000, 100_003}},
		{"Movie.2025.sample.mkv", sample, nil},
		{"Movie.2025.par2", index, nil},
		{"Movie.2025.vol00+08.par2", volume, nil},
	})
	missing := map[string]struct{}{"f0-s5@test": {}}
	for id := range missing {
		delete(articles, id)
	}
	provider, err := nntpserver.New(nntpserver.Config{Articles: articles, Missing: missing})
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	nzb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, xml) }))
	defer nzb.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app := NewServer(ctx, "secret", nil, nzb.Client())
	app.SetNZBCacheDir(filepath.Join(t.TempDir(), "usenet-nzb"))
	defer app.Close()
	srv := httptest.NewServer(app)
	defer srv.Close()
	control := func(method, path string, body []byte) *http.Response {
		r, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer secret")
		resp, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	b, _ := json.Marshal(OpenRequest{NZBURL: nzb.URL, Servers: []string{"nntp://" + provider.Addr() + "/4"},
		Selection: Selection{FileMustInclude: "Movie.2025.mkv"}, Config: Config{AllowPrivateNetwork: true, Par2Repair: true}})
	resp := control(http.MethodPost, "/sessions", b)
	var opened struct{ Path string }
	json.NewDecoder(resp.Body).Decode(&opened)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("open = %d", resp.StatusCode)
	}
	play := func() ([]byte, error) {
		resp, err := srv.Client().Get(srv.URL + opened.Path)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}
	if got, _ := play(); bytes.Equal(got, movie) {
		t.Fatal("the damaged release played whole before its repair")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp := control(http.MethodGet, "/repairs", nil)
		var listed struct{ Repairs map[string]repairState }
		json.NewDecoder(resp.Body).Decode(&listed)
		resp.Body.Close()
		done := false
		for _, st := range listed.Repairs {
			if st.Finished {
				if !st.OK || st.Result == nil || st.Result.Articles != 1 {
					t.Fatalf("repair = %+v", st)
				}
				done = true
			}
		}
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no repair finished: %+v", listed.Repairs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, err := play()
	if err != nil || !bytes.Equal(got, movie) {
		t.Fatalf("repaired release read %d bytes (%v), want the movie whole", len(got), err)
	}
}
