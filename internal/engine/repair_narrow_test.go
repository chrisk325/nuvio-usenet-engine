package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/NuvioMedia/nuvio-usenet-engine/internal/testsupport/nntpserver"
	"github.com/javi11/nntppool/v4"
)

// narrowFixture is a release cut into even articles much narrower than its
// PAR2 slices, as large posts are.
type narrowFixture struct {
	files []*File
	pool  *nntppool.Client
	data  [][]byte
	sizes [][]int
	total int64
}

func evenSizes(length, part int) []int {
	var out []int
	for left := length; left > 0; left -= part {
		out = append(out, min(left, part))
	}
	return out
}

// narrowVolumeHook changes the recovery volume's bytes before it is posted.
type narrowVolumeHook func(volume []byte, slice int)

func newNarrowFixture(t *testing.T, sizes [][]int, slice int, blocks int, lose []string, corrupt ...string) *narrowFixture {
	return newNarrowFixtureHooked(t, sizes, slice, blocks, lose, nil, corrupt...)
}

func newNarrowFixtureHooked(t *testing.T, sizes [][]int, slice int, blocks int, lose []string, hook narrowVolumeHook, corrupt ...string) *narrowFixture {
	t.Helper()
	seed := uint64(11)
	var inputs []inputFile
	var par2Files []par2TestFile
	fx := &narrowFixture{sizes: sizes}
	for i, s := range sizes {
		n := 0
		for _, x := range s {
			n += x
		}
		data := xorshiftBytes(&seed, n)
		name := fmt.Sprintf("Show.S01E0%d.mkv", i+1)
		inputs = append(inputs, inputFile{name, data, s})
		par2Files = append(par2Files, par2TestFile{name, data})
		fx.data = append(fx.data, data)
		fx.total += int64(n)
	}
	exps := make([]uint32, blocks)
	for i := range exps {
		exps[i] = uint32(i)
	}
	index, volume := makePar2(par2Files, slice, exps)
	if hook != nil {
		hook(volume, slice)
	}
	// The PAR2 files are posted in the same articles as the rest.
	part := sizes[0][0]
	inputs = append(inputs,
		inputFile{"Show.S01.par2", index, evenSizes(len(index), part)},
		inputFile{fmt.Sprintf("Show.S01.vol00+%02d.par2", blocks), volume, evenSizes(len(volume), part)},
	)
	xml, articles := fixture(inputs)
	missing := map[string]struct{}{}
	for _, id := range lose {
		delete(articles, id)
		missing[id] = struct{}{}
	}
	// Corrupt articles are there to check, but fail their CRC when read.
	for _, id := range corrupt {
		a := append([]byte(nil), articles[id]...)
		lines := bytes.Split(a, []byte("\r\n"))
		line := lines[len(lines)/2]
		for i, c := range line {
			if c != '=' && c != '.' && (i == 0 || line[i-1] != '=') {
				line[i] ^= 0x01
				if line[i] == '=' || line[i] == '\r' || line[i] == '\n' || line[i] == 0 {
					line[i] ^= 0x03
				}
				break
			}
		}
		articles[id] = bytes.Join(lines, []byte("\r\n"))
	}
	s, err := nntpserver.New(nntpserver.Config{Articles: articles, Missing: missing})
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
	fx.files, fx.pool = files, pool
	return fx
}

func (fx *narrowFixture) part(file, seg int) []byte {
	off := 0
	for _, n := range fx.sizes[file][:seg] {
		off += n
	}
	return fx.data[file][off : off+fx.sizes[file][seg]]
}

// play reads the first file's opening, as playback does before a repair.
func (fx *narrowFixture) play(t *testing.T) {
	t.Helper()
	r := fx.files[0].Reader(context.Background(), 4)
	defer r.Close()
	if _, err := io.ReadFull(r, make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
}

func (fx *narrowFixture) repair(t *testing.T, room int64) (*repairResult, map[string]repairedArticle, error) {
	t.Helper()
	return fx.repairKnowing(t, room, nil, true)
}

// repairKnowing repairs with known as the articles playback found missing,
// running the census first when census is set, as the tests of the narrow
// read's planning do; the engine leaves it to run.
func (fx *narrowFixture) repairKnowing(t *testing.T, room int64, known map[string]bool, census bool) (*repairResult, map[string]repairedArticle, error) {
	t.Helper()
	rel, err := snapshotRelease(fx.files, known)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	job := &repairJob{ctx: ctx, fetch: clientFetcher{fx.pool}, rel: rel, window: repairWindow}
	if census {
		if err := job.check(); err != nil {
			t.Fatal(err)
		}
	}
	kept := map[string]repairedArticle{}
	result, err := job.run(room, t.TempDir(), "test", func(a repairedArticle) error { kept[a.id] = a; return nil })
	return result, kept, err
}

func (fx *narrowFixture) checkRebuilt(t *testing.T, kept map[string]repairedArticle, lost map[string][2]int) {
	t.Helper()
	if len(kept) != len(lost) {
		t.Fatalf("rebuilt %d articles, want %d", len(kept), len(lost))
	}
	for id, at := range lost {
		want := fx.part(at[0], at[1])
		a, ok := kept[id]
		if !ok || !bytes.Equal(a.data, want) {
			t.Fatalf("%s not rebuilt", id)
		}
		off := int64(0)
		for _, n := range fx.sizes[at[0]][:at[1]] {
			off += int64(n)
		}
		if a.crc != crc32.ChecksumIEEE(want) || a.meta.PartBegin != off || a.meta.PartSize != int64(len(want)) ||
			a.meta.Part != int64(at[1]+1) || a.meta.FileSize != int64(len(fx.data[at[0]])) {
			t.Fatalf("%s: wrong metadata %+v", id, a.meta)
		}
	}
}

// Slices ten articles wide: only the lost articles' places in the slices are
// read, with the rest of the lost slices, not the whole release.
func TestRepairReadsOnlyTheLostPlaces(t *testing.T) {
	for _, tc := range []struct {
		name   string
		played bool
		room   int64
		// most is the most of the release read, in halves.
		most int64
	}{{"after playback", true, 64 << 20, 1}, {"nothing read yet", false, 64 << 20, 1}, {"windows cut for memory", true, 40 << 10, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			const part, slice = 10_000, 200_000
			sizes := [][]int{evenSizes(6_000_017, part), evenSizes(2_000_003, part)}
			// One article inside a slice, another at a different place in its
			// slice, one at the end of a file, which ends mid-slice.
			lose := map[string][2]int{"f0-s13@test": {0, 13}, "f0-s45@test": {0, 45}, "f1-s200@test": {1, 200}}
			var ids []string
			for id := range lose {
				ids = append(ids, id)
			}
			fx := newNarrowFixture(t, sizes, slice, 6, ids)
			if tc.played {
				fx.play(t)
			}
			result, kept, err := fx.repair(t, tc.room)
			if err != nil {
				t.Fatal(err)
			}
			fx.checkRebuilt(t, kept, lose)
			// Everything would be total plus the recovery read; the narrow read
			// takes a few articles of each slice, the lost slices whole and
			// the recovery blocks it uses.
			t.Logf("read %d bytes of a %d-byte release", result.Read, fx.total)
			if result.Read >= fx.total*tc.most/2 {
				t.Fatalf("read %d bytes of a %d-byte release", result.Read, fx.total)
			}
		})
	}
}

// Articles that straddle slice edges: a lost one spans two slices.
func TestRepairNarrowLossAcrossSlices(t *testing.T) {
	const part, slice = 12_000, 400_000
	sizes := [][]int{evenSizes(8_000_000, part)}
	// s33 is bytes 396000-408000: in slices 0 and 1; s34 follows it.
	lose := map[string][2]int{"f0-s33@test": {0, 33}, "f0-s34@test": {0, 34}}
	fx := newNarrowFixture(t, sizes, slice, 6, []string{"f0-s33@test", "f0-s34@test"})
	fx.play(t)
	result, kept, err := fx.repair(t, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, lose)
	if result.Read >= fx.total/2 {
		t.Fatalf("read %d bytes of a %d-byte release", result.Read, fx.total)
	}
}

// A release not cut evenly: the guess fails on the first article that
// disagrees and the repair reads every byte, rebuilding the same.
func TestRepairUnevenReleaseReadsEverything(t *testing.T) {
	const slice = 100_000
	sizes := evenSizes(1_000_000, 10_000)
	// Two articles trade bytes: the file's size still fits an even cut.
	sizes[20], sizes[21] = 9_000, 11_000
	fx := newNarrowFixture(t, [][]int{sizes}, slice, 6, []string{"f0-s50@test"})
	fx.play(t)
	result, kept, err := fx.repair(t, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, map[string][2]int{"f0-s50@test": {0, 50}})
	if result.Read < fx.total-10_000 {
		t.Fatalf("read %d bytes of a %d-byte release; an uneven one is read whole", result.Read, fx.total)
	}
}

// Rebuilt articles from a narrow read play back whole.
func TestRepairNarrowArticlesPlay(t *testing.T) {
	const part, slice = 10_000, 100_000
	sizes := [][]int{evenSizes(1_234_567, part)}
	fx := newNarrowFixture(t, sizes, slice, 6, []string{"f0-s31@test", "f0-s123@test"})
	fx.play(t)
	_, kept, err := fx.repair(t, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	local := openRepairedStore(t.TempDir(), repairedStoreLimit)
	for _, a := range kept {
		if err := local.put(a); err != nil {
			t.Fatal(err)
		}
	}
	store := NewStore(context.Background(), repairedClient{bodyClient: fx.pool, local: local}, 32<<20)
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
	if !bytes.Equal(got, fx.data[0]) {
		t.Fatal("repaired file differs")
	}
}

func TestNarrowWindows(t *testing.T) {
	set := &par2Set{slice: 100_000}
	lost := &repairLost{}
	lost.add(0, 13, 130_000, 140_000, 0, set.slice)
	lost.add(0, 45, 450_000, 460_000, 0, set.slice)
	got := narrowWindows(set, lost, 10_000, 4, 64<<20)
	// 30000-40000 and 50000-60000, joined: they are less than an article apart.
	if len(got) != 1 || got[0] != [2]int64{30_000, 60_000} {
		t.Fatalf("windows = %v", got)
	}
	// Odd edges widen to whole words.
	odd := &repairLost{}
	odd.add(0, 0, 1_001, 2_001, 0, set.slice)
	if got := narrowWindows(set, odd, 1_000, 4, 64<<20); len(got) != 1 || got[0] != [2]int64{1_000, 2_002} {
		t.Fatalf("windows = %v", got)
	}
	// A loss as wide as a slice reads everything: no narrow read.
	wide := &repairLost{}
	wide.add(0, 1, 0, 100_000, 0, set.slice)
	if w := narrowWindows(set, wide, 100_000, 4, 64<<20); w != nil {
		t.Fatalf("windows = %v, want none", w)
	}
	// Cut for memory, every piece whole GF blocks.
	cut := narrowWindows(set, lost, 1_000, 4, 4*1280)
	if len(cut) < 2 || cut[0][0] != 30_000 || cut[len(cut)-1][1] != 60_000 {
		t.Fatalf("cut windows = %v", cut)
	}
	covered := int64(0)
	for i, w := range cut {
		covered += w[1] - w[0]
		if w[0]%narrowWord != 0 || w[1]-w[0] > 1280 || w[0] >= w[1] || (i > 0 && cut[i-1][1] > w[0]) {
			t.Fatalf("cut windows = %v", cut)
		}
	}
	if covered != 20_000 {
		t.Fatalf("cut windows cover %d bytes, want 20000: %v", covered, cut)
	}
}

// Articles the check finds present but that fail their CRC when read: one in
// another slice's window, found by a pass, one in a lost slice, found while
// the rest of it is read. Each adds its place to the narrow read, which runs
// again and rebuilds all of them.
func TestRepairNarrowFindsMoreLostOnTheWay(t *testing.T) {
	const part, slice = 10_000, 200_000
	sizes := [][]int{evenSizes(6_000_000, part)}
	lose := map[string][2]int{"f0-s13@test": {0, 13}, "f0-s33@test": {0, 33}, "f0-s5@test": {0, 5}}
	fx := newNarrowFixture(t, sizes, slice, 8, []string{"f0-s13@test"}, "f0-s33@test", "f0-s5@test")
	fx.play(t)
	result, kept, err := fx.repair(t, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, lose)
	if result.Read >= fx.total {
		t.Fatalf("read %d bytes of a %d-byte release", result.Read, fx.total)
	}
	t.Logf("read %d bytes of a %d-byte release", result.Read, fx.total)
}

// wholeSlicesOff makes the narrow read rely on its spare rows, however small
// the lost slices, for the test.
func wholeSlicesOff(t *testing.T) {
	old := narrowWholeSlices
	narrowWholeSlices = 0
	t.Cleanup(func() { narrowWholeSlices = old })
}

// With spare rows checking each pass, the lost slices aren't read whole: the
// repair reads the lost places, a few articles about each, and the recovery
// blocks' windows.
func TestRepairNarrowChecksWithSpareRows(t *testing.T) {
	wholeSlicesOff(t)
	const part, slice = 10_000, 200_000
	sizes := [][]int{evenSizes(6_000_017, part), evenSizes(2_000_003, part)}
	lose := map[string][2]int{"f0-s13@test": {0, 13}, "f0-s45@test": {0, 45}, "f1-s200@test": {1, 200}}
	fx := newNarrowFixture(t, sizes, slice, 6, []string{"f0-s13@test", "f0-s45@test", "f1-s200@test"})
	fx.play(t)
	result, kept, err := fx.repair(t, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, lose)
	t.Logf("read %d bytes of a %d-byte release", result.Read, fx.total)
	// Three windows: a few articles of each of 41 slices each, no slice whole.
	if result.Read >= fx.total/4 {
		t.Fatalf("read %d bytes of a %d-byte release", result.Read, fx.total)
	}
}

// A recovery block wrong where the window reads it: its packet's MD5 can't be
// checked from a window, but the spare rows disagree, and the repair reads
// everything instead, where the bad packet fails its MD5 and is passed over.
func TestRepairNarrowCatchesABadRecoveryBlock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		whole bool
	}{{"spare rows", false}, {"whole slices", true}} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.whole {
				wholeSlicesOff(t)
			}
			const part, slice = 10_000, 200_000
			sizes := [][]int{evenSizes(4_000_000, part)}
			// The lost article is 130000-140000 of its slice; the first
			// block's bytes there are changed.
			hook := func(volume []byte, slice int) {
				volume[64+4+135_000] ^= 0x5a
			}
			fx := newNarrowFixtureHooked(t, sizes, slice, 8, []string{"f0-s13@test"}, hook)
			fx.play(t)
			result, kept, err := fx.repair(t, 64<<20)
			if err != nil {
				t.Fatal(err)
			}
			fx.checkRebuilt(t, kept, map[string][2]int{"f0-s13@test": {0, 13}})
			if result.Read < fx.total {
				t.Fatalf("read %d bytes of a %d-byte release; a repair that doesn't check is read whole", result.Read, fx.total)
			}
		})
	}
}

// The engine leaves the census to run: a narrow read rebuilds what playback
// found missing without checking every article first. A lost article it
// never reads past is left for a repair of its own.
func TestRepairNarrowNeedsNoCensus(t *testing.T) {
	wholeSlicesOff(t)
	const part, slice = 10_000, 200_000
	sizes := [][]int{evenSizes(6_000_000, part)}
	fx := newNarrowFixture(t, sizes, slice, 6, []string{"f0-s13@test", "f0-s290@test"})
	fx.play(t)
	result, kept, err := fx.repairKnowing(t, 64<<20, map[string]bool{"f0-s13@test": true}, false)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, map[string][2]int{"f0-s13@test": {0, 13}})
	if result.Read >= fx.total/4 {
		t.Fatalf("read %d bytes of a %d-byte release", result.Read, fx.total)
	}
	t.Logf("read %d bytes of a %d-byte release", result.Read, fx.total)
}

// Without the census, a repair that falls back to reading everything runs it
// first, so it plans from all the release has lost, as before.
func TestRepairFallbackRunsTheCensus(t *testing.T) {
	const slice = 100_000
	sizes := evenSizes(1_000_000, 10_000)
	sizes[20], sizes[21] = 9_000, 11_000
	fx := newNarrowFixture(t, [][]int{sizes}, slice, 6, []string{"f0-s50@test", "f0-s80@test"})
	fx.play(t)
	_, kept, err := fx.repairKnowing(t, 64<<20, map[string]bool{"f0-s50@test": true}, false)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, map[string][2]int{"f0-s50@test": {0, 50}, "f0-s80@test": {0, 80}})
}

// Holes known only outside the set's files: the census looks for some inside.
func TestRepairWithoutCoveredHolesRunsTheCensus(t *testing.T) {
	const part, slice = 10_000, 200_000
	sizes := [][]int{evenSizes(2_000_000, part)}
	fx := newNarrowFixture(t, sizes, slice, 6, []string{"f0-s13@test", "f2-s1@test"})
	fx.play(t)
	_, kept, err := fx.repairKnowing(t, 64<<20, map[string]bool{"f2-s1@test": true}, false)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, map[string][2]int{"f0-s13@test": {0, 13}})
}

func TestRepairHopChecksTheCut(t *testing.T) {
	const part, slice = 10_000, 200_000
	sizes := [][]int{evenSizes(1_000_000, part)}
	fx := newNarrowFixture(t, sizes, slice, 6, nil)
	rel, err := snapshotRelease(fx.files, nil)
	if err != nil {
		t.Fatal(err)
	}
	job := &repairJob{ctx: context.Background(), fetch: clientFetcher{fx.pool}, rel: rel, window: repairWindow}
	hop, err := job.newHop(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range [][2]int64{{0, 1}, {9_999, 2}, {123_456, 30_000}, {999_990, 10}} {
		b, err := hop.readAt(at[0], at[1])
		if err != nil || !bytes.Equal(b, fx.data[0][at[0]:at[0]+at[1]]) {
			t.Fatalf("readAt(%d, %d) = %v", at[0], at[1], err)
		}
	}
	if _, err := hop.readAt(999_990, 11); !errors.Is(err, errRepairLayout) {
		t.Fatalf("read past the end: %v", err)
	}
	// A cut that isn't even is refused on the first article out of place.
	uneven := evenSizes(1_000_000, part)
	uneven[3], uneven[4] = 9_000, 11_000
	fx = newNarrowFixture(t, [][]int{uneven}, slice, 6, nil)
	rel, _ = snapshotRelease(fx.files, nil)
	job = &repairJob{ctx: context.Background(), fetch: clientFetcher{fx.pool}, rel: rel, window: repairWindow}
	if hop, err = job.newHop(0); err != nil {
		t.Fatal(err)
	}
	if _, err := hop.readAt(45_000, 10); !errors.Is(err, errRepairLayout) {
		t.Fatalf("uneven cut: %v", err)
	}
}

// Playback often finds a file's first article lost: the narrow read learns the
// articles' length from the next one, with nothing of the release read before.
func TestRepairNarrowFirstArticleLost(t *testing.T) {
	wholeSlicesOff(t)
	const part, slice = 10_000, 200_000
	sizes := [][]int{evenSizes(6_000_000, part)}
	fx := newNarrowFixture(t, sizes, slice, 6, []string{"f0-s0@test"})
	result, kept, err := fx.repairKnowing(t, 64<<20, map[string]bool{"f0-s0@test": true}, false)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, map[string][2]int{"f0-s0@test": {0, 0}})
	if result.Read >= fx.total/4 {
		t.Fatalf("read %d bytes of a %d-byte release", result.Read, fx.total)
	}
	t.Logf("read %d bytes of a %d-byte release", result.Read, fx.total)
}

// A release read whole whose file lost its first articles: they are placed
// from the first article read after them.
func TestRepairReadsEverythingFirstArticlesLost(t *testing.T) {
	const slice = 100_000
	sizes := evenSizes(1_000_000, 10_000)
	sizes[20], sizes[21] = 9_000, 11_000
	lose := map[string][2]int{"f0-s0@test": {0, 0}, "f0-s1@test": {0, 1}}
	fx := newNarrowFixture(t, [][]int{sizes}, slice, 6, []string{"f0-s0@test", "f0-s1@test"})
	_, kept, err := fx.repairKnowing(t, 64<<20, map[string]bool{"f0-s0@test": true}, false)
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, lose)
}

// repairJobKnowing runs a repair as repairKnowing does, handing back its job.
func (fx *narrowFixture) repairJobKnowing(t *testing.T, known map[string]bool) (*repairJob, map[string]repairedArticle, error) {
	t.Helper()
	rel, err := snapshotRelease(fx.files, known)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	job := &repairJob{ctx: ctx, fetch: clientFetcher{fx.pool}, rel: rel, window: repairWindow}
	kept := map[string]repairedArticle{}
	_, err = job.run(64<<20, t.TempDir(), "test", func(a repairedArticle) error { kept[a.id] = a; return nil })
	return job, kept, err
}

// every is the ids of a posted file's articles, f-s0 to f-s(n-1), in the fixture's naming.
func every(file, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("f%d-s%d@test", file, i)
	}
	return out
}

// A release taken down whole lost its PAR2 files too: the repair says so in
// a moment, reading one article of each, instead of asking for all of them.
func TestRepairPar2GoneFailsFast(t *testing.T) {
	const part, slice = 10_000, 200_000
	lose := append([]string{"f0-s13@test"}, append(every(1, 200), every(2, 2000)...)...)
	fx := newNarrowFixture(t, [][]int{evenSizes(6_000_000, part)}, slice, 6, lose)
	job, kept, err := fx.repairJobKnowing(t, map[string]bool{"f0-s13@test": true})
	if !errors.Is(err, errRepairPar2Gone) || len(kept) != 0 {
		t.Fatalf("repair = %v, %d kept; want %v", err, len(kept), errRepairPar2Gone)
	}
	// Each of the two PAR2 files' first and last articles.
	if n := job.missing.Load() + job.fetched.Load(); n > 4 {
		t.Fatalf("read %d articles to find the PAR2 files gone", n)
	}
}

// A release whose index file is gone still has its set in each volume: the
// index read gives the gone file up after a few articles and reads a volume.
func TestRepairIndexFileGone(t *testing.T) {
	const part, slice = 10_000, 200_000
	lose := append([]string{"f0-s13@test"}, every(1, 200)...)
	fx := newNarrowFixture(t, [][]int{evenSizes(6_000_000, part)}, slice, 6, lose)
	job, kept, err := fx.repairJobKnowing(t, map[string]bool{"f0-s13@test": true})
	if err != nil {
		t.Fatal(err)
	}
	fx.checkRebuilt(t, kept, map[string][2]int{"f0-s13@test": {0, 13}})
	if n := job.missing.Load(); n > 1+1+repairIndexProbe {
		t.Fatalf("%d articles found lost; the gone index file should cost at most %d", n, 1+repairIndexProbe)
	}
}
