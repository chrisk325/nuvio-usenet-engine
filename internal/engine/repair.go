package engine

// Repairing a release from its PAR2 set: its lost articles rebuilt from every
// other byte of the files the set covers and enough recovery blocks, then kept
// by the engine, where reads find them as if a provider had them. The rows a
// rebuild solves with are planned for the slices known lost and held in
// memory; when they don't fit, each pass covers a window of every slice, and
// the rebuilt windows wait on disk.
//
// Ported from AIOStreams' engine (crates/usenet-engine/src/repair, AGPL-3.0;
// see NOTICE.md). The stages, planning, window sizing, retries and checks are
// the original's.

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/javi11/nntppool/v4"
)

const (
	// repairWindow is how many articles are in flight while a file is read through.
	repairWindow = 32
	// repairSpare is rows beyond the slices known lost, for ones a read finds lost.
	repairSpare = 2
	// repairMinPasses is passes allowed however narrow their windows.
	repairMinPasses = 8
	// repairRetries is how often reads that find more lost than a pass planned for start over.
	repairRetries = 2
	// par2IndexPacket is the longest packet the index is read from: the rest
	// are recovery blocks, passed over.
	par2IndexPacket = 64 << 20
	// repairFetchAttempts bounds retries of an article that failed for a
	// reason other than being lost.
	repairFetchAttempts = 3
)

type RepairStage string

const (
	// RepairChecking checks every data article.
	RepairChecking RepairStage = "checking"
	// RepairRecovery reads the PAR2 index and recovery blocks.
	RepairRecovery RepairStage = "recovery"
	// RepairReading reads every file the set covers.
	RepairReading    RepairStage = "reading"
	RepairRebuilding RepairStage = "rebuilding"
)

type RepairProgress struct {
	Stage RepairStage `json:"stage"`
	Done  int64       `json:"done"`
	Total int64       `json:"total"`
}

type repairResult struct {
	Articles int           `json:"articles"`
	Slices   int           `json:"slices"`
	Read     int64         `json:"read"`
	Took     time.Duration `json:"-"`
	// rebuilt are the message ids of the articles rebuilt.
	rebuilt []string
}

var (
	errRepairNoPar2   = errors.New("the release has no usable PAR2 set")
	errRepairNoStore  = errors.New("the engine has no folder to keep repairs in")
	errRepairMismatch = errors.New("a rebuilt slice failed its checksum")
	errRepairStopped  = errors.New("stopped")
)

type repairUncoveredError struct{ name string }

func (e repairUncoveredError) Error() string {
	return "the PAR2 set doesn't cover the release: " + e.name
}

type repairDamageError struct{ lost, blocks int }

func (e repairDamageError) Error() string {
	return fmt.Sprintf("%d slices lost; the PAR2 set has %d recovery blocks", e.lost, e.blocks)
}

type repairMemoryError struct{ setting int64 }

func (e repairMemoryError) Error() string {
	return fmt.Sprintf("rebuilding this much needs a memory setting of %d MiB or more", (e.setting+(1<<20)-1)>>20)
}

// repairFetcher reads articles for a repair on a lane that never delays a
// stream.
type repairFetcher interface {
	bodyBackground(ctx context.Context, id string) (*nntppool.ArticleBody, error)
	statBackground(ctx context.Context, id string) error
}

type repairRange struct {
	begin, end int64
	ok         bool
}

// repairPosted is a posted file of the release as a repair reads it: copied
// from the session, so a repair outlives it.
type repairPosted struct {
	name, alt string
	ids       []string
	wire      int64
	// wires is each article's posted (encoded) size, never less than it decodes to.
	wires  []int64
	ranges []repairRange
}

type repairRelease struct {
	files []repairPosted
	// holes are the articles known lost, by file.
	holes map[int]map[int]bool
}

func (r *repairRelease) rangeOf(file, seg int) (int64, int64, bool) {
	g := r.files[file].ranges[seg]
	return g.begin, g.end, g.ok
}

func (r *repairRelease) addHole(file, seg int) {
	if r.holes == nil {
		r.holes = make(map[int]map[int]bool)
	}
	if r.holes[file] == nil {
		r.holes[file] = make(map[int]bool)
	}
	r.holes[file][seg] = true
}

func (r *repairRelease) holeCount() int {
	n := 0
	for _, segs := range r.holes {
		n += len(segs)
	}
	return n
}

func (r *repairRelease) isPar2(i int) bool {
	return strings.HasSuffix(strings.ToLower(r.files[i].name), ".par2") ||
		strings.HasSuffix(strings.ToLower(r.files[i].alt), ".par2")
}

// snapshotRelease copies what a repair needs of a session's files, with the
// articles its store found missing as the known holes.
func snapshotRelease(files []*File, missing map[string]bool) (*repairRelease, error) {
	rel := &repairRelease{}
	for _, f := range files {
		if f.damaged != nil {
			continue
		}
		if err := f.loadSegments(); err != nil {
			return nil, err
		}
		f.mu.RLock()
		p := repairPosted{name: f.Name, alt: f.recoveredName, ids: make([]string, len(f.segments)), wires: make([]int64, len(f.segments)), ranges: make([]repairRange, len(f.segments))}
		for i, s := range f.segments {
			p.ids[i] = s.id
			p.wire += s.wire
			p.wires[i] = s.wire
			if s.known && !s.hint {
				p.ranges[i] = repairRange{s.begin, s.end, true}
			}
		}
		f.mu.RUnlock()
		rel.files = append(rel.files, p)
	}
	for i, f := range rel.files {
		for seg, id := range f.ids {
			if missing[id] {
				rel.addHole(i, seg)
			}
		}
	}
	return rel, nil
}

func releaseHasPar2(files []*File) bool {
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f.Name), ".par2") {
			return true
		}
	}
	return false
}

// repairCovered is a posted file of the set: where it is in the release and in the set.
type repairCovered struct {
	posted, setFile int
}

type repairJob struct {
	ctx      context.Context
	fetch    repairFetcher
	rel      *repairRelease
	progress func(RepairProgress)
	window   int
	read     atomic.Int64
}

func (j *repairJob) report(stage RepairStage, done, total int64) {
	if j.progress != nil {
		j.progress(RepairProgress{stage, done, total})
	}
}

type repairFetched struct {
	data []byte
	meta nntppool.YEncMeta
	lost bool
	err  error
}

// get reads one article; a lost one, missing everywhere or failing its own
// checks, comes back lost.
func (j *repairJob) get(ctx context.Context, id string) repairFetched {
	var last error
	for attempt := 0; attempt < repairFetchAttempts; attempt++ {
		body, err := j.fetch.bodyBackground(ctx, id)
		if ctx.Err() != nil {
			return repairFetched{err: errRepairStopped}
		}
		switch {
		case err == nil:
			if body == nil || body.Encoding != nntppool.EncodingYEnc || (body.ExpectedCRC != 0 && !body.CRCValid) {
				return repairFetched{lost: true}
			}
			expected := body.YEnc.PartSize
			if expected == 0 {
				expected = body.YEnc.FileSize
			}
			if int64(len(body.Bytes)) != expected {
				return repairFetched{lost: true}
			}
			return repairFetched{data: body.Bytes, meta: body.YEnc}
		case errors.Is(err, nntppool.ErrArticleNotFound), errors.Is(err, nntppool.ErrCRCMismatch), errors.Is(err, nntppool.ErrInvalidYEnc):
			return repairFetched{lost: true}
		case errors.Is(err, errProviderAuthentication), errors.Is(err, errProviderQuota):
			return repairFetched{err: err}
		}
		last = err
	}
	return repairFetched{err: last}
}

var errRepairEnough = errors.New("enough")

// articles reads a posted file's articles in order, window of them fetched
// ahead, handing each to fn; a lost one comes as nil. fn returning
// errRepairEnough stops early without error.
func (j *repairJob) articles(file int, segs []int, fn func(seg int, data []byte) error) error {
	ctx, cancel := context.WithCancel(j.ctx)
	defer cancel()
	ids := j.rel.files[file].ids
	results := make([]chan repairFetched, len(segs))
	started := 0
	for k, seg := range segs {
		for started < len(segs) && started < k+j.window {
			ch := make(chan repairFetched, 1)
			results[started] = ch
			id := ids[segs[started]]
			go func() { ch <- j.get(ctx, id) }()
			started++
		}
		r := <-results[k]
		results[k] = nil
		if j.ctx.Err() != nil {
			return errRepairStopped
		}
		if r.err != nil {
			return r.err
		}
		if !r.lost {
			j.read.Add(int64(len(r.data)))
			j.learn(file, seg, r.meta)
		}
		if err := fn(seg, r.data); err != nil {
			if err == errRepairEnough {
				return nil
			}
			return err
		}
	}
	return nil
}

// learn keeps where an article read lies in its file.
func (j *repairJob) learn(file, seg int, m nntppool.YEncMeta) {
	begin, size := m.PartBegin, m.PartSize
	if m.Part == 0 {
		begin, size = 0, m.FileSize
	} else if m.Part != int64(seg+1) {
		return
	}
	if begin < 0 || size <= 0 {
		return
	}
	j.rel.files[file].ranges[seg] = repairRange{begin, begin + size, true}
}

// repairThrough gives a posted file's bytes as its articles arrive in order,
// a lost one's as zeros, so what follows stays where its offsets say.
type repairThrough struct {
	partLen int64
	have    bool
}

func (t *repairThrough) bytes(rel *repairRelease, file, seg int, data []byte) []byte {
	if data != nil {
		if !t.have {
			t.partLen, t.have = int64(len(data)), true
		}
		return data
	}
	n := t.partLen
	if b, e, ok := rel.rangeOf(file, seg); ok {
		n = e - b
	}
	return make([]byte, max(n, 0))
}

type repairLostPart struct {
	file, seg int
	from, to  int64
}

// repairLost is the slices a repair rebuilds, each with its place on disk
// while windows of it are solved, and the articles they rebuild.
type repairLost struct {
	slices map[int]int
	parts  []repairLostPart
}

// add notes an article lost at [from, to) of a covered file whose slices
// number from first.
func (l *repairLost) add(file, seg int, from, to int64, first int, slice int64) {
	if l.slices == nil {
		l.slices = make(map[int]int)
	}
	known := false
	for _, p := range l.parts {
		if p.file == file && p.seg == seg {
			known = true
			break
		}
	}
	if !known {
		l.parts = append(l.parts, repairLostPart{file, seg, from, to})
	}
	for s := from / slice; s < (to+slice-1)/slice; s++ {
		n := first + int(s)
		if _, ok := l.slices[n]; !ok {
			l.slices[n] = len(l.slices)
		}
	}
}

func (l *repairLost) count() int          { return len(l.slices) }
func (l *repairLost) contains(n int) bool { _, ok := l.slices[n]; return ok }
func (l *repairLost) slot(n int) int      { return l.slices[n] }
func (l *repairLost) sorted() []int {
	out := make([]int, 0, len(l.slices))
	for n := range l.slices {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// check is the original's census before a repair: every data article checked,
// so the repair plans from all the release has lost.
func (j *repairJob) check() error {
	type item struct{ file, seg int }
	var all []item
	for i, f := range j.rel.files {
		if j.rel.isPar2(i) {
			continue
		}
		for seg := range f.ids {
			if !j.rel.holes[i][seg] {
				all = append(all, item{i, seg})
			}
		}
	}
	total := int64(len(all))
	var done atomic.Int64
	var mu sync.Mutex
	var firstErr error
	work := make(chan item)
	var wg sync.WaitGroup
	for w := 0; w < j.window; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range work {
				err := j.fetch.statBackground(j.ctx, j.rel.files[it.file].ids[it.seg])
				mu.Lock()
				switch {
				case err == nil:
				case errors.Is(err, nntppool.ErrArticleNotFound):
					j.rel.addHole(it.file, it.seg)
				case firstErr == nil && j.ctx.Err() == nil && (errors.Is(err, errProviderAuthentication) || errors.Is(err, errProviderQuota)):
					firstErr = err
				}
				mu.Unlock()
				if n := done.Add(1); n%64 == 0 || n == total {
					j.report(RepairChecking, n, total)
				}
			}
		}()
	}
	j.report(RepairChecking, 0, total)
feed:
	for _, it := range all {
		mu.Lock()
		stop := firstErr != nil
		mu.Unlock()
		if stop {
			break
		}
		select {
		case work <- it:
		case <-j.ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	if j.ctx.Err() != nil {
		return errRepairStopped
	}
	return firstErr
}

// run rebuilds the release's lost articles, reading every file its PAR2 set
// covers; keep stores each rebuilt article. room is what its rows may hold.
func (j *repairJob) run(room int64, stagingDir string, key string, keep func(repairedArticle) error) (*repairResult, error) {
	started := time.Now()
	if stagingDir == "" || keep == nil {
		return nil, errRepairNoStore
	}
	rel := j.rel
	var par2s []int
	for i := range rel.files {
		if rel.isPar2(i) {
			par2s = append(par2s, i)
		}
	}
	name := func(i int) string { return rel.files[i].name }
	j.report(RepairRecovery, 0, 0)
	set, err := j.index(par2s)
	if err != nil {
		return nil, err
	}
	covered, err := repairCover(set, rel)
	if err != nil {
		return nil, err
	}
	lost := &repairLost{}
	// Holes whose place isn't known yet: the first pass finds it, reading
	// their neighbours. Rows are planned for the most slices each can touch.
	unplaced := 0
	for _, c := range covered {
		// Holes in files the set doesn't cover, its own volumes among them, are left.
		for seg := range rel.holes[c.posted] {
			if from, to, ok := rel.rangeOf(c.posted, seg); ok {
				lost.add(c.posted, seg, from, to, set.files[c.setFile].first, set.slice)
			} else {
				unplaced += int((rel.files[c.posted].wires[seg]+set.slice-1)/set.slice) + 1
			}
		}
	}
	type volume struct {
		file   int
		blocks uint32
	}
	var volumes []volume
	for _, i := range par2s {
		if b, ok := par2BlocksOf(name(i)); ok {
			volumes = append(volumes, volume{i, b})
		}
	}
	if len(volumes) == 0 {
		// A set whose names declare no counts holds what its volumes' sizes
		// have room for; posted sizes are encoded, so never fewer than a volume holds.
		for _, i := range par2s {
			if b := rel.files[i].wire / par2RecoveryLen(set.slice); b > 0 {
				volumes = append(volumes, volume{i, uint32(min(b, math.MaxUint32))})
			}
		}
	}
	sort.SliceStable(volumes, func(a, b int) bool { return volumes[a].blocks < volumes[b].blocks })
	available := 0
	files := make([]int, len(volumes))
	for i, v := range volumes {
		available += int(v.blocks)
		files[i] = v.file
	}
	if lost.count() > available {
		return nil, repairDamageError{lost.count(), available}
	}
	if lost.count() == 0 && unplaced == 0 {
		return &repairResult{Read: j.read.Load(), Took: time.Since(started)}, nil
	}
	staging, err := newRepairStaging(stagingDir, key, set.slice)
	if err != nil {
		return nil, err
	}
	defer staging.close()
	rb := &repairRebuild{job: j, set: set, covered: covered, recovery: &repairRecovery{job: j, set: set, volumes: files}, staging: staging}
	article, articleKnown := repairLongestArticle(rel, covered)
	for attempt := 0; ; {
		rows := min(lost.count()+unplaced+repairSpare, available)
		unplaced = 0 // A pass places every hole it reads past.
		windows, err := par2Windows(set.slice, rows, room, article, articleKnown)
		if err != nil {
			return nil, err
		}
		done, err := rb.passes(lost, rows, windows)
		if err != nil {
			return nil, err
		}
		if done {
			break
		}
		attempt++
		if attempt > repairRetries || lost.count() > available {
			return nil, repairDamageError{lost.count(), available}
		}
	}
	rebuilt, err := rb.keep(lost, keep)
	if err != nil {
		return nil, err
	}
	return &repairResult{Articles: len(rebuilt), Slices: lost.count(), Read: j.read.Load(), Took: time.Since(started), rebuilt: rebuilt}, nil
}

// index reads the set's description from its PAR2 files, the index first,
// each until it parses.
func (j *repairJob) index(par2s []int) (*par2Set, error) {
	order := append([]int(nil), par2s...)
	isVolume := func(i int) bool { _, ok := par2BlocksOf(j.rel.files[i].name); return ok }
	sort.SliceStable(order, func(a, b int) bool {
		va, vb := isVolume(order[a]), isVolume(order[b])
		if va != vb {
			return !va
		}
		return j.rel.files[order[a]].wire < j.rel.files[order[b]].wire
	})
	for _, file := range order {
		scanner := newPar2Scanner(math.MaxInt64)
		var packets []byte
		var through repairThrough
		var set *par2Set
		segs := allSegments(len(j.rel.files[file].ids))
		err := j.articles(file, segs, func(seg int, data []byte) error {
			b := through.bytes(j.rel, file, seg, data)
			take := func(kind []byte, n int64) bool { return !isPar2Recovery(kind) && n <= par2IndexPacket }
			scanner.push(b, take, func(_ []byte, _ int64, packet []byte) { packets = append(packets, packet...) })
			if s, ok := parsePar2Set(packets); ok {
				set = s
				return errRepairEnough
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if set != nil {
			return set, nil
		}
	}
	return nil, errRepairNoPar2
}

func allSegments(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

// repairCover finds each file of the set as the release posted it, by name.
func repairCover(set *par2Set, rel *repairRelease) ([]repairCovered, error) {
	key := func(n string) string {
		if i := strings.LastIndexAny(n, `/\`); i >= 0 {
			n = n[i+1:]
		}
		return strings.ToLower(n)
	}
	out := make([]repairCovered, 0, len(set.files))
	for setFile, f := range set.files {
		want := key(f.description.name)
		found := -1
		for i, p := range rel.files {
			if key(p.name) == want {
				found = i
				break
			}
		}
		if found < 0 {
			for i, p := range rel.files {
				if p.alt != "" && key(p.alt) == want {
					found = i
					break
				}
			}
		}
		if found < 0 {
			return nil, repairUncoveredError{f.description.name}
		}
		out = append(out, repairCovered{posted: found, setFile: setFile})
	}
	return out, nil
}

// repairLongestArticle is the covered files' longest article; false when an
// article's place isn't known, as a pass then reads all of its file.
func repairLongestArticle(rel *repairRelease, covered []repairCovered) (int64, bool) {
	var longest int64
	for _, c := range covered {
		for seg := range rel.files[c.posted].ids {
			from, to, ok := rel.rangeOf(c.posted, seg)
			if !ok {
				return 0, false
			}
			longest = max(longest, to-from)
		}
	}
	return longest, true
}

// par2Windows is the windows of each slice a pass covers: the whole slice when
// rows of it fit in room, else as few even windows as do. A pass reads the
// articles its window touches, so windows go down to an article's width, past
// which each pass reads nearly all.
func par2Windows(slice int64, rows int, room int64, article int64, articleKnown bool) ([][2]int64, error) {
	whole := int64(par2RowLen(int(slice)))
	block := int64(par2RowLen(1))
	most := int64(repairMinPasses)
	if articleKnown {
		most = max(whole/max(article, block), repairMinPasses)
	}
	fits := room / int64(max(rows, 1)) / block * block
	passes := (whole + max(fits, 1) - 1) / max(fits, 1)
	if fits <= 0 || passes > most {
		width := ((whole+most-1)/most + block - 1) / block * block
		return nil, repairMemoryError{2 * int64(rows) * width}
	}
	width := ((whole+passes-1)/passes + block - 1) / block * block
	var out [][2]int64
	for p := int64(0); p < passes; p++ {
		w := [2]int64{p * width, min((p+1)*width, slice)}
		if w[0] < w[1] {
			out = append(out, w)
		}
	}
	return out, nil
}

// repairRebuild is a repair's passes and what they share.
type repairRebuild struct {
	job      *repairJob
	set      *par2Set
	covered  []repairCovered
	recovery *repairRecovery
	staging  *repairStaging
	rows     [][]byte
}

// passes runs a pass per window: rows from recovery blocks, every present
// slice folded out, the lost ones solved and staged. False when a read found
// slices lost beyond the rows, or that earlier windows passed over.
func (rb *repairRebuild) passes(lost *repairLost, rows int, windows [][2]int64) (bool, error) {
	for pass, window := range windows {
		width := int(window[1] - window[0])
		repair := newPar2Repair(rb.set.inputs(), width, rb.takeRows(rows, width))
		if err := rb.recovery.fill(repair, window, pass == 0); err != nil {
			return false, err
		}
		if repair.started() < lost.count() {
			return false, repairDamageError{lost.count(), repair.started()}
		}
		before := lost.count()
		refold, err := rb.fold(repair, window, pass, len(windows), lost)
		if err != nil {
			return false, err
		}
		if refold || lost.count() > repair.started() || (pass > 0 && lost.count() > before) {
			return false, nil
		}
		rb.job.report(RepairRebuilding, int64(pass), int64(len(windows)))
		order := lost.sorted()
		var staged error
		solved := repair.finish(order, func(n int, b []byte) {
			if staged == nil {
				staged = rb.staging.write(lost.slot(order[n]), window[0], b[:width])
			}
		})
		if staged != nil {
			return false, staged
		}
		if !solved {
			return false, repairDamageError{lost.count(), 0}
		}
	}
	return true, nil
}

// takeRows gives count rows of a width-byte window, reusing the last pass's.
func (rb *repairRebuild) takeRows(count, width int) [][]byte {
	n := par2RowLen(width)
	out := make([][]byte, count)
	for i := range out {
		if i < len(rb.rows) && cap(rb.rows[i]) >= n {
			out[i] = rb.rows[i][:n]
		} else {
			out[i] = make([]byte, n)
		}
	}
	rb.rows = out
	return out
}

// fold folds every present slice's bytes in window out of repair's rows,
// adding to lost what turns out lost. A slice is folded once all its window is
// in hand, so one an article turns out lost in never is. With a window
// narrower than a slice, a hole whose place wasn't known can turn out to lie
// in a slice already folded: refold then says the pass must run again, the
// hole now placed.
func (rb *repairRebuild) fold(repair *par2Repair, window [2]int64, pass, passes int, lost *repairLost) (refold bool, _ error) {
	folded := make(map[int]bool)
	j, rel, slice := rb.job, rb.job.rel, rb.set.slice
	var total int64
	for _, f := range rb.set.files {
		total += f.description.length
	}
	done := int64(pass) * total
	buf := make([]byte, 0, window[1]-window[0])
	for _, c := range rb.covered {
		file := rb.set.files[c.setFile]
		length := file.description.length
		segments := len(rel.files[c.posted].ids)
		ranges := append([]repairRange(nil), rel.files[c.posted].ranges...)
		// Where the window covers whole slices, or articles' places aren't
		// known, all of them; else the ones holding a slice's window.
		all := window[0] == 0 && window[1] == slice
		for _, r := range ranges {
			if !r.ok {
				all = true
				break
			}
		}
		touches := func(x, y int64) bool {
			for s := x / slice; s < (y+slice-1)/slice; s++ {
				if max(x, s*slice+window[0]) < min(y, s*slice+window[1]) {
					return true
				}
			}
			return false
		}
		var wanted []int
		for s := 0; s < segments; s++ {
			if all || (ranges[s].ok && touches(ranges[s].begin, ranges[s].end)) {
				wanted = append(wanted, s)
			}
		}
		var at, partLen int64
		havePartLen := false
		gathering, gatherSlice, gatherHoled := false, int64(0), false
		err := j.articles(c.posted, wanted, func(seg int, data []byte) error {
			var x, y int64
			switch {
			case ranges[seg].ok:
				x, y = ranges[seg].begin, ranges[seg].end
			case data != nil:
				x, y = at, at+int64(len(data))
			case seg+1 == segments:
				x, y = at, length
			case havePartLen:
				x, y = at, at+partLen
			default:
				return errRepairMismatch
			}
			if data != nil && seg+1 < segments && !havePartLen {
				partLen, havePartLen = int64(len(data)), true
			}
			at = y
			if data == nil {
				lost.add(c.posted, seg, x, y, file.first, slice)
				for s := x / slice; s < (y+slice-1)/slice; s++ {
					refold = refold || folded[file.first+int(s)]
				}
				// Where it lies is known from here on.
				rel.files[c.posted].ranges[seg] = repairRange{x, y, true}
			}
			for s := x / slice; s < (y+slice-1)/slice; s++ {
				end := min(s*slice+window[1], length)
				lo, hi := max(x, s*slice+window[0]), min(y, end)
				if lo >= hi {
					continue
				}
				holed := false
				if gathering && gatherSlice == s {
					holed = gatherHoled
				} else {
					buf = buf[:0]
				}
				if data != nil && !holed {
					buf = append(buf, data[lo-x:hi-x]...)
				} else {
					holed = true
				}
				gathering, gatherSlice, gatherHoled = true, s, holed
				if hi == end {
					n := file.first + int(s)
					if !holed && !lost.contains(n) {
						repair.fold(n, 0, buf)
						folded[n] = true
					}
					gathering = false
				}
			}
			j.report(RepairReading, done+y, total*int64(passes))
			return nil
		})
		if err != nil {
			return false, err
		}
		done += length
	}
	return refold, nil
}

// keep checks every rebuilt slice, then keeps the articles they rebuild; their ids.
func (rb *repairRebuild) keep(lost *repairLost, keep func(repairedArticle) error) ([]string, error) {
	set, slice, rel := rb.set, rb.set.slice, rb.job.rel
	whole := make([]byte, slice)
	for n, slot := range lost.slices {
		if err := rb.staging.read(slot, 0, whole); err != nil {
			return nil, err
		}
		if !set.checks(n, whole) {
			return nil, errRepairMismatch
		}
	}
	ids := make([]string, 0, len(lost.parts))
	for _, part := range lost.parts {
		var c *repairCovered
		for i := range rb.covered {
			if rb.covered[i].posted == part.file {
				c = &rb.covered[i]
				break
			}
		}
		if c == nil {
			return nil, errRepairMismatch
		}
		sf := set.files[c.setFile]
		data := make([]byte, part.to-part.from)
		for pos := part.from; pos < part.to; {
			s := pos / slice
			n := min(part.to, (s+1)*slice) - pos
			if err := rb.staging.read(lost.slot(sf.first+int(s)), pos-s*slice, data[pos-part.from:pos-part.from+n]); err != nil {
				return nil, err
			}
			pos += n
		}
		posted := rel.files[part.file]
		id := posted.ids[part.seg]
		name := posted.alt
		if name == "" {
			name = posted.name
		}
		a := repairedArticle{
			id:   id,
			data: data,
			crc:  crc32.ChecksumIEEE(data),
			meta: nntppool.YEncMeta{
				FileName:  name,
				FileSize:  sf.description.length,
				Part:      int64(part.seg + 1),
				PartBegin: part.from,
				PartSize:  part.to - part.from,
				Total:     int64(len(posted.ids)),
			},
		}
		if err := keep(a); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// repairRecovery puts recovery blocks into a repair's rows. The first pass
// reads volumes through a packet at a time and notes where each block it takes
// lies; later passes read only their window of those blocks.
type repairRecovery struct {
	job     *repairJob
	set     *par2Set
	volumes []int
	blocks  []repairBlock
	// ends is where each article the first pass read of a volume ends.
	ends map[int][]int64
}

type repairBlock struct {
	exponent uint32
	file     int
	at       int64
}

func (r *repairRecovery) fill(repair *par2Repair, window [2]int64, first bool) error {
	if first {
		return r.readThrough(repair, window)
	}
	return r.readWindow(repair, window)
}

func (r *repairRecovery) readThrough(repair *par2Repair, window [2]int64) error {
	j := r.job
	packetLen := par2RecoveryLen(r.set.slice)
	r.blocks = nil
	r.ends = make(map[int][]int64)
	taken := make(map[uint32]bool)
	for _, file := range r.volumes {
		if repair.full() {
			break
		}
		scanner := newPar2Scanner(packetLen)
		var through repairThrough
		var ends []int64
		var at int64
		err := j.articles(file, allSegments(len(j.rel.files[file].ids)), func(seg int, data []byte) error {
			b := through.bytes(j.rel, file, seg, data)
			take := func(kind []byte, n int64) bool { return isPar2Recovery(kind) && n == packetLen }
			scanner.push(b, take, func(_ []byte, offset int64, packet []byte) {
				exponent, block := par2RecoveryBlock(packet)
				if !repair.full() && !taken[exponent] {
					taken[exponent] = true
					repair.add(exponent, block[window[0]:window[1]])
					r.blocks = append(r.blocks, repairBlock{exponent, file, offset + int64(len(packet)-len(block))})
				}
			})
			at += int64(len(b))
			ends = append(ends, at)
			j.report(RepairRecovery, int64(repair.started()), int64(repair.capacity()))
			if repair.full() {
				return errRepairEnough
			}
			return nil
		})
		r.ends[file] = ends
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *repairRecovery) readWindow(repair *par2Repair, window [2]int64) error {
	j := r.job
	b := make([]byte, 0, window[1]-window[0])
	for _, block := range r.blocks {
		if repair.full() {
			break
		}
		ends := r.ends[block.file]
		from, to := block.at+window[0], block.at+window[1]
		first := sort.Search(len(ends), func(i int) bool { return ends[i] > from })
		last := sort.Search(len(ends), func(i int) bool { return ends[i] >= to })
		last = min(last, len(ends)-1)
		if first > last {
			continue
		}
		var segs []int
		for s := first; s <= last; s++ {
			segs = append(segs, s)
		}
		b = b[:0]
		whole := true
		err := j.articles(block.file, segs, func(seg int, data []byte) error {
			// Lost since the first pass: another block stands in.
			if data == nil {
				whole = false
				return errRepairEnough
			}
			var begins int64
			if seg > 0 {
				begins = ends[seg-1]
			}
			lo, hi := max(from, begins), min(to, begins+int64(len(data)))
			if lo < hi {
				b = append(b, data[lo-begins:hi-begins]...)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if whole {
			repair.add(block.exponent, b)
		}
		j.report(RepairRecovery, int64(repair.started()), int64(repair.capacity()))
	}
	return nil
}

// repairStaging keeps rebuilt slices on disk while a repair's passes solve
// windows of them, so a pass holds only its rows: one file of slots, a slice
// each; removed when closed.
type repairStaging struct {
	file  *os.File
	path  string
	slice int64
}

func newRepairStaging(dir, key string, slice int64) (*repairStaging, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, key)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &repairStaging{file: f, path: path, slice: slice}, nil
}

func (s *repairStaging) write(slot int, at int64, b []byte) error {
	_, err := s.file.WriteAt(b, int64(slot)*s.slice+at)
	if err != nil {
		return fmt.Errorf("staging rebuilt slices: %w", err)
	}
	return nil
}

func (s *repairStaging) read(slot int, at int64, b []byte) error {
	n, err := s.file.ReadAt(b, int64(slot)*s.slice+at)
	if n == len(b) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("staging rebuilt slices: %w", err)
}

func (s *repairStaging) close() {
	s.file.Close()
	os.Remove(s.path)
}
