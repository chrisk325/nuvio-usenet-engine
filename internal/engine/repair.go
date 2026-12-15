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
//
// Local change, the narrow read: a slice's bytes only ever combine with the
// bytes at the same place in the other slices, so a lost article needs only
// its own place within the slices, not the whole release. Where the release's
// articles are cut evenly and its slices are wider than what was lost, the
// repair first reads just those places of every slice, then the rest of each
// lost slice, so each rebuilt slice is still checked whole before it is kept.
// Anything that doesn't fit that plan, or doesn't check, reads every byte as
// before.
//
// The narrow read reads no more than it must elsewhere too. It doesn't check
// every article first: what it reads shows what is lost, and only a repair
// that falls back to reading everything runs the census. It takes each
// recovery block's window, not the whole block, hopping from packet header to
// packet header through the evenly cut volumes. And with rows to spare, it
// checks the solution against them instead of reading every lost slice whole
// for its MD5, which it then does only when the lost slices are small.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	// Step names what the stage is doing now, for diagnostics.
	Step RepairStep `json:"step,omitempty"`
	// Read is the bytes the repair has downloaded so far; Articles, Missing
	// and Errors count its article reads: fetched, lost everywhere, and
	// failed attempts. All of them live, between the stage's reports.
	Read     int64 `json:"read"`
	Articles int64 `json:"articles"`
	Missing  int64 `json:"missing"`
	Errors   int64 `json:"errors"`
	// LastError is the kind of the last failed attempt: timeout,
	// connection, provider or other. Never its text, which names hosts.
	LastError string `json:"lastError,omitempty"`
}

// RepairStep is what a repair's stage is doing.
type RepairStep string

const (
	RepairStepConnecting RepairStep = "connecting" // Waiting for the providers' connections.
	RepairStepIndex      RepairStep = "index"      // Reading the PAR2 index.
	RepairStepLayout     RepairStep = "layout"     // Placing the release's articles.
	RepairStepBlocks     RepairStep = "blocks"     // Reading recovery blocks.
	RepairStepData       RepairStep = "data"       // Reading the release's data.
	RepairStepSolving    RepairStep = "solving"    // Solving and checking the lost slices.
	RepairStepFallback   RepairStep = "fallback"   // Reading every byte, the narrow read given up.
)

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
	// errRepairPar2Gone: every PAR2 file of the release is missing from the
	// providers too, as when the whole release was taken down.
	errRepairPar2Gone = errors.New("the release's PAR2 files are missing from the providers too")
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
	// guessed are the ranges the narrow read placed by the release's even
	// cut, not yet confirmed by an article's own yEnc header.
	guessed []bool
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
	// checked: the census has run.
	checked bool

	// Live counts for the progress, read by live.
	fetched, missing, errors atomic.Int64
	lastError                atomic.Pointer[string]
	mu                       sync.Mutex
	last                     RepairProgress
}

func (j *repairJob) report(stage RepairStage, done, total int64) {
	j.mu.Lock()
	j.last.Stage, j.last.Done, j.last.Total = stage, done, total
	p := j.last
	j.mu.Unlock()
	if j.progress != nil {
		j.progress(j.live(p))
	}
}

// step says what the current stage is doing.
func (j *repairJob) step(s RepairStep) {
	j.mu.Lock()
	j.last.Step = s
	p := j.last
	j.mu.Unlock()
	if j.progress != nil {
		j.progress(j.live(p))
	}
}

// live is p with the job's counts as they are now.
func (j *repairJob) live(p RepairProgress) RepairProgress {
	p.Read, p.Articles, p.Missing, p.Errors = j.read.Load(), j.fetched.Load(), j.missing.Load(), j.errors.Load()
	if e := j.lastError.Load(); e != nil {
		p.LastError = *e
	}
	return p
}

// repairErrorKind names a failed attempt's kind without its text.
func repairErrorKind(err error) string {
	var timeout interface{ Timeout() bool }
	var attempt *nntppool.AttemptTimeoutError
	switch {
	case errors.As(err, &attempt), errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.Is(err, errProviderAuthentication), errors.Is(err, errProviderQuota):
		return "provider"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, net.ErrClosed):
		return "connection"
	}
	return "other"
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
				j.missing.Add(1)
				return repairFetched{lost: true}
			}
			expected := body.YEnc.PartSize
			if expected == 0 {
				expected = body.YEnc.FileSize
			}
			if int64(len(body.Bytes)) != expected {
				j.missing.Add(1)
				return repairFetched{lost: true}
			}
			j.fetched.Add(1)
			return repairFetched{data: body.Bytes, meta: body.YEnc}
		case errors.Is(err, nntppool.ErrArticleNotFound), errors.Is(err, nntppool.ErrCRCMismatch), errors.Is(err, nntppool.ErrInvalidYEnc):
			j.missing.Add(1)
			return repairFetched{lost: true}
		}
		j.errors.Add(1)
		kind := repairErrorKind(err)
		j.lastError.Store(&kind)
		if errors.Is(err, errProviderAuthentication) || errors.Is(err, errProviderQuota) {
			return repairFetched{err: err}
		}
		last = err
	}
	return repairFetched{err: last}
}

var errRepairEnough = errors.New("enough")

// errRepairLayout: an article read isn't where the narrow read placed it.
var errRepairLayout = errors.New("an article isn't where the release's even cut puts it")

// errRepairNarrow: the narrow read can't rebuild the release; every byte is read instead.
var errRepairNarrow = errors.New("the narrow read can't rebuild the release")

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
			if !j.learn(file, seg, r.meta, int64(len(r.data))) {
				return errRepairLayout
			}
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

// learn keeps where an article read lies in its file. false when the article
// had a guessed place and isn't there, or doesn't say where it is.
func (j *repairJob) learn(file, seg int, m nntppool.YEncMeta, decoded int64) bool {
	p := &j.rel.files[file]
	guessed := p.guessed != nil && p.guessed[seg]
	begin, size := m.PartBegin, m.PartSize
	if m.Part == 0 {
		begin, size = 0, m.FileSize
	} else if m.Part != int64(seg+1) {
		return !guessed
	}
	if begin < 0 || size <= 0 {
		return !guessed
	}
	if guessed {
		p.guessed[seg] = false
		if g := p.ranges[seg]; g.begin != begin || g.end != begin+size || decoded != size {
			p.ranges[seg] = repairRange{begin, begin + size, true}
			return false
		}
	}
	p.ranges[seg] = repairRange{begin, begin + size, true}
	return true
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
	j.checked = true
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
	j.step(RepairStepIndex)
	set, err := j.index(par2s)
	if err != nil {
		return nil, err
	}
	covered, err := repairCover(set, rel)
	if err != nil {
		return nil, err
	}
	lost, unplaced := planLost(set, rel, covered)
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
	if lost.count() == 0 && unplaced == 0 && !j.checked {
		// Nothing known lost in the files the set covers: the census looks.
		if err := j.check(); err != nil {
			return nil, err
		}
		lost, unplaced = planLost(set, rel, covered)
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
	rebuilt, slices, err := rb.narrow(available, room, keep)
	if err == nil {
		return &repairResult{Articles: len(rebuilt), Slices: slices, Read: j.read.Load(), Took: time.Since(started), rebuilt: rebuilt}, nil
	}
	if !repairFallsBack(j.ctx, err) {
		return nil, err
	}
	// Every byte is read, as if the narrow read had never been tried; holes it
	// found are kept, guessed places are not. The census plans it from all the
	// release has lost.
	j.step(RepairStepFallback)
	rb.unguess()
	rb.recovery.sparse, rb.checkRows = false, false
	if !j.checked {
		if err := j.check(); err != nil {
			return nil, err
		}
	}
	lost, unplaced = planLost(set, rel, covered)
	if lost.count() > available {
		return nil, repairDamageError{lost.count(), available}
	}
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
	rebuilt, err = rb.keep(lost, keep, true)
	if err != nil {
		return nil, err
	}
	return &repairResult{Articles: len(rebuilt), Slices: lost.count(), Read: j.read.Load(), Took: time.Since(started), rebuilt: rebuilt}, nil
}

// planLost is the slices the known holes of the set's files lose, and how many
// more the holes whose place isn't known yet may: the first pass finds it,
// reading their neighbours. Rows are planned for the most slices each can touch.
func planLost(set *par2Set, rel *repairRelease, covered []repairCovered) (*repairLost, int) {
	lost := &repairLost{}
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
	return lost, unplaced
}

// repairFallsBack is whether a narrow read that failed with err leaves the
// repair to read every byte: unless it was stopped or the provider refused.
func repairFallsBack(ctx context.Context, err error) bool {
	return ctx.Err() == nil && !errors.Is(err, errRepairStopped) &&
		!errors.Is(err, errProviderAuthentication) && !errors.Is(err, errProviderQuota)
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
	if j.par2Gone(order) {
		return nil, errRepairPar2Gone
	}
	for _, file := range order {
		scanner := newPar2Scanner(math.MaxInt64)
		var packets []byte
		var through repairThrough
		var set *par2Set
		segs := allSegments(len(j.rel.files[file].ids))
		lostFromStart := 0
		err := j.articles(file, segs, func(seg int, data []byte) error {
			// A file whose first articles are all lost is gone: the next one.
			if data == nil && lostFromStart == seg {
				if lostFromStart++; lostFromStart >= repairIndexProbe {
					return errRepairEnough
				}
			}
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

// repairIndexProbe is how many articles at a PAR2 file's start, all lost,
// have the index read give it up as gone.
const repairIndexProbe = 8

// par2Gone reports whether every one of the PAR2 files is missing from the
// providers: each one's first article lost, and then each one's last. One
// article of each is read, all at once, so a release taken down whole fails
// in a moment instead of after every article of its PAR2 files.
func (j *repairJob) par2Gone(files []int) bool {
	lost := func(pick func(n int) int) bool {
		var wg sync.WaitGroup
		var alive atomic.Bool
		sem := make(chan struct{}, max(j.window, 1))
		for _, file := range files {
			ids := j.rel.files[file].ids
			if len(ids) == 0 {
				continue
			}
			id := ids[pick(len(ids))]
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				if alive.Load() {
					return
				}
				// An error isn't a loss: only articles found lost everywhere count.
				if r := j.get(j.ctx, id); !r.lost {
					j.read.Add(int64(len(r.data)))
					alive.Store(true)
				}
			}()
		}
		wg.Wait()
		return !alive.Load()
	}
	if len(files) == 0 || j.ctx.Err() != nil {
		return false
	}
	return lost(func(int) int { return 0 }) && lost(func(n int) int { return n - 1 }) && j.ctx.Err() == nil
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
	// checkRows checks each pass's solution against its spare rows; unchecked
	// is set when a pass had none to spare.
	checkRows, unchecked bool
}

// passes runs a pass per window: rows from recovery blocks, every present
// slice folded out, the lost ones solved and staged. False when a read found
// slices lost beyond the rows, or that earlier windows passed over.
func (rb *repairRebuild) passes(lost *repairLost, rows int, windows [][2]int64) (bool, error) {
	for pass, window := range windows {
		width := int(window[1] - window[0])
		repair := newPar2Repair(rb.set.inputs(), width, rb.takeRows(rows, width))
		rb.job.step(RepairStepBlocks)
		if err := rb.recovery.fill(repair, window, pass == 0); err != nil {
			return false, err
		}
		rb.job.step(RepairStepData)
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
		rb.job.step(RepairStepSolving)
		order := lost.sorted()
		var staged error
		stage := func(n int, b []byte) {
			if staged == nil {
				staged = rb.staging.write(lost.slot(order[n]), window[0], b[:width])
			}
		}
		var solved bool
		if rb.checkRows {
			var checked int
			var agree bool
			solved, checked, agree = repair.finishChecked(order, stage)
			if solved && !agree {
				return false, errRepairMismatch
			}
			if checked == 0 {
				rb.unchecked = true
			}
		} else {
			solved = repair.finish(order, stage)
		}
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
		// Lost articles at a file's start whose place isn't known wait for
		// the first article read, which gives their length.
		var leading []int
		place := func(seg int, x, y int64, data []byte) {
			if data == nil {
				lost.add(c.posted, seg, x, y, file.first, slice)
				rel.addHole(c.posted, seg)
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
		}
		err := j.articles(c.posted, wanted, func(seg int, data []byte) error {
			var x, y int64
			if len(leading) > 0 && data != nil && !ranges[seg].ok {
				at = int64(len(leading)) * int64(len(data))
			}
			switch {
			case ranges[seg].ok:
				x, y = ranges[seg].begin, ranges[seg].end
			case data != nil:
				x, y = at, at+int64(len(data))
			case seg+1 == segments && len(leading) == 0:
				x, y = at, length
			case havePartLen:
				x, y = at, at+partLen
			case data == nil && at == 0 && seg+1 < segments:
				leading = append(leading, seg)
				return nil
			default:
				return errRepairMismatch
			}
			if len(leading) > 0 {
				// The articles before this one: each as long as it, and
				// ending where it begins.
				if data == nil || seg+1 == segments || x != int64(len(leading))*int64(len(data)) {
					return errRepairMismatch
				}
				for k, l := range leading {
					place(l, int64(k)*int64(len(data)), int64(k+1)*int64(len(data)), nil)
				}
				leading = nil
			}
			if data != nil && seg+1 < segments && !havePartLen {
				partLen, havePartLen = int64(len(data)), true
			}
			at = y
			place(seg, x, y, data)
			j.report(RepairReading, done+y, total*int64(passes))
			return nil
		})
		if err == nil && len(leading) > 0 {
			err = errRepairMismatch
		}
		if err != nil {
			return false, err
		}
		done += length
	}
	return refold, nil
}

// narrow rebuilds the release's lost slices from only the places within the
// slices that the lost articles hold, then reads the rest of each lost slice
// so keep checks it whole. The rebuilt articles' ids and the slices rebuilt;
// errRepairNarrow, or another error repairFallsBack allows, when every byte
// must be read instead.
func (rb *repairRebuild) narrow(available int, room int64, keep func(repairedArticle) error) ([]string, int, error) {
	rel, set := rb.job.rel, rb.set
	rb.job.step(RepairStepLayout)
	partLen, err := rb.guessLayout()
	if err != nil {
		return nil, 0, err
	}
	lost := &repairLost{}
	for _, c := range rb.covered {
		for seg := range rel.holes[c.posted] {
			g := rel.files[c.posted].ranges[seg]
			if !g.ok {
				return nil, 0, errRepairNarrow
			}
			lost.add(c.posted, seg, g.begin, g.end, set.files[c.setFile].first, set.slice)
		}
	}
	rb.recovery.sparse, rb.checkRows = true, true
	for attempt := 0; attempt <= repairRetries; attempt++ {
		if lost.count() > available {
			return nil, 0, repairDamageError{lost.count(), available}
		}
		rb.unchecked = false
		rows := min(lost.count()+repairSpare, available)
		windows := narrowWindows(set, lost, partLen, rows, room)
		if windows == nil {
			return nil, 0, errRepairNarrow
		}
		parts := len(lost.parts)
		done, err := rb.passes(lost, rows, windows)
		if err != nil {
			return nil, 0, err
		}
		// An article found lost on the way: its place in the slices is read too.
		if !done || len(lost.parts) != parts {
			continue
		}
		// Every pass checked against spare rows: the lost slices needn't be
		// read whole for their MD5, unless that is cheap.
		whole := rb.unchecked || int64(lost.count())*set.slice <= narrowWholeSlices
		if err := rb.complete(lost, whole); err != nil {
			return nil, 0, err
		}
		if len(lost.parts) != parts {
			continue
		}
		// The ends of a set's last slices, past its files, are zeros.
		if err := rb.staging.extend(int64(lost.count()) * set.slice); err != nil {
			return nil, 0, err
		}
		rebuilt, err := rb.keep(lost, keep, whole)
		if err != nil {
			return nil, 0, err
		}
		return rebuilt, lost.count(), nil
	}
	return nil, 0, errRepairNarrow
}

// guessLayout places every article of the set's files whose place isn't known
// where an even cut of its file puts it: each article but the last the same
// length, the one an article read of the release has. Every article the
// narrow read then reads is checked against its guess. The length guessed;
// errRepairNarrow, guessing nothing, when a file's size or the articles known
// say it isn't cut evenly.
func (rb *repairRebuild) guessLayout() (int64, error) {
	rel, set := rb.job.rel, rb.set
	// partLenOf is a file's first known article's length, its last excepted.
	partLenOf := func(posted int) int64 {
		p := rel.files[posted]
		for seg := 0; seg+1 < len(p.ids); seg++ {
			if r := p.ranges[seg]; r.ok {
				return r.end - r.begin
			}
		}
		return 0
	}
	var common int64
	for _, c := range rb.covered {
		if common = partLenOf(c.posted); common > 0 {
			break
		}
	}
	if common == 0 {
		// Nothing read of the release yet: its first article that isn't lost
		// and isn't a file's last. Playback often finds a file's first article
		// lost, so not only first articles are tried.
	learn:
		for _, c := range rb.covered {
			p := rel.files[c.posted]
			for seg := 0; seg+1 < len(p.ids); seg++ {
				if rel.holes[c.posted][seg] {
					continue
				}
				if err := rb.job.articles(c.posted, []int{seg}, func(int, []byte) error { return nil }); err != nil {
					return 0, err
				}
				if common = partLenOf(c.posted); common > 0 {
					break learn
				}
				if !rel.holes[c.posted][seg] {
					break // Read but not placed: this file tells no more.
				}
			}
		}
	}
	type guess struct {
		posted  int
		partLen int64
	}
	var guesses []guess
	var longest int64
	for _, c := range rb.covered {
		p := rel.files[c.posted]
		length := set.files[c.setFile].description.length
		n := int64(len(p.ids))
		partLen := partLenOf(c.posted)
		if partLen == 0 {
			partLen = common
		}
		if n == 1 {
			partLen = max(length, 1)
		}
		if partLen <= 0 || length <= 0 || (n-1)*partLen >= length || length > n*partLen {
			return 0, errRepairNarrow
		}
		for seg := range p.ids {
			begin := int64(seg) * partLen
			end := min(begin+partLen, length)
			if r := p.ranges[seg]; r.ok && (r.begin != begin || r.end != end) {
				return 0, errRepairNarrow
			}
			// A posted size is never less than what the article decodes to.
			if w := p.wires[seg]; w > 0 && w < end-begin {
				return 0, errRepairNarrow
			}
		}
		guesses = append(guesses, guess{c.posted, partLen})
		longest = max(longest, partLen)
	}
	for _, g := range guesses {
		p := &rel.files[g.posted]
		length := int64(0)
		for _, c := range rb.covered {
			if c.posted == g.posted {
				length = set.files[c.setFile].description.length
			}
		}
		if p.guessed == nil {
			p.guessed = make([]bool, len(p.ids))
		}
		for seg := range p.ids {
			if p.ranges[seg].ok {
				continue
			}
			begin := int64(seg) * g.partLen
			p.ranges[seg] = repairRange{begin, min(begin+g.partLen, length), true}
			p.guessed[seg] = true
		}
	}
	return longest, nil
}

// unguess forgets every place guessLayout guessed that no article confirmed.
func (rb *repairRebuild) unguess() {
	rel := rb.job.rel
	for i := range rel.files {
		p := &rel.files[i]
		for seg, g := range p.guessed {
			if g {
				p.ranges[seg] = repairRange{}
				p.guessed[seg] = false
			}
		}
	}
}

// narrowWholeSlices is the most the narrow read reads of lost slices to check
// them whole by MD5 when spare rows have checked them already.
var narrowWholeSlices int64 = 16 << 20

// narrowWord is what a window's edges are aligned to: the field's words are
// two bytes, little-endian, from the start of each slice, so a window starting
// on one folds and solves the same words as a whole slice does.
const narrowWord = 2

// narrowWindows is the windows of each slice the narrow read covers: the
// places within the slices the lost articles hold, widened to whole words,
// those less than an article apart joined, and each cut so rows of it fit in
// room. nil when they would read about as much as every byte, or don't fit.
func narrowWindows(set *par2Set, lost *repairLost, partLen int64, rows int, room int64) [][2]int64 {
	slice, block := set.slice, int64(gfBlock)
	var spans [][2]int64
	for _, part := range lost.parts {
		for s := part.from / slice; s < (part.to+slice-1)/slice; s++ {
			lo := max(part.from, s*slice) - s*slice
			hi := min(part.to, (s+1)*slice) - s*slice
			lo = lo / narrowWord * narrowWord
			hi = min((hi+narrowWord-1)/narrowWord*narrowWord, slice)
			if lo < hi {
				spans = append(spans, [2]int64{lo, hi})
			}
		}
	}
	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(a, b int) bool { return spans[a][0] < spans[b][0] })
	// A pass reads every article its window touches, so windows less than an
	// article apart are read as one.
	joined := [][2]int64{spans[0]}
	for _, w := range spans[1:] {
		last := &joined[len(joined)-1]
		if w[0] <= last[1]+partLen {
			last[1] = max(last[1], w[1])
		} else {
			joined = append(joined, w)
		}
	}
	fits := room / int64(max(rows, 1)) / block * block
	if fits <= 0 {
		return nil
	}
	var out [][2]int64
	// Each window's pass reads about its width and an article more of every slice.
	var reads int64
	for _, w := range joined {
		for lo := w[0]; lo < w[1]; lo += fits {
			hi := min(lo+fits, w[1])
			out = append(out, [2]int64{lo, hi})
			reads += hi - lo + partLen
		}
	}
	if reads >= slice {
		return nil
	}
	return out
}

// complete reads the rest of each lost slice into its staging, every article
// it holds that isn't lost, when whole; and the nearest such article either
// side of each lost one, so its place is confirmed too. An article found lost
// is added to lost, for the narrow read to read its place as well.
func (rb *repairRebuild) complete(lost *repairLost, whole bool) error {
	rel, set, slice := rb.job.rel, rb.set, rb.set.slice
	for _, c := range rb.covered {
		first := set.files[c.setFile].first
		p := rel.files[c.posted]
		holes := rel.holes[c.posted]
		want := make(map[int]bool)
		for seg, r := range p.ranges {
			if !whole || holes[seg] || !r.ok {
				continue
			}
			for s := r.begin / slice; s < (r.end+slice-1)/slice; s++ {
				if lost.contains(first + int(s)) {
					want[seg] = true
					break
				}
			}
		}
		for seg := range holes {
			for k := seg - 1; k >= 0; k-- {
				if !holes[k] {
					want[k] = true
					break
				}
			}
			for k := seg + 1; k < len(p.ids); k++ {
				if !holes[k] {
					want[k] = true
					break
				}
			}
		}
		if len(want) == 0 {
			continue
		}
		segs := make([]int, 0, len(want))
		for seg := range want {
			segs = append(segs, seg)
		}
		sort.Ints(segs)
		err := rb.job.articles(c.posted, segs, func(seg int, data []byte) error {
			r := rel.files[c.posted].ranges[seg]
			if !r.ok {
				return errRepairLayout
			}
			if data == nil {
				lost.add(c.posted, seg, r.begin, r.end, first, slice)
				rel.addHole(c.posted, seg)
				return nil
			}
			if int64(len(data)) != r.end-r.begin {
				return errRepairLayout
			}
			for s := r.begin / slice; s < (r.end+slice-1)/slice; s++ {
				n := first + int(s)
				if !lost.contains(n) {
					continue
				}
				lo, hi := max(r.begin, s*slice), min(r.end, (s+1)*slice)
				if err := rb.staging.write(lost.slot(n), lo-s*slice, data[lo-r.begin:hi-r.begin]); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// keep checks every rebuilt slice whole by its MD5 when whole, then keeps the
// articles they rebuild; their ids. Without whole, the rows the slices were
// solved with have checked them.
func (rb *repairRebuild) keep(lost *repairLost, keep func(repairedArticle) error, whole bool) ([]string, error) {
	set, slice, rel := rb.set, rb.set.slice, rb.job.rel
	var b []byte
	if whole {
		b = make([]byte, slice)
	}
	for n, slot := range lost.slices {
		if !whole {
			break
		}
		if err := rb.staging.read(slot, 0, b); err != nil {
			return nil, err
		}
		if !set.checks(n, b) {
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
	// sparse reads only each block's window, hopping through the volumes.
	sparse bool
	hops   map[int]*repairHop
}

type repairBlock struct {
	exponent uint32
	file     int
	at       int64
}

func (r *repairRecovery) fill(repair *par2Repair, window [2]int64, first bool) error {
	if r.sparse {
		if first {
			return r.hopThrough(repair, window)
		}
		return r.hopWindow(repair, window)
	}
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
	var read int64
	for _, file := range r.volumes {
		if repair.full() {
			break
		}
		scanner := newPar2Scanner(packetLen)
		var through repairThrough
		var ends []int64
		var at int64
		lostFromStart := 0
		err := j.articles(file, allSegments(len(j.rel.files[file].ids)), func(seg int, data []byte) error {
			// A volume whose first articles are all lost is gone: the next one.
			if data == nil && lostFromStart == seg {
				if lostFromStart++; lostFromStart >= repairIndexProbe {
					return errRepairEnough
				}
			}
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
			// Counted in bytes: a block is a slice long, often minutes of a
			// slow link, and the blocks' count would sit still meanwhile.
			read += int64(len(b))
			want := int64(repair.capacity()) * packetLen
			j.report(RepairRecovery, min(read, want), want)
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

// hopThrough reads the volumes' recovery blocks' windows for repair's rows:
// each packet's header, then, of a recovery block, its window, then on to the
// next packet the header's length names. A volume that isn't cut evenly, or
// whose packets don't follow each other, is left after the blocks taken from
// it; one whose header article is lost, too.
func (r *repairRecovery) hopThrough(repair *par2Repair, window [2]int64) error {
	j := r.job
	packetLen := par2RecoveryLen(r.set.slice)
	r.blocks = nil
	r.hops = make(map[int]*repairHop)
	taken := make(map[uint32]bool)
	j.report(RepairRecovery, 0, int64(repair.capacity()))
	for _, file := range r.volumes {
		if repair.full() {
			break
		}
		hop, err := j.newHop(file)
		if errors.Is(err, errRepairNarrow) || errors.Is(err, errRepairHopLost) {
			continue
		}
		if err != nil {
			return err
		}
		r.hops[file] = hop
		for at := int64(0); at+64 <= hop.size && !repair.full(); {
			head, err := hop.readAt(at, min(68, hop.size-at))
			if errors.Is(err, errRepairHopLost) || errors.Is(err, errRepairLayout) {
				break
			}
			if err != nil {
				return err
			}
			n := int64(binary.LittleEndian.Uint64(head[8:16]))
			if !bytes.Equal(head[:8], par2Magic) || n < 64 || n > hop.size-at {
				break
			}
			if isPar2Recovery(head[48:64]) && n == packetLen && len(head) == 68 {
				exponent := binary.LittleEndian.Uint32(head[64:68])
				if !taken[exponent] {
					b, err := hop.readAt(at+68+window[0], window[1]-window[0])
					switch {
					case errors.Is(err, errRepairHopLost):
						// Another block stands in.
					case errors.Is(err, errRepairLayout):
						at = hop.size
						continue
					case err != nil:
						return err
					default:
						taken[exponent] = true
						repair.add(exponent, b)
						r.blocks = append(r.blocks, repairBlock{exponent, file, at + 68})
						j.report(RepairRecovery, int64(repair.started()), int64(repair.capacity()))
					}
				}
			}
			at += n
		}
	}
	return nil
}

// hopWindow reads later passes' windows of the blocks hopThrough found.
func (r *repairRecovery) hopWindow(repair *par2Repair, window [2]int64) error {
	j := r.job
	for _, block := range r.blocks {
		if repair.full() {
			break
		}
		hop := r.hops[block.file]
		b, err := hop.readAt(block.at+window[0], window[1]-window[0])
		switch {
		case errors.Is(err, errRepairHopLost):
			// Lost since the first pass: another block stands in.
			continue
		case err != nil:
			return err
		}
		repair.add(block.exponent, b)
		j.report(RepairRecovery, int64(repair.started()), int64(repair.capacity()))
	}
	return nil
}

// errRepairHopLost: an article a hop needs is lost.
var errRepairHopLost = errors.New("an article the hop needs is lost")

// repairHopCache is the most articles a hop keeps for the reads that follow.
const repairHopCache = 16

// repairHop reads byte ranges of a posted file cut into even articles,
// fetching only the articles a range touches, each checked against where the
// even cut puts it.
type repairHop struct {
	job           *repairJob
	file          int
	size, partLen int64
	cache         map[int][]byte
}

// newHop reads a posted file's first article for its size and cut;
// errRepairNarrow when its articles can't be cut evenly.
func (j *repairJob) newHop(file int) (*repairHop, error) {
	ids := j.rel.files[file].ids
	if len(ids) == 0 {
		return nil, errRepairNarrow
	}
	got := j.get(j.ctx, ids[0])
	if got.err != nil {
		return nil, got.err
	}
	if got.lost {
		return nil, errRepairHopLost
	}
	j.read.Add(int64(len(got.data)))
	n, size, partLen := int64(len(ids)), got.meta.FileSize, int64(len(got.data))
	switch {
	case size <= 0 || partLen <= 0:
		return nil, errRepairNarrow
	case n == 1:
		if partLen != size {
			return nil, errRepairNarrow
		}
	case got.meta.Part != 1 || got.meta.PartBegin != 0 || (n-1)*partLen >= size || size > n*partLen:
		return nil, errRepairNarrow
	}
	return &repairHop{job: j, file: file, size: size, partLen: partLen, cache: map[int][]byte{0: got.data}}, nil
}

// readAt is the file's n bytes from at, which the file must hold.
func (h *repairHop) readAt(at, n int64) ([]byte, error) {
	if at < 0 || n < 0 || at+n > h.size {
		return nil, errRepairLayout
	}
	if n == 0 {
		return []byte{}, nil
	}
	first, last := int(at/h.partLen), int((at+n-1)/h.partLen)
	type fetched struct {
		seg int
		r   repairFetched
	}
	var want []int
	for seg := first; seg <= last; seg++ {
		if _, ok := h.cache[seg]; !ok {
			want = append(want, seg)
		}
	}
	results := make(chan fetched, len(want))
	for _, seg := range want {
		id := h.job.rel.files[h.file].ids[seg]
		go func() { results <- fetched{seg, h.job.get(h.job.ctx, id)} }()
	}
	got := make(map[int][]byte, len(want))
	var failed error
	for range want {
		f := <-results
		switch {
		case failed != nil:
		case f.r.err != nil:
			failed = f.r.err
		case f.r.lost:
			failed = errRepairHopLost
		default:
			h.job.read.Add(int64(len(f.r.data)))
			begin := int64(f.seg) * h.partLen
			size := min(h.partLen, h.size-begin)
			m := f.r.meta
			if int64(len(f.r.data)) != size || (m.Part != int64(f.seg+1) && !(m.Part == 0 && f.seg == 0)) || (m.Part != 0 && m.PartBegin != begin) {
				failed = errRepairLayout
			} else {
				got[f.seg] = f.r.data
			}
		}
	}
	if h.job.ctx.Err() != nil {
		return nil, errRepairStopped
	}
	if failed != nil {
		return nil, failed
	}
	out := make([]byte, 0, n)
	for seg := first; seg <= last; seg++ {
		b, ok := got[seg]
		if !ok {
			b = h.cache[seg]
		}
		begin := int64(seg) * h.partLen
		lo, hi := max(at, begin)-begin, min(at+n, begin+int64(len(b)))-begin
		out = append(out, b[lo:hi]...)
	}
	// The next read starts where this one ended, in its last article.
	if len(h.cache)+len(got) > repairHopCache {
		last := h.cache[last]
		clear(h.cache)
		if last != nil {
			h.cache[int((at+n-1)/h.partLen)] = last
		}
	}
	for seg, b := range got {
		h.cache[seg] = b
	}
	return out, nil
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

// extend makes the staging at least size bytes long, any new bytes zeros.
func (s *repairStaging) extend(size int64) error {
	info, err := s.file.Stat()
	if err == nil && info.Size() < size {
		err = s.file.Truncate(size)
	}
	if err != nil {
		return fmt.Errorf("staging rebuilt slices: %w", err)
	}
	return nil
}

func (s *repairStaging) close() {
	s.file.Close()
	os.Remove(s.path)
}
