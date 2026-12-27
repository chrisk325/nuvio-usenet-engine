package engine

// Adapted from AltMount internal/usenet/flight.go (MIT, Javier Blanco).
// A shared progressive article serves independent readers. This variant adds a
// hard, reusable allocation budget and reference-owned cancellation. Condition
// variables avoid allocating a new notification channel for every decoded chunk.

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/javi11/nntppool/v4"
)

const maxArticleBytes = 16 << 20

// keepArrivingBytes matches the providers' AbortDrainBytes.
const keepArrivingBytes = 1 << 20

var errPrefetchYield = errors.New("prefetch yielded to playback memory reserve")

type bodyClient interface {
	BodyStreamPriority(context.Context, string, io.Writer, ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error)
	BodyStream(context.Context, string, io.Writer, ...func(nntppool.YEncMeta)) (*nntppool.ArticleBody, error)
}

type article struct {
	mu          sync.Mutex
	cond        *sync.Cond
	data        []byte
	ready       int
	written     int // current NNTP attempt; ready is the published prefix across retries.
	meta        nntppool.YEncMeta
	err         error
	done        bool
	ctx         context.Context
	cancel      context.CancelFunc
	store       *Store
	id          string
	refs        int // protected by Store.mu
	lru         *list.Element
	reserved    int64
	speculative bool
	// unreserved marks a running fetch counted in Store.pendingBytes: its slab
	// is not reserved yet because the yEnc header has not arrived.
	unreserved bool  // protected by Store.mu
	expect     int64 // slab an unreserved fetch is counted as; protected by Store.mu
	doneAt     int64 // UnixNano when the fetch finished; protected by mu
	// The running attempt, for restartIfSlow; all protected by mu.
	attemptAt     time.Time
	attemptCancel context.CancelFunc // ends only this attempt; nil between attempts
	restarts      int                // attempts given up as too slow
	watched       bool               // a reader has waited, so restartIfSlow is running
}

type Store struct {
	mu                     sync.Mutex
	cond                   *sync.Cond
	client                 bodyClient
	ctx                    context.Context
	cancel                 context.CancelFunc
	entries                map[string]*article
	missing                map[string]bool
	holes                  *holePolicy
	lru                    list.List
	free                   map[int][][]byte
	allocated, used, limit int64
	lruBytes               int64        // slabs held by idle, evictable LRU history
	pendingBytes           int64        // slabs running fetches have not reserved yet, as expected
	typicalFetch           atomic.Int64 // moving average of a whole fetch, in ns; 0 until one finished
	active, peak           int
	closed                 bool
	wg                     sync.WaitGroup
	stats                  storeStats
	nzb                    *nzbSnapshot // Metadata descriptor, owned by this session.
	// onMissing, when set, hears of each article found missing everywhere.
	onMissing func(id string)
	// repairing, when set, is asked of each article found missing everywhere: the
	// key of the PAR2 repair that will rebuild it, or "" when none will.
	repairing func(id string) string
}

type storeStats struct {
	Requests      int `json:"requests"`
	CacheHits     int `json:"cacheHits"`
	SharedJoins   int `json:"sharedJoins"`
	Downloads     int `json:"downloads"`
	Cancellations int `json:"cancellations"`
}

// A cancelled pool request can finish its protocol drain after BodyStream has
// returned. Seal both callbacks before recycling/retrying the article so a late
// yEnc header or decoded chunk cannot mutate the next attempt's shared slab.
type attemptWriter struct {
	mu      sync.Mutex
	active  bool
	article *article
	onMeta  func(nntppool.YEncMeta)
}

func (w *attemptWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.active {
		return len(p), nil
	}
	return w.article.Write(p)
}

// WriteYEnc is Write for data still to be decoded.
func (w *attemptWriter) WriteYEnc(chunk *nntppool.YEncChunk) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active {
		w.article.WriteYEnc(chunk)
	}
}
func (w *attemptWriter) metadata(m nntppool.YEncMeta) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active {
		w.onMeta(m)
	}
}
func (w *attemptWriter) seal() { w.mu.Lock(); w.active = false; w.mu.Unlock() }

func NewStore(ctx context.Context, client bodyClient, limit int64) *Store {
	ctx, cancel := context.WithCancel(ctx)
	s := &Store{client: client, ctx: ctx, cancel: cancel, limit: limit, entries: make(map[string]*article), missing: make(map[string]bool), free: make(map[int][][]byte)}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// readAheadLimit is one reader's estimated window. The store is sized to the
// window it must carry (see Tuning.FitConnections), so no fixed cap applies
// here; one would hold a many-connection account to a fraction of its
// bandwidth. The rest of the speculative allowance covers rounding to slabs;
// speculativeRoomLocked still refuses what does not fit.
func (s *Store) readAheadLimit() int64 { return s.limit * 5 / 8 }

// typicalSlab is what a fetch whose size is not known yet is assumed to
// reserve: an ordinary ~750 KiB article, with room to spare.
const typicalSlab = 1 << 20

// speculativeRoomLocked reports whether one more read-ahead article fits the
// speculative allowance once every running fetch has reserved its slab. A
// slab is reserved only when the body's yEnc header arrives, so without this
// check read-ahead asked for more articles than memory holds: each excess
// body was downloaded in full, discarded (errPrefetchYield), and fetched again
// on demand, a full round trip each time the player reached it. Idle LRU
// history does not count; allocation evicts it first.
func (s *Store) speculativeRoomLocked(slab int64) bool {
	return s.used-s.lruBytes+s.pendingBytes+slab <= s.limit*3/4
}

func (s *Store) pushLRULocked(a *article) {
	a.lru = s.lru.PushFront(a)
	s.lruBytes += a.reserved
}

func (s *Store) removeLRULocked(a *article) {
	if a.lru != nil {
		s.lru.Remove(a.lru)
		a.lru = nil
		s.lruBytes -= a.reserved
	}
}

func (s *Store) settleLocked(a *article) {
	if a.unreserved {
		a.unreserved = false
		s.pendingBytes -= a.expect
	}
}

func (s *Store) acquire(id string, speculative bool) *article {
	return s.acquireSized(id, speculative, typicalSlab)
}

// acquireSized is acquire with the slab the article is expected to need, from
// its NZB size; read-ahead is skipped, not started, when that does not fit.
func (s *Store) acquireSized(id string, speculative bool, slab int64) *article {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.stats.Requests++
	if s.missing[id] {
		ctx, cancel := context.WithCancel(s.ctx)
		a := &article{ctx: ctx, cancel: cancel, store: s, id: id, refs: 1, done: true, err: nntppool.ErrArticleNotFound}
		a.cond = sync.NewCond(&a.mu)
		return a
	}
	if a := s.entries[id]; a != nil {
		a.mu.Lock()
		failed := a.err != nil
		done := a.done
		a.mu.Unlock()
		if failed {
			delete(s.entries, id)
		} else {
			if done {
				s.stats.CacheHits++
			} else {
				s.stats.SharedJoins++
			}
			s.removeLRULocked(a)
			if !speculative {
				a.speculative = false
			}
			a.refs++
			return a
		}
	}
	// Bound pending work as well as buffers. Speculation leaves room for
	// concurrent demand readers and may be skipped under memory pressure.
	slab = max(slab, typicalSlab/2)
	if speculative && (s.active >= int(s.limit/(typicalSlab/2))*3/4 || !s.speculativeRoomLocked(slab)) {
		return nil
	}
	ctx, cancel := context.WithCancel(s.ctx)
	a := &article{ctx: ctx, cancel: cancel, store: s, id: id, refs: 1, speculative: speculative, unreserved: true, expect: slab}
	s.pendingBytes += slab
	a.cond = sync.NewCond(&a.mu)
	s.entries[id] = a
	s.stats.Downloads++
	s.active++
	s.peak = max(s.peak, s.active)
	s.wg.Add(1)
	go s.fetch(a, speculative)
	return a
}

func (s *Store) release(a *article) {
	s.releaseReader(a, true)
}

// Header discovery deliberately hands articles between short-lived readers
// (signature, main header, file header). Let those bodies finish into the LRU
// instead of repeatedly cancelling/refetching the same header. Playback leases
// always use release, even when they inherited an article from discovery.
func (s *Store) releaseHeader(a *article) {
	s.releaseReader(a, false)
}

func (s *Store) releaseReader(a *article, cancelDemand bool) {
	if a == nil {
		return
	}
	s.mu.Lock()
	a.refs--
	if a.refs == 0 {
		a.mu.Lock()
		done := a.done
		failed := a.err != nil
		// A read-ahead body already on the wire, with no more left than the
		// pool drains rather than redial (see Providers): cancelling it saves
		// no bandwidth and only discards bytes a player usually asks for again
		// at once (a header probe, then playback from just past it). Let it
		// finish into the LRU. Queued work and larger remainders are cancelled.
		expected := a.meta.PartSize
		if expected == 0 {
			expected = a.meta.FileSize
		}
		keep := a.speculative && a.meta.FileSize != 0 && expected-int64(a.ready) <= keepArrivingBytes
		a.mu.Unlock()
		if s.closed || failed || (!done && !keep && (cancelDemand || a.speculative)) {
			if !done {
				s.stats.Cancellations++
			}
			// Demand is also obsolete when its final reader leaves. Overlapping
			// readers still own references; completed articles remain cacheable.
			a.cancel()
			if s.entries[a.id] == a {
				delete(s.entries, a.id)
			}
			if done {
				s.recycleLocked(a)
			}
		} else if done {
			// refs counts current reader leases, not whether these bytes were
			// played. Header discovery and separate Range requests release leases
			// too. Keep a completed article addressable until allocation needs its
			// slab; immediate recycling retains the same RAM in free, loses a
			// possible cache hit, and cannot reclaim an unfinished producer safely.
			s.pushLRULocked(a)
		}
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *Store) recycleLocked(a *article) {
	s.removeLRULocked(a)
	if s.entries[a.id] == a {
		delete(s.entries, a.id)
	}
	if a.reserved != 0 {
		if s.closed {
			s.allocated -= a.reserved
		} else {
			s.free[len(a.data)] = append(s.free[len(a.data)], a.data)
		}
		s.used -= a.reserved
		a.data = nil
		a.reserved = 0
	}
}

func (s *Store) allocate(a *article, size int64) error {
	if size <= 0 || size > maxArticleBytes {
		return fmt.Errorf("%w: unsupported article size (maximum 16 MiB)", errInvalidArticle)
	}
	n := int(slabSize(size))
	s.mu.Lock()
	stop := context.AfterFunc(a.ctx, func() { s.mu.Lock(); s.cond.Broadcast(); s.mu.Unlock() })
	defer stop()
	defer s.mu.Unlock()
	if a.reserved != 0 {
		if int64(n) <= a.reserved {
			return nil
		}
		return fmt.Errorf("%w: changed yEnc article size during retry", errInvalidArticle)
	}
	for {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		budget := s.limit
		if a.speculative {
			budget = budget * 3 / 4
		}
		if s.used+int64(n) <= budget {
			break
		}
		if tail := s.lru.Back(); tail != nil {
			// Even speculative read-ahead evicts idle history before yielding.
			s.recycleLocked(tail.Value.(*article))
			continue
		}
		if a.speculative {
			return errPrefetchYield
		}
		s.cond.Wait()
	}
	if bufs := s.free[n]; len(bufs) > 0 {
		a.data = bufs[len(bufs)-1]
		s.free[n] = bufs[:len(bufs)-1]
	} else {
		// Free differently sized idle slabs before allocating. allocated includes
		// both cached and pooled buffers; it never exceeds the configured budget.
		// Only as many as needed: a volume's short last article must not throw
		// away every slab the ordinary ones are about to reuse.
		for k, bufs := range s.free {
			for len(bufs) > 0 && s.allocated+int64(n) > s.limit {
				bufs[len(bufs)-1] = nil
				bufs = bufs[:len(bufs)-1]
				s.allocated -= int64(k)
			}
			if len(bufs) == 0 {
				delete(s.free, k)
			} else {
				s.free[k] = bufs
			}
		}
		a.data = make([]byte, n)
		s.allocated += int64(n)
	}
	a.reserved = int64(n)
	s.used += int64(n)
	s.settleLocked(a)
	return nil
}

func (s *Store) fetch(a *article, speculative bool) {
	defer s.wg.Done()
	// The fetch owns this child context. Detach it after recording the result,
	// including confirmed misses, even when readers keep the completed slab.
	defer a.cancel()
	metaFn := func(m nntppool.YEncMeta) {
		size := m.PartSize
		if size == 0 && m.Part == 0 {
			size = m.FileSize
		}
		err := s.allocate(a, size)
		a.mu.Lock()
		if a.meta.FileSize != 0 && (a.meta.FileSize != m.FileSize || a.meta.PartBegin != m.PartBegin || a.meta.PartSize != m.PartSize) {
			err = fmt.Errorf("%w: article metadata changed during retry", errInvalidArticle)
		}
		a.meta = m
		if a.err == nil {
			a.err = err
		}
		a.cond.Broadcast()
		a.mu.Unlock()
	}
	var b *nntppool.ArticleBody
	var err error
	// The pool cannot replay a partially written io.Writer. Our shared slab can:
	// compare the published prefix and append only new bytes. This also recovers
	// live neighbours when a seek cancels a pipelined body on their connection.
	for attempt := 0; attempt < 3; {
		attemptCtx, cancelAttempt := context.WithCancel(a.ctx)
		started := time.Now()
		a.mu.Lock()
		a.written = 0
		a.attemptAt = started
		a.attemptCancel = cancelAttempt
		restarts := a.restarts
		a.mu.Unlock()
		writer := &attemptWriter{active: true, article: a, onMeta: metaFn}
		// A restarted read-ahead article has a reader waiting on it.
		if speculative && restarts == 0 {
			b, err = s.client.BodyStream(attemptCtx, a.id, writer, writer.metadata)
		} else {
			b, err = s.client.BodyStreamPriority(attemptCtx, a.id, writer, writer.metadata)
		}
		writer.seal()
		cancelAttempt()
		a.mu.Lock()
		a.attemptCancel = nil
		restarted := a.restarts != restarts
		// The pool already handles provider fallback for missing articles.
		// Replaying its terminal miss only repeats the same lookup.
		permanent := a.err != nil || permanentStreamFailure(err) != ""
		a.mu.Unlock()
		if err == nil {
			s.noteFetch(time.Since(started))
		}
		if err == nil || a.ctx.Err() != nil || permanent {
			break
		}
		if !restarted {
			attempt++ // A restart is no failure of the article, and has its own bound.
		}
	}
	a.mu.Lock()
	if a.err == nil {
		a.err = err
	}
	if a.err == nil && (b == nil || b.Encoding != nntppool.EncodingYEnc) {
		a.err = fmt.Errorf("%w: article is not yEnc encoded", errInvalidArticle)
	}
	if a.err == nil && b.ExpectedCRC != 0 && !b.CRCValid {
		a.err = fmt.Errorf("%w: article CRC mismatch", errInvalidArticle)
	}
	if a.err == nil {
		expected := a.meta.PartSize
		if expected == 0 {
			expected = a.meta.FileSize
		}
		if int64(a.ready) != expected || int64(a.written) != expected {
			a.err = fmt.Errorf("%w: short yEnc payload (%d/%d, attempt %d): %w", errInvalidArticle, a.ready, expected, a.written, io.ErrUnexpectedEOF)
		}
	}
	a.done = true
	a.doneAt = time.Now().UnixNano()
	a.cond.Broadcast()
	a.mu.Unlock()
	s.mu.Lock()
	s.settleLocked(a)
	missing := false
	if errors.Is(a.err, nntppool.ErrArticleNotFound) && a.ctx.Err() == nil {
		missing = !s.missing[a.id]
		s.missing[a.id] = true
	}
	if missing && s.onMissing != nil {
		go s.onMissing(a.id)
	}
	s.active--
	if a.refs == 0 {
		if a.err != nil || s.closed {
			s.recycleLocked(a)
		} else if a.lru == nil {
			s.pushLRULocked(a)
		}
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

// Reads are in order, so one connection that crawls holds back a whole window:
// everything after its article is downloaded and waits, every other connection
// goes idle, and the player's buffer drains. The pool only gives up on a
// connection that sends nothing at all, so an article a reader is waiting for
// that arrives far slower than its neighbours did is asked for again, on the
// priority lane. The bytes already published stay; the new attempt continues
// past them.
const (
	slowFetchMin     = 1500 * time.Millisecond // never give an attempt less than this
	slowFetchRecheck = 500 * time.Millisecond
	maxSlowRestarts  = 2
)

// noteFetch learns what a whole fetch normally takes, queueing included. On a
// saturated link every fetch is slow and so is the average: none is restarted.
func (s *Store) noteFetch(took time.Duration) {
	old := s.typicalFetch.Load()
	if old == 0 {
		s.typicalFetch.Store(int64(took))
		return
	}
	s.typicalFetch.Store(old + (int64(took)-old)/8) // A lost concurrent update is harmless.
}

// tooSlowLocked reports whether the running attempt should be given up: it had
// twice the usual time, and what is left would take longer than a new attempt.
// One that has sent nothing yet is the pool's to time out.
func (a *article) tooSlowLocked(now time.Time) bool {
	typical := time.Duration(a.store.typicalFetch.Load())
	if typical == 0 || a.attemptCancel == nil || a.written == 0 {
		return false
	}
	elapsed := now.Sub(a.attemptAt)
	if elapsed < max(slowFetchMin, 2*typical) {
		return false
	}
	expected := a.meta.PartSize
	if expected == 0 {
		expected = a.meta.FileSize
	}
	left := float64(expected-int64(a.written)) / float64(a.written) * float64(elapsed)
	return left > float64(max(typical, slowFetchRecheck))
}

// restartIfSlow runs from a reader's first wait until the article is done.
func (a *article) restartIfSlow() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.done || a.err != nil || a.ctx.Err() != nil || a.restarts >= maxSlowRestarts {
		return
	}
	if a.tooSlowLocked(time.Now()) {
		a.restarts++
		a.attemptCancel()
		a.attemptCancel = nil
	}
	time.AfterFunc(slowFetchRecheck, a.restartIfSlow)
}

func (a *article) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// nntppool owns cancellation/draining at the protocol layer. Never return a
	// writer error after its decoder modified the wire buffer in place: dropping
	// decoded bytes preserves framing until the pool abandons this response.
	if a.done || a.err != nil {
		return len(p), nil
	}
	if err := a.ctx.Err(); err != nil {
		a.err = err
		return len(p), nil
	}
	expected := a.meta.PartSize
	if expected == 0 {
		expected = a.meta.FileSize
	}
	if int64(len(p)) > expected-int64(a.written) {
		a.err = fmt.Errorf("%w: yEnc payload exceeds announced part size", errInvalidArticle)
		a.cond.Broadcast()
		return len(p), nil
	}
	if overlap := min(len(p), a.ready-a.written); overlap > 0 && !bytes.Equal(p[:overlap], a.data[a.written:a.written+overlap]) {
		a.err = fmt.Errorf("%w: article payload changed during retry", errInvalidArticle)
		a.cond.Broadcast()
		return len(p), nil
	}
	n := copy(a.data[a.written:], p)
	a.written += n
	a.ready = max(a.ready, a.written)
	a.cond.Broadcast()
	return n, nil
}

// WriteYEnc decodes the next of the body into the slab itself, which saves
// copying it there. Whatever Write would do more than copy, it leaves to Write:
// dropping what nobody wants any more, comparing what a retry sends again, and
// the last piece, whose encoded bytes may not fit though the decoded ones do.
func (a *article) WriteYEnc(chunk *nntppool.YEncChunk) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.done || a.err != nil || a.ctx.Err() != nil || a.written != a.ready || len(a.data)-a.written < chunk.Len() {
		return
	}
	expected := a.meta.PartSize
	if expected == 0 {
		expected = a.meta.FileSize
	}
	// Readers see only what is before ready, so bytes past it may be anything.
	n := chunk.DecodeInto(a.data[a.written:])
	if n == 0 {
		return
	}
	if int64(n) > expected-int64(a.written) {
		a.err = fmt.Errorf("%w: yEnc payload exceeds announced part size", errInvalidArticle)
		a.cond.Broadcast()
		return
	}
	a.written += n
	a.ready = a.written
	a.cond.Broadcast()
}

// awaitingHeader reports whether metadata would still wait for the yEnc header.
func (a *article) awaitingHeader() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.meta.FileSize == 0 && a.err == nil && !a.done
}

func (a *article) metadata(ctx context.Context) (nntppool.YEncMeta, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.meta.FileSize == 0 && a.err == nil && !a.done {
		stop := context.AfterFunc(ctx, func() { a.mu.Lock(); a.cond.Broadcast(); a.mu.Unlock() })
		defer stop()
	}
	for a.meta.FileSize == 0 && a.err == nil && !a.done && ctx.Err() == nil {
		a.cond.Wait()
	}
	if ctx.Err() != nil {
		return a.meta, ctx.Err()
	}
	if a.err != nil {
		return a.meta, a.err
	}
	if a.meta.FileSize <= 0 {
		return a.meta, fmt.Errorf("%w: missing yEnc layout", errInvalidArticle)
	}
	return a.meta, nil
}

func (a *article) readAt(ctx context.Context, p []byte, off int64) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	expected := a.meta.PartSize
	if expected == 0 {
		expected = a.meta.FileSize
	}
	// Do not report a complete segment until its trailer/CRC has arrived. Early
	// playback still consumes progressive chunks without waiting for the body.
	wait := func() bool {
		return !a.done && a.err == nil && (int64(a.ready) <= off || off+int64(len(p)) >= expected)
	}
	if wait() {
		if !a.watched {
			a.watched = true
			time.AfterFunc(slowFetchRecheck, a.restartIfSlow)
		}
		stop := context.AfterFunc(ctx, func() { a.mu.Lock(); a.cond.Broadcast(); a.mu.Unlock() })
		defer stop()
	}
	for wait() && ctx.Err() == nil {
		a.cond.Wait()
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if a.err != nil {
		return 0, a.err
	}
	if off < 0 {
		return 0, errors.New("negative article offset")
	}
	if off >= int64(a.ready) {
		return 0, io.EOF
	}
	return copy(p, a.data[off:a.ready]), nil
}

func (s *Store) Close() {
	s.mu.Lock()
	s.closed = true
	s.cancel()
	s.cond.Broadcast()
	s.mu.Unlock()
	s.wg.Wait()
	s.mu.Lock()
	for e := s.lru.Back(); e != nil; e = s.lru.Back() {
		s.recycleLocked(e.Value.(*article))
	}
	for size, slabs := range s.free {
		s.allocated -= int64(size * len(slabs))
	}
	s.free = nil
	nzb := s.nzb
	s.nzb = nil
	// Existing readers own their slabs until release. Closing a session can race
	// an HTTP response; never invalidate memory that response is still reading.
	s.mu.Unlock()
	if nzb != nil {
		nzb.Close()
	}
}

// missingIDs copies the articles found missing everywhere.
func (s *Store) missingIDs() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]bool, len(s.missing))
	for id := range s.missing {
		out[id] = true
	}
	return out
}

// forgetMissing lets ids be read again: a repair rebuilt them.
func (s *Store) forgetMissing(ids map[string]bool) {
	s.mu.Lock()
	for id := range ids {
		delete(s.missing, id)
		if a := s.entries[id]; a != nil {
			a.mu.Lock()
			failed := a.err != nil
			a.mu.Unlock()
			if failed {
				delete(s.entries, id)
			}
		}
	}
	s.mu.Unlock()
}
