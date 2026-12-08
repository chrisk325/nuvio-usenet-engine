package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/javi11/nntppool/v4"
)

type OpenRequest struct {
	// Present for ownership-aware clients. Empty retains no previous session.
	KeepSessionID *string `json:"keepSessionId,omitempty"`
	CacheScope    string  `json:"cacheScope,omitempty"`
	// The scope entries were written under before, adopted on a miss so an update re-downloads nothing.
	LegacyCacheScope string            `json:"legacyCacheScope,omitempty"`
	NZBURL           string            `json:"nzbUrl"`
	Servers          []string          `json:"servers"`
	Headers          map[string]string `json:"headers,omitempty"`
	Selection
	Config Config `json:"config"`
}

type Session struct {
	content   *Content
	store     *Store
	pool      interface{ Close() error }
	ctx       context.Context
	cancel    context.CancelFunc
	ahead     int
	subtitles []*File
	warmup    *startupWarmup
	trace     *startupTrace
	failure   streamFailure
	// The release's identity among repairs, and what repairing it takes.
	repairs   *repairManager
	repairKey string
	repair    atomic.Pointer[sessionRepair]
	// rewrite is how what the selected file lost to zeros is rewritten for its
	// player: as Matroska Voids, AVI JUNK chunks or MP4 filler frames.
	rewrite holeRewrite
}

// sessionRepair is what queueing a session's release for repair takes.
type sessionRepair struct {
	mu           sync.Mutex
	files        []*File
	providers    []nntppool.Provider
	priorities   []int
	allowPrivate bool
	room         int64
}

func (s *Session) Close() { s.cancel(); s.warmup.Close(); s.store.Close(); s.pool.Close() }

// A closed session leaves its article slabs and provider buffers as garbage, but
// an idle engine allocates nothing, so no GC runs and the pages stay resident
// while it waits. Return them once the last session is gone; the delay lets a
// response that still holds a slab finish first. The app starts the engine with
// GODEBUG=madvdontneed=1 so the returned pages leave its RSS at once.
const idleMemoryReleaseDelay = 2 * time.Second

type Server struct {
	ctx           context.Context
	token         string
	roots         *x509.CertPool
	base          *http.Client
	client        *http.Client
	privateClient *http.Client
	proxied       proxyClients
	mu            sync.Mutex
	sessions      map[string]*Session
	opening       bool
	nzbCache      *nzbCache
	pools         providerPools
	repairs       *repairManager
	// Tests replace these; production returns idle memory with debug.FreeOSMemory.
	idleMemoryDelay time.Duration
	freeOSMemory    func()
}

func NewServer(ctx context.Context, token string, roots *x509.CertPool, client *http.Client) *Server {
	return &Server{ctx: ctx, token: token, roots: roots, base: client, client: nzbHTTPClient(client, false), privateClient: nzbHTTPClient(client, true), sessions: make(map[string]*Session),
		idleMemoryDelay: idleMemoryReleaseDelay, freeOSMemory: debug.FreeOSMemory}
}

// Configure once before serving. The directory comes from the Android bootstrap,
// never from an addon URL or HTTP request.
func (s *Server) SetNZBCacheDir(dir string) {
	s.nzbCache = newNZBCache(dir)
	// Repairs keep rebuilt articles beside the NZB cache, not in it: turning
	// that cache off clears its folder.
	s.setRepairDir(filepath.Join(filepath.Dir(dir), "usenet-repair"))
}

func (s *Server) setRepairDir(dir string) {
	m := newRepairManager(s.ctx, &s.pools, dir)
	m.repaired = s.repaired
	s.repairs = m
}

// repaired lets the sessions playing a release read what a repair rebuilt.
func (s *Server) repaired(key string, ids []string) {
	rebuilt := make(map[string]bool, len(ids))
	for _, id := range ids {
		rebuilt[id] = true
	}
	s.mu.Lock()
	var sessions []*Session
	for _, v := range s.sessions {
		if v.repairKey == key {
			sessions = append(sessions, v)
		}
	}
	s.mu.Unlock()
	for _, v := range sessions {
		v.store.forgetMissing(rebuilt)
		v.store.holes.forget(func(f *File, i int) bool {
			f.mu.RLock()
			defer f.mu.RUnlock()
			return i < len(f.segments) && rebuilt[f.segments[i].id]
		})
		v.content.damageState().reset()
		v.failure.clearMissing()
	}
}

// awaitRepair queues the session's release for repair, if it needs one, and
// returns the repair's key while it is waiting or running; "" when no repair
// will rebuild what the session lacks, as when the release's last one failed.
func (s *Server) awaitRepair(v *Session) string {
	r := v.repair.Load()
	if r == nil {
		return ""
	}
	if st := s.repairs.state(v.repairKey); st != nil && !st.Finished {
		return v.repairKey
	}
	if !s.repairs.wants(v.repairKey) {
		return ""
	}
	r.mu.Lock()
	missing := v.store.missingIDs()
	if len(missing) > 0 && s.repairs.wants(v.repairKey) {
		if rel, err := snapshotRelease(r.files, missing); err == nil {
			s.repairs.enqueue(&repairTask{key: v.repairKey, rel: rel, providers: r.providers, priorities: r.priorities, allowPrivate: r.allowPrivate, room: r.room})
		}
	}
	r.mu.Unlock()
	if st := s.repairs.state(v.repairKey); st != nil && !st.Finished {
		return v.repairKey
	}
	return ""
}

// queueRepair queues the session's release for a PAR2 repair when it has
// articles missing everywhere and may be repaired.
func (s *Server) queueRepair(v *Session) {
	r := v.repair.Load()
	if r == nil || !s.repairs.wants(v.repairKey) || !r.mu.TryLock() {
		return
	}
	defer r.mu.Unlock()
	missing := v.store.missingIDs()
	if len(missing) == 0 || !s.repairs.wants(v.repairKey) {
		return
	}
	rel, err := snapshotRelease(r.files, missing)
	if err != nil {
		return
	}
	s.repairs.enqueue(&repairTask{key: v.repairKey, rel: rel, providers: r.providers, priorities: r.priorities, allowPrivate: r.allowPrivate, room: r.room})
}
func RandomToken() string {
	var b [24]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b[:])
}
func (s *Server) Close() {
	defer s.client.CloseIdleConnections()
	defer s.privateClient.CloseIdleConnections()
	defer s.proxied.closeIdle()
	s.mu.Lock()
	sessions := s.sessions
	s.sessions = make(map[string]*Session)
	s.mu.Unlock()
	for _, v := range sessions {
		v.Close()
	}
}

func (s *Server) releaseIdleMemory() {
	time.AfterFunc(s.idleMemoryDelay, func() {
		s.mu.Lock()
		idle := len(s.sessions) == 0 && !s.opening
		s.mu.Unlock()
		if idle && s.ctx.Err() == nil {
			s.freeOSMemory()
		}
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Control uses a bearer token; players use an unguessable capability path,
	// allowing both ExoPlayer and mpv to perform concurrent Range requests.
	if strings.HasPrefix(r.URL.Path, "/stream/") {
		s.stream(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/subtitle/") {
		s.subtitle(w, r)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")), []byte(s.token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/health" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"protocol":1,"ready":true}`)
	case r.URL.Path == "/sessions" && r.Method == http.MethodPost:
		s.open(w, r)
	case r.URL.Path == "/repairs" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"repairs": s.repairs.all(), "kept": s.repairs.keptCount()})
	case strings.HasPrefix(r.URL.Path, "/repairs/") && r.Method == http.MethodGet:
		st := s.repairs.state(strings.TrimPrefix(r.URL.Path, "/repairs/"))
		if st == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(st)
	case strings.HasPrefix(r.URL.Path, "/sessions/") && strings.HasSuffix(r.URL.Path, "/diagnostics") && r.Method == http.MethodGet:
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/sessions/"), "/diagnostics")
		s.mu.Lock()
		v := s.sessions[id]
		s.mu.Unlock()
		if v == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v.diagnostics())
	case strings.HasPrefix(r.URL.Path, "/sessions/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(r.URL.Path, "/sessions/")
		s.mu.Lock()
		v := s.sessions[id]
		delete(s.sessions, id)
		s.mu.Unlock()
		var reports []providerReport
		if v != nil {
			// Read before closing: the pool's clients may close with it.
			reports = v.providerReports()
			v.Close()
			s.releaseIdleMemory()
		}
		if len(reports) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"providers": reports})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) open(w http.ResponseWriter, r *http.Request) {
	trace := newStartupTrace()
	s.mu.Lock()
	if s.opening {
		s.mu.Unlock()
		http.Error(w, "playback session busy", http.StatusConflict)
		return
	}
	s.opening = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.opening = false; s.mu.Unlock() }()
	var req OpenRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid stream request", http.StatusBadRequest)
		return
	}
	// Reconcile even an open whose response/DELETE was lost. The explicitly
	// retained session continues playing; all other capabilities are abandoned.
	var abandoned []*Session
	s.mu.Lock()
	if req.KeepSessionID != nil {
		for id, session := range s.sessions {
			if id != *req.KeepSessionID {
				delete(s.sessions, id)
				abandoned = append(abandoned, session)
			}
		}
	}
	busy := len(s.sessions) >= 2
	s.mu.Unlock()
	for _, session := range abandoned {
		session.Close()
	}
	if busy {
		http.Error(w, "playback session busy", http.StatusConflict)
		return
	}
	t, err := req.Config.Tuning()
	if err != nil {
		w.Header().Set("X-Usenet-Failure", "configuration")
		http.Error(w, err.Error(), 400)
		return
	}
	proxy, err := parseNZBProxy(req.Config.NZBProxy)
	if err != nil {
		w.Header().Set("X-Usenet-Failure", "configuration")
		http.Error(w, err.Error(), 400)
		return
	}
	trace.mark("provider_setup_started")
	providers, priorities, err := ProvidersWithPriorities(req.Servers, req.Config, s.roots)
	if err != nil {
		w.Header().Set("X-Usenet-Failure", "provider")
		http.Error(w, err.Error(), 400)
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	// Cancelling the open HTTP request tears down its work. Once committed,
	// session lifetime is independent of this one request.
	stop := context.AfterFunc(r.Context(), cancel)
	pool, err := s.pools.acquireForRequest(s.ctx, ctx, providers, priorities, req.Config.AllowPrivateNetwork)
	if err != nil {
		stop()
		cancel()
		http.Error(w, "could not create NNTP pool", 502)
		return
	}
	t = t.FitConnections(req.Config, preferredConnections(providers, priorities), articleMemoryCap())
	var client bodyClient = pool
	if s.repairs != nil && s.repairs.local != nil {
		client = repairedClient{bodyClient: pool, local: s.repairs.local} // Rebuilt articles first.
	}
	store := NewStore(ctx, client, t.CacheBytes)
	store.holes = newHolePolicy(req.Config)
	pool.trace = trace
	v := &Session{store: store, pool: pool, ctx: ctx, cancel: cancel, ahead: t.ReadAhead, trace: trace, repairs: s.repairs}
	if req.Config.Par2Repair && s.repairs != nil {
		store.onMissing = func(string) { s.queueRepair(v) }
		if req.Config.Par2RepairWait {
			store.repairing = func(string) string { return s.awaitRepair(v) }
		}
	}
	trace.mark("pool_created")
	success := false
	defer func() {
		stop()
		if !success {
			v.Close()
		}
	}()
	var cache *nzbCache
	if req.Config.CacheNZB {
		cache = s.nzbCache
	}
	httpClient := s.client
	if req.Config.AllowPrivateNetwork {
		httpClient = s.privateClient
	}
	if proxy != nil {
		httpClient = s.proxied.get(s.base, proxy, req.Config.AllowPrivateNetwork)
	}
	files, err := fetchNZB(withDNSPreference(ctx, req.Config.DNSOverHTTPS), httpClient, req.NZBURL, req.Headers, store, req.Config.FastNZBFetch, cache, s.nzbCache, req.CacheScope, req.LegacyCacheScope, trace)
	trace.mark("nzb_loaded")
	if err == nil {
		v.repairKey = releaseKey(files)
		if req.Config.Par2Repair && releaseHasPar2(files) {
			v.repair.Store(&sessionRepair{files: files, providers: providers, priorities: priorities,
				allowPrivate: req.Config.AllowPrivateNetwork, room: t.CacheBytes / 2})
		}
	}
	if err == nil {
		trace.mark("selection_started")
		v.content, err = Select(ctx, files, req.Selection)
	}
	if err == nil {
		err = checkBlankContent(ctx, v.content)
	}
	if err == nil {
		c := v.content
		if req.Config.HoleFilling && (req.Config.MatroskaHoleFill == nil || *req.Config.MatroskaHoleFill) &&
			c.aes == nil && c.nested == nil {
			v.rewrite = holeRewriteFor(c.Name)
		}
	}
	trace.mark("content_selected")
	if err != nil {
		// Network errors can contain URLs/message IDs. Only our actionable
		// archive/selector errors are suitable for display or diagnostics.
		msg := "Usenet stream could not be opened"
		if errors.Is(err, errNZBProxy) {
			// The app names the proxy setting rather than the release.
			w.Header().Set("X-Usenet-Failure", "proxy")
			msg = err.Error()
		} else if errors.Is(err, errProviderAuthentication) || errors.Is(err, errProviderQuota) {
			w.Header().Set("X-Usenet-Failure", "provider")
			msg = err.Error()
		} else if errors.Is(err, ErrCompressedRAR) || errors.Is(err, ErrEncryptedRAR) || errors.Is(err, ErrCompressed7z) ||
			errors.Is(err, Err7zPasswordMissing) || errors.Is(err, Err7zWrongPassword) ||
			errors.Is(err, ErrRARPasswordMissing) || errors.Is(err, ErrRARWrongPassword) {
			msg = err.Error()
		} else if !strings.ContainsAny(err.Error(), "<>@") && !strings.Contains(err.Error(), "://") {
			msg = err.Error()
		}
		// A release that will fail the same way with these providers, named as a stream reports
		// it: the app remembers it and stops offering it first.
		if w.Header().Get("X-Usenet-Failure") == "" {
			if kind := permanentStreamFailure(err); kind != "" {
				w.Header().Set("X-Usenet-Failure", kind)
			}
		}
		// Articles missing everywhere may be rebuilt for the next try; the
		// release is copied before this session closes.
		s.queueRepair(v)
		// The app may wait for that repair and open again.
		if req.Config.Par2RepairWait && (errors.Is(err, errRepairing) || permanentStreamFailure(err) == "missing-article") {
			key := repairingKey(err)
			if key == "" {
				key = s.awaitRepair(v)
			}
			if key != "" {
				streamRepairing(w, key)
				return
			}
		}
		// This open never becomes a session that the app closes, so its providers'
		// counts, such as the articles they lacked, come with the failure.
		if reports := pool.providerReports(); len(reports) > 0 {
			if encoded, err := json.Marshal(map[string]any{"providers": reports}); err == nil {
				w.Header().Set("X-Usenet-Providers", string(encoded))
			}
		}
		http.Error(w, msg, http.StatusUnprocessableEntity)
		return
	}
	if !stop() || ctx.Err() != nil {
		return
	}
	v.subtitles = standaloneSubtitles(files, req.Selection)
	connections := 0
	for _, p := range providers {
		connections += p.Connections
	}
	v.startMKVWarmup(req.Config.FastMKVStartup, connections)
	if d := v.content.disc; d != nil {
		d.start(v.ctx) // Find the clips after the feature while it starts playing.
	}
	id := RandomToken()
	s.mu.Lock()
	s.sessions[id] = v
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	trace.mark("session_ready")
	answer := map[string]any{"id": id, "path": "/stream/" + id + "/" + streamPath(v.content.Name), "filename": v.content.Name, "size": v.content.Size, "subtitles": subtitleManifest(id, v.subtitles), "startup": trace.snapshot()}
	if v.repair.Load() != nil {
		answer["repair"] = v.repairKey // What GET /repairs/{key} reports on, should reads wait for it.
	}
	err = json.NewEncoder(w).Encode(answer)
	if err != nil {
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		return
	}
	success = true
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(405)
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/stream/"), "/", 2)
	s.mu.Lock()
	session := s.sessions[parts[0]]
	s.mu.Unlock()
	if session == nil {
		http.NotFound(w, r)
		return
	}
	if kind := session.failure.get(); kind != "" {
		streamHTTPError(w, kind, http.StatusGone)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(session.ctx, cancel)
	defer stop()
	if info := session.content.clipInfo; info != nil && len(parts) == 2 && strings.EqualFold(parts[1], clipInfoPath(session.content.Name)) {
		reader := info.Reader(ctx, 0)
		defer reader.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, path.Base(info.Name), time.Time{}, reader)
		return
	}
	if d := session.content.disc; d != nil && len(parts) == 2 && !strings.EqualFold(parts[1], streamPath(session.content.Name)) {
		// The disc's other files: its playlists, clips and their CLPI.
		if strings.EqualFold(strings.TrimSuffix(parts[1], "/"), "BDMV/PLAYLIST") {
			names, err := d.playlists(ctx, session.ctx)
			if err != nil {
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, discListing(names))
			return
		}
		if _, _, ok := discPath(parts[1]); ok {
			file, small, err := d.lookup(ctx, session.ctx, parts[1])
			if err != nil && ctx.Err() == nil {
				streamHTTPError(w, "temporary-read-error", http.StatusBadGateway)
				return
			}
			if small != nil {
				w.Header().Set("Content-Type", "application/octet-stream")
				http.ServeContent(w, r, path.Base(parts[1]), time.Time{}, bytes.NewReader(small))
				return
			}
			if file != nil {
				ahead := session.ahead
				if !isDiscClip(parts[1]) {
					ahead = 0 // A playlist or CLPI is read whole, once: no video read-ahead.
				}
				reader := file.Reader(ctx, ahead)
				reader.end = boundedRangeEnd(r)
				defer reader.Close()
				// A secondary clip can fail independently of the selected feature.
				serveMedia(w, r, path.Base(file.Name), reader, &streamFailure{})
				return
			}
		}
	}
	if len(parts) == 2 && len(parts[1]) > len("BDMV/") && strings.EqualFold(parts[1][:len("BDMV/")], "BDMV/") &&
		!strings.EqualFold(parts[1], streamPath(session.content.Name)) {
		http.NotFound(w, r) // Not a file of this disc, or not in the set.
		return
	}
	reader := session.content.Reader(ctx, session.ahead)
	reader.warmup = session.warmup
	reader.end = boundedRangeEnd(r)
	defer reader.Close()
	var served io.ReadSeeker = session.trace.reader(reader)
	served = session.rewriteReader(served)
	serveMedia(w, r, session.content.Name, served, &session.failure)
}

// rewriteReader serves the session's file through its hole rewriter, if any.
func (v *Session) rewriteReader(src io.ReadSeeker) io.ReadSeeker {
	c := v.content
	damage, size := c.damageState(), c.Size
	switch v.rewrite {
	case rewriteMatroska:
		return newVoidReader(src, damage, size)
	case rewriteAVI:
		return newRewriteReader(src, damage, size, func(start int64) holeRewriter {
			return newRiffFill(start, size, damage.aviMovi(), &damage.plan)
		})
	case rewriteMP4:
		index := func() *mp4Index {
			return damage.mp4Samples(func() (*mp4Index, error) {
				// Its own reader: the moov is never filled with zeros, and a probe never fills.
				r := c.Reader(v.ctx, 0)
				r.probe = true
				defer r.Close()
				return loadMP4Index(r, size)
			})
		}
		return newRewriteReader(src, damage, size, func(start int64) holeRewriter {
			return newMP4Fill(start, index)
		})
	}
	return src
}

// boundedRangeEnd is the exclusive end of a single bounded Range request
// ("bytes=a-b"), or 0. A player fetching in parallel chunks names each chunk's
// end; read-ahead past it would only duplicate the next chunk's request and
// hold store memory it needs. Open-ended, suffix and multiple ranges are not
// bounded here and keep the full read-ahead.
func boundedRangeEnd(r *http.Request) int64 {
	spec, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes=")
	if !ok || strings.Contains(spec, ",") {
		return 0
	}
	first, last, ok := strings.Cut(strings.TrimSpace(spec), "-")
	if !ok || first == "" || last == "" {
		return 0
	}
	start, err1 := strconv.ParseInt(strings.TrimSpace(first), 10, 64)
	end, err2 := strconv.ParseInt(strings.TrimSpace(last), 10, 64)
	if err1 != nil || err2 != nil || start < 0 || end < start || end == math.MaxInt64 {
		return 0
	}
	return end + 1
}

func serveMedia(w http.ResponseWriter, r *http.Request, name string, reader io.ReadSeeker, failure *streamFailure) {
	// ServeContent implements suffix, open-ended, multiple and unsatisfiable
	// ranges, HEAD, exact Content-Length and Content-Range semantics. Every
	// request has its own cursor; no player can mutate another reader's seek.
	w.Header().Set("Content-Type", "application/octet-stream")
	response := &deferredStreamResponse{ResponseWriter: w}
	tracked := &failureReader{ReadSeeker: reader, failure: failure, response: response}
	http.ServeContent(response, r, name, time.Time{}, tracked)
	if !response.committed && tracked.lastError() != nil {
		if key := repairingKey(tracked.lastError()); key != "" {
			streamRepairing(w, key)
			return
		}
		if kind := failure.get(); kind != "" {
			streamHTTPError(w, kind, http.StatusGone)
		} else {
			streamHTTPError(w, "temporary-read-error", http.StatusBadGateway)
		}
		return
	}
	response.commit()
}
