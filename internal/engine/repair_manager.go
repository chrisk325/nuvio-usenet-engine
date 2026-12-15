package engine

// Repairs from releases' PAR2 sets, run one at a time in the background:
// queued when playback finds articles lost and the release has a PAR2 set.
// A repair holds its own provider lease, so it carries on after the session
// that found the damage closes, for as long as the engine runs.
//
// Follows AIOStreams' engine (crates/engine/src/serve/usenet/repairs.rs,
// AGPL-3.0; see NOTICE.md): a release is queued again only after its last
// repair succeeded and new damage turned up, never after one failed.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"

	"github.com/javi11/nntppool/v4"
)

type repairState struct {
	Progress RepairProgress `json:"progress"`
	Queued   bool           `json:"queued"`
	Finished bool           `json:"finished"`
	OK       bool           `json:"ok"`
	Error    string         `json:"error,omitempty"`
	Result   *repairResult  `json:"result,omitempty"`
	cancel   context.CancelFunc
	// job, while it runs: its counts are read live.
	job *repairJob
}

// repairTask is what a session hands the queue: its release, copied, and the
// providers to read it from.
type repairTask struct {
	key          string
	rel          *repairRelease
	providers    []nntppool.Provider
	priorities   []int
	allowPrivate bool
	// room is what the repair's rows may hold: half the session's memory setting.
	room int64
}

type repairManager struct {
	ctx     context.Context
	pools   *providerPools
	local   *repairedStore
	staging string
	mu      sync.Mutex
	states  map[string]*repairState
	queue   chan *repairTask
	once    sync.Once
	// repaired is told the ids a finished repair rebuilt.
	repaired func(key string, ids []string)
}

func newRepairManager(ctx context.Context, pools *providerPools, dir string) *repairManager {
	m := &repairManager{ctx: ctx, pools: pools, states: make(map[string]*repairState), queue: make(chan *repairTask, 16)}
	if dir != "" {
		m.staging = filepath.Join(dir, "rebuilding")
		// What repairs stopped part way had staged.
		os.RemoveAll(m.staging)
		m.local = openRepairedStore(filepath.Join(dir, "repairs"), repairedStoreLimit)
	}
	return m
}

// releaseKey names a release by its articles.
func releaseKey(files []*File) string {
	h := sha256.New()
	for _, f := range files {
		if f.damaged != nil {
			continue
		}
		f.mu.RLock()
		if len(f.segments) > 0 {
			h.Write([]byte(f.segments[0].id))
		} else {
			h.Write([]byte(f.Name))
		}
		f.mu.RUnlock()
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// wants reports whether key may be queued: never repaired, or its last
// repair succeeded and this is new damage.
func (m *repairManager) wants(key string) bool {
	if m == nil || m.local == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[key]
	return st == nil || (st.Finished && st.OK)
}

// enqueue queues a release's repair; false when one is waiting or running, or
// its last failed.
func (m *repairManager) enqueue(t *repairTask) bool {
	m.mu.Lock()
	st := m.states[t.key]
	if st != nil && !(st.Finished && st.OK) {
		m.mu.Unlock()
		return false
	}
	m.states[t.key] = &repairState{Queued: true, Progress: RepairProgress{Stage: RepairRecovery}}
	m.mu.Unlock()
	m.once.Do(func() { go m.run() })
	select {
	case m.queue <- t:
		return true
	default:
		m.finish(t.key, nil, errRepairStopped)
		return false
	}
}

func (m *repairManager) state(key string) *repairState {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if st := m.states[key]; st != nil {
		c := st.snapshot()
		return &c
	}
	return nil
}

func (m *repairManager) all() map[string]repairState {
	out := make(map[string]repairState)
	if m == nil {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, st := range m.states {
		out[k] = st.snapshot()
	}
	return out
}

// stop stops the repair of key, waiting or running.
func (m *repairManager) stop(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[key]
	if st == nil || st.Finished {
		return false
	}
	if st.cancel != nil {
		st.cancel()
	}
	st.Queued = false
	st.Finished, st.OK, st.Error = true, false, errRepairStopped.Error()
	return true
}

func (m *repairManager) run() {
	for {
		select {
		case <-m.ctx.Done():
			return
		case t := <-m.queue:
			m.repair(t)
		}
	}
}

func (m *repairManager) repair(t *repairTask) {
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()
	m.mu.Lock()
	st := m.states[t.key]
	if st == nil || st.Finished { // Stopped while it waited.
		m.mu.Unlock()
		return
	}
	job := &repairJob{ctx: ctx, rel: t.rel, window: repairWindow, progress: func(p RepairProgress) {
		m.mu.Lock()
		if st := m.states[t.key]; st != nil && !st.Finished {
			st.Progress = p
		}
		m.mu.Unlock()
	}}
	// It names its first step as it leaves the queue.
	job.last = RepairProgress{Stage: RepairRecovery, Step: RepairStepConnecting}
	st.Queued, st.cancel, st.job, st.Progress = false, cancel, job, job.last
	m.mu.Unlock()
	lease, err := m.pools.acquireForRequest(m.ctx, ctx, t.providers, t.priorities, t.allowPrivate)
	if err != nil {
		m.finish(t.key, nil, err)
		return
	}
	defer lease.Close()
	job.fetch = lease
	// The census of every article runs inside run, only when the narrow read
	// can't do without it.
	// The engine logs nothing (its output can name releases); the outcome is
	// in the session diagnostics and GET /repairs.
	result, err := job.run(t.room, m.staging, t.key, m.local.put)
	m.finish(t.key, result, err)
}

// snapshot is st to hand out, its counts read live; under the manager's lock.
func (st *repairState) snapshot() repairState {
	c := *st
	c.cancel, c.job = nil, nil
	if st.job != nil {
		c.Progress = st.job.live(c.Progress)
	}
	return c
}

func (m *repairManager) finish(key string, result *repairResult, err error) {
	m.mu.Lock()
	st := m.states[key]
	if st != nil && !st.Finished {
		if st.job != nil {
			st.Progress = st.job.live(st.Progress)
		}
		st.Queued, st.Finished, st.OK, st.Result, st.cancel, st.job = false, true, err == nil, result, nil, nil
		if err != nil {
			st.Error = err.Error()
		}
	}
	m.mu.Unlock()
	if err == nil && result != nil && len(result.rebuilt) > 0 && m.repaired != nil {
		m.repaired(key, result.rebuilt)
	}
}

func (m *repairManager) keptCount() int {
	if m == nil {
		return 0
	}
	return m.local.count()
}
