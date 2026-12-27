package engine

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math"
	"net"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/javi11/nntppool/v4"
)

// Zero overrides follow the profile/provider configuration. Memory is a hard
// article-buffer budget; Go's runtime memory limit is set separately by main.
type Config struct {
	Profile               string `json:"profile"`
	ReadAhead             int    `json:"readAhead"`
	MaxConnections        int    `json:"maxConnections"`
	FastMKVStartup        bool   `json:"fastMkvStartup"`
	FastNZBFetch          bool   `json:"fastNzbFetch"`
	CacheNZB              bool   `json:"cacheNzb"`
	AllowPrivateNetwork   bool   `json:"allowPrivateNetwork"`
	HoleFilling           bool   `json:"holeFilling"`
	MaxMissingArticles    int    `json:"maxMissingArticles"`
	MaxConsecutiveMissing int    `json:"maxConsecutiveMissing"`
	// Par2Repair rebuilds articles the providers have lost from the PAR2 files
	// posted with the release, in the background, once playback finds some
	// missing; rebuilt articles are kept on disk and read as if a provider had
	// them. Each repair downloads at least the release's full size.
	Par2Repair bool `json:"par2Repair,omitempty"`
	// Par2RepairWait, with Par2Repair, has a read that finds articles a repair
	// can rebuild answer "repairing" (HTTP 503, X-Usenet-Failure: repairing,
	// X-Usenet-Repair: the repair's key) instead of failing the session or
	// filling the hole: the app waits for GET /repairs/{key} to finish and reads
	// again. A repair that fails leaves reads to fail or fill as before.
	Par2RepairWait bool `json:"par2RepairWait,omitempty"`
	// MatroskaHoleFill rewrites the bytes hole filling gives a video file into
	// something its player skips, rather than zeros it may fail on: EBML Void
	// elements in Matroska, JUNK chunks in AVI, filler NAL units in place of an
	// MP4's damaged H.264 or HEVC frames. On unless set to false; it only matters
	// with HoleFilling. (Named for the format it first covered.)
	MatroskaHoleFill *bool `json:"matroskaHoleFill,omitempty"`
	// NZBProxy, when set, carries the NZB download (http, https, socks5 or socks5h URL,
	// credentials allowed), so the indexer sees the proxy's address. NNTP stays direct.
	NZBProxy string `json:"nzbProxy,omitempty"`
	// DNSOverHTTPS is the app's DNS provider (cloudflare, google, adguard or quad9),
	// asked first for NZB hosts. Empty or "system" keeps the system resolver first.
	DNSOverHTTPS string `json:"dnsOverHttps,omitempty"`
}

type Tuning struct {
	CacheBytes                              int64
	ReadAhead, Pipeline, DefaultConnections int
}

func (c Config) Tuning() (Tuning, error) {
	t := Tuning{64 << 20, 16, 4, 16}
	switch c.Profile {
	case "", "balanced":
	case "low-memory":
		t = Tuning{32 << 20, 8, 2, 8}
	case "throughput":
		t = Tuning{128 << 20, 32, 4, 32}
	default:
		return t, fmt.Errorf("unknown performance profile")
	}
	if c.ReadAhead < 0 || c.ReadAhead > 512 || c.MaxConnections < 0 || c.MaxConnections > 4096 {
		return t, fmt.Errorf("invalid Usenet settings")
	}
	if c.MaxMissingArticles < 0 || c.MaxMissingArticles > 50 || c.MaxConsecutiveMissing < 0 || c.MaxConsecutiveMissing > 10 {
		return t, fmt.Errorf("invalid hole filling limits")
	}
	if c.HoleFilling && c.MaxMissingArticles > 0 && c.MaxConsecutiveMissing > c.MaxMissingArticles {
		return t, fmt.Errorf("consecutive missing articles must not exceed the total limit")
	}
	if c.ReadAhead > 0 {
		t.ReadAhead = c.ReadAhead
	}
	return t, nil
}

// maxAutoReadAhead bounds the article window chosen from the connection count:
// two articles per connection for up to 128 connections, which at ~2 MiB of
// store each, uses up to the app's largest (512 MiB) memory target.
const maxAutoReadAhead = 256

// autoWindowPerConnection is how many read-ahead articles the automatic
// window keeps per provider connection. With one article per connection each
// socket sits idle for a full round trip between articles, so throughput is
// capped at connections x article size / time to first byte: 20 connections
// at a 2 s first byte deliver ~60 Mbps, under a UHD remux's bitrate. Two keep
// the next request queued on every connection (they pipeline), hiding the
// round trip; the store's byte limit still bounds the window.
const autoWindowPerConnection = 2

// FitConnections sizes the read-ahead window and article store to the
// connections the preferred providers actually allow. Each prefetched article
// occupies one connection, so a window of 16 articles can never use more than
// 16 sockets: a 48-connection account would run at a third of its speed. An
// explicit ReadAhead setting is kept as chosen. The store grows so the larger
// window still fits its speculative allowance, without exceeding memoryCap
// (0 means no cap beyond the profile's own budget).
func (t Tuning) FitConnections(cfg Config, connections int, memoryCap int64) Tuning {
	if cfg.ReadAhead == 0 && connections*autoWindowPerConnection > t.ReadAhead {
		t.ReadAhead = min(connections*autoWindowPerConnection, maxAutoReadAhead)
	}
	// Articles are normally under 1 MiB: budget 1 MiB each, twice over, so one
	// window fits readAheadLimit's share with room for demand reads.
	want := int64(t.ReadAhead) << 20 * 2
	if want > t.CacheBytes {
		if memoryCap > 0 {
			want = min(want, max(t.CacheBytes, memoryCap))
		}
		t.CacheBytes = max(t.CacheBytes, want)
	}
	return t
}

// preferredConnections totals the connections of the providers that serve
// articles first; lower-priority providers only take failover.
func preferredConnections(providers []nntppool.Provider, priorities []int) int {
	if len(priorities) == 0 {
		return 0
	}
	preferred := slices.Min(priorities)
	total := 0
	for i, p := range providers {
		if i < len(priorities) && priorities[i] == preferred {
			total += p.Connections
		}
	}
	return total
}

func Providers(servers []string, cfg Config, roots *x509.CertPool) ([]nntppool.Provider, error) {
	providers, _, err := ProvidersWithPriorities(servers, cfg, roots)
	return providers, err
}

// ProvidersWithPriorities is Providers plus each provider's priority. Both come
// from one parse of servers, so priorities[i] always belongs to providers[i].
func ProvidersWithPriorities(servers []string, cfg Config, roots *x509.CertPool) ([]nntppool.Provider, []int, error) {
	t, err := cfg.Tuning()
	if err != nil {
		return nil, nil, err
	}
	if len(servers) == 0 {
		return nil, nil, fmt.Errorf("the addon did not supply any Usenet servers")
	}
	if len(servers) > 64 {
		return nil, nil, fmt.Errorf("too many Usenet servers")
	}
	priorities, err := ProviderPriorities(servers)
	if err != nil {
		return nil, nil, err
	}
	preferred := slices.Min(priorities)
	urls := make([]*url.URL, len(servers))
	ports := make([]string, len(servers))
	allowances := make([]int, len(servers))
	for i, raw := range servers {
		u, e := url.Parse(raw)
		if e != nil || (u.Scheme != "nntp" && u.Scheme != "nntps") || u.Hostname() == "" {
			return nil, nil, fmt.Errorf("invalid Usenet server %d", i+1)
		}
		port := u.Port()
		if port == "" {
			if u.Scheme == "nntps" {
				port = "563"
			} else {
				port = "119"
			}
		}
		pn, e := strconv.Atoi(port)
		if e != nil || pn < 1 || pn > 65535 {
			return nil, nil, fmt.Errorf("invalid NNTP port")
		}
		connections := t.DefaultConnections
		if s := strings.Trim(u.Path, "/"); s != "" {
			connections, e = strconv.Atoi(s)
			if e != nil || connections < 1 || connections > 4096 {
				return nil, nil, fmt.Errorf("invalid NNTP connection allowance")
			}
		}
		urls[i], ports[i], allowances[i] = u, port, connections
	}
	if cfg.MaxConnections > 0 && cfg.MaxConnections < len(servers) {
		// Retain each provider for missing-article failover instead of silently removing backups.
		return nil, nil, fmt.Errorf("Max Connections must allow at least one per server")
	}
	shares := shareConnections(allowances, priorities, cfg.MaxConnections)
	// Keep as many sockets warm as the session's window will use; an automatic
	// window follows the connection count (see FitConnections).
	prewarm := t.ReadAhead
	if cfg.ReadAhead == 0 {
		prewarm = max(prewarm, min(slices.Max(shares), maxAutoReadAhead))
	}
	ps := make([]nntppool.Provider, 0, len(servers))
	total := 0
	for i, u := range urls {
		port, connections := ports[i], shares[i]
		// Drain an abandoned body of up to 1 MiB (an ordinary article)
		// instead of closing its socket. Providers keep counting a closed
		// socket for a moment, so the redials a seek caused across a whole
		// read-ahead window were refused as "too many connections" at the
		// account limit, and the pool then throttled itself for 30 s: tens of
		// seconds of stalled buffering. The store keeps the drained article.
		p := nntppool.Provider{
			Host: net.JoinHostPort(u.Hostname(), port), Name: fmt.Sprintf("server-%d", i+1),
			Connections: connections, Inflight: t.Pipeline, StreamInflight: t.Pipeline,
			MinConnections: min(connections, prewarm+1),
			SkipPing:       true, IdleTimeout: 45 * time.Second, StallTimeout: 12 * time.Second,
			AbortDrainBytes: 1 << 20,
			// "Too many connections" is usually the previous session's sockets, which
			// the provider still counts for a few seconds after an episode or source
			// change. The default held the new session to the few connections it
			// had by then for 30 s.
			ThrottleRestore: 10 * time.Second,
		}
		if priorities[i] > preferred {
			// Lower-priority providers only serve failover; do not hold idle sockets.
			p.MinConnections = 0
		}
		if u.User != nil {
			p.Auth.Username = u.User.Username()
			p.Auth.Password, _ = u.User.Password()
		}
		if strings.ContainsAny(p.Auth.Username+p.Auth.Password, "\r\n\x00") {
			return nil, nil, fmt.Errorf("invalid NNTP credentials")
		}
		if u.Scheme == "nntps" {
			p.TLSConfig = &tls.Config{ServerName: u.Hostname(), RootCAs: roots, MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(connections)}
		}
		p.Factory = providerDial(p.Host, p.TLSConfig, cfg.AllowPrivateNetwork)
		ps = append(ps, p)
		total += connections
		if total > 4096 {
			return nil, nil, fmt.Errorf("total NNTP connection allowance exceeds 4096")
		}
	}
	return ps, priorities, nil
}

// shareConnections fits per-provider allowances into the global limit (0 means
// none). The preferred tier takes it first, in list order. Every lower-priority
// provider keeps one connection for failover, plus whatever the preferred tier
// cannot use, in failover order. With a single tier this is an even split in
// list order. The caller guarantees limit >= len(allowances) when it is set.
func shareConnections(allowances, priorities []int, limit int) []int {
	shares := slices.Clone(allowances)
	if limit <= 0 {
		return shares
	}
	preferred := slices.Min(priorities)
	var front, backups []int
	for i, p := range priorities {
		if p == preferred {
			front = append(front, i)
		} else {
			backups = append(backups, i)
		}
	}
	slices.SortStableFunc(backups, func(a, b int) int { return cmp.Compare(priorities[a], priorities[b]) })
	budget := limit - len(backups)
	for n, i := range front {
		shares[i] = min(allowances[i], max(1, budget/(len(front)-n)))
		budget -= shares[i]
	}
	budget += len(backups)
	for n, i := range backups {
		shares[i] = min(allowances[i], max(1, budget/(len(backups)-n)))
		budget -= shares[i]
	}
	return shares
}

// ProviderPriorities reads each server's optional ?priority=N (0 when absent).
// Lower values are preferred; servers with equal values share article traffic.
func ProviderPriorities(servers []string) ([]int, error) {
	priorities := make([]int, len(servers))
	for i, raw := range servers {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid Usenet server %d", i+1)
		}
		if s := u.Query().Get("priority"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n > 99 {
				return nil, fmt.Errorf("invalid Usenet server priority")
			}
			priorities[i] = n
		}
	}
	return priorities, nil
}

// articleMemoryCap is how large a session's article store may grow when the
// connection count asks for a bigger window: the process memory limit less
// headroom for the runtime, NZB indexes and HTTP buffers. 0 when no limit is
// set (tests, desktop runs).
func articleMemoryCap() int64 {
	const headroom = 48 << 20
	limit := debug.SetMemoryLimit(-1)
	if limit == math.MaxInt64 || limit <= headroom {
		return 0
	}
	return limit - headroom
}
