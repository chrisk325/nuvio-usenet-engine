package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Features lists what this engine understands beyond protocol 1, in its readiness
// record. Older engines ignore unknown session settings, so the app sends a proxy
// only to an engine that names "nzbProxy" here.
var Features = []string{"nzbProxy", "dnsOverHttps", "par2Repair", "par2RepairWait", "matroskaHoleFill"}

// errNZBProxy reports that the configured NZB proxy could not be used. The
// download never falls back to a direct connection, which would show the
// indexer the device's own address.
var errNZBProxy = errors.New("could not download NZB through the indexer proxy")

var errInvalidNZBProxy = errors.New("invalid indexer proxy")

// parseNZBProxy validates the proxy the app configured for indexer traffic.
// Empty means no proxy. The URL may carry credentials, so no error repeats it.
func parseNZBProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\x00") {
		return nil, errInvalidNZBProxy
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return nil, errInvalidNZBProxy
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errInvalidNZBProxy
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, errInvalidNZBProxy
		}
	}
	return u, nil
}

// proxiedTargetAllowed applies the private-network policy to a target the proxy
// resolves. Its DNS answer cannot be seen here, so literal addresses and
// local-only names are what can be refused.
func proxiedTargetAllowed(u *url.URL, allowPrivate bool) bool {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return allowedAddress(ip, allowPrivate)
	}
	if allowPrivate {
		return true
	}
	if host == "localhost" || !strings.Contains(host, ".") {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// proxyGuard checks every request, redirects included, before the proxy sees
// it, and reports any failure to reach the proxy as errNZBProxy.
type proxyGuard struct {
	next         *http.Transport
	allowPrivate bool
}

func (g proxyGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if !proxiedTargetAllowed(req.URL, g.allowPrivate) {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errPrivateNetwork
	}
	resp, err := g.next.RoundTrip(req)
	if err != nil && isProxyFailure(err) {
		return nil, errNZBProxy
	}
	if err == nil && resp.StatusCode == http.StatusProxyAuthRequired {
		resp.Body.Close()
		return nil, errNZBProxy
	}
	return resp, err
}

func (g proxyGuard) CloseIdleConnections() { g.next.CloseIdleConnections() }

func isProxyFailure(err error) bool {
	if errors.Is(err, errNZBProxy) {
		return true
	}
	var op *net.OpError
	return errors.As(err, &op) && (op.Op == "proxyconnect" || strings.HasPrefix(op.Op, "socks"))
}

// nzbProxyHTTPClient sends NZB downloads through proxy. The proxy itself was
// set by the user, so it may be on their own network (a home box or a
// Tailscale address); link-local and metadata addresses stay refused.
func nzbProxyHTTPClient(base *http.Client, proxy *url.URL, allowPrivate bool) *http.Client {
	client := nzbHTTPClient(base, allowPrivate)
	t := client.Transport.(*http.Transport).Clone()
	t.Proxy = http.ProxyURL(proxy)
	// A refused CONNECT (403, 407, 502) is otherwise only its status text.
	t.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return errNZBProxy
		}
		return nil
	}
	proxyDial := guardedDial(true)
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := proxyDial(ctx, network, address)
		if err != nil {
			return nil, errNZBProxy
		}
		return conn, nil
	}
	client.Transport = proxyGuard{next: t, allowPrivate: allowPrivate}
	return client
}

// proxyClients keeps one client per proxy and policy so connections to the
// proxy are reused between sessions.
type proxyClients struct {
	mu      sync.Mutex
	clients map[string]*http.Client
}

func (p *proxyClients) get(base *http.Client, proxy *url.URL, allowPrivate bool) *http.Client {
	key := strconv.FormatBool(allowPrivate) + " " + proxy.String()
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.clients[key]; c != nil {
		return c
	}
	if p.clients == nil {
		p.clients = make(map[string]*http.Client)
	}
	// A changed proxy setting leaves the old entries unused; keep the map small.
	if len(p.clients) >= 4 {
		for k, c := range p.clients {
			c.CloseIdleConnections()
			delete(p.clients, k)
		}
	}
	c := nzbProxyHTTPClient(base, proxy, allowPrivate)
	p.clients[key] = c
	return c
}

func (p *proxyClients) closeIdle() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.clients {
		c.CloseIdleConnections()
	}
}
