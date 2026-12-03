package engine

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseNZBProxy(t *testing.T) {
	for _, raw := range []string{"", "  "} {
		if u, err := parseNZBProxy(raw); u != nil || err != nil {
			t.Errorf("%q: %v %v", raw, u, err)
		}
	}
	for _, raw := range []string{"http://proxy.example:3128", "https://u:p@proxy.example", "socks5://100.64.1.2:1080", "socks5h://u:p@[fd00::1]:1080/"} {
		if u, err := parseNZBProxy(raw); u == nil || err != nil {
			t.Errorf("%q rejected: %v", raw, err)
		}
	}
	for _, raw := range []string{"proxy.example:3128", "ftp://proxy.example", "socks4://proxy.example", "http://", "http://proxy.example/path", "http://proxy.example?x=1",
		"http://proxy.example:0", "http://proxy.example:70000", "http://proxy\r\n.example"} {
		if _, err := parseNZBProxy(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
	_, err := parseNZBProxy("ftp://user:hunter2@proxy.example")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error repeats credentials: %v", err)
	}
}

func TestProxiedTargetPolicy(t *testing.T) {
	parse := func(raw string) *url.URL { u, _ := url.Parse(raw); return u }
	for _, raw := range []string{"http://127.0.0.1/", "http://10.0.0.2/", "http://localhost/", "http://nas.local/", "http://indexer/", "http://[::1]/", "http://169.254.169.254/"} {
		if proxiedTargetAllowed(parse(raw), false) {
			t.Errorf("public policy allowed %s", raw)
		}
	}
	if proxiedTargetAllowed(parse("http://169.254.169.254/"), true) {
		t.Error("metadata address allowed")
	}
	for _, raw := range []string{"http://10.0.0.2/", "http://nas.local/", "http://indexer/"} {
		if !proxiedTargetAllowed(parse(raw), true) {
			t.Errorf("self-hosted policy refused %s", raw)
		}
	}
	if !proxiedTargetAllowed(parse("https://api.indexer.example/api"), false) {
		t.Error("public indexer refused")
	}
}

func proxyClient(t *testing.T, base *http.Client, raw string, allowPrivate bool) *http.Client {
	t.Helper()
	u, err := parseNZBProxy(raw)
	if err != nil {
		t.Fatal(err)
	}
	c := nzbProxyHTTPClient(base, u, allowPrivate)
	t.Cleanup(c.CloseIdleConnections)
	return c
}

// An HTTP proxy receives the plain-HTTP download in absolute form, with its credentials.
func TestNZBDownloadUsesHTTPProxy(t *testing.T) {
	var seen atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.URL.String() + " " + r.Header.Get("Proxy-Authorization") + " " + r.Header.Get("User-Agent"))
		io.WriteString(w, nzbTestPlain)
	}))
	defer proxy.Close()
	u, _ := url.Parse(proxy.URL)
	u.User = url.UserPassword("me", "pw")
	client := proxyClient(t, http.DefaultClient, u.String(), false)
	files, err := FetchNZB(context.Background(), client, "http://indexer.example/getnzb?id=1&apikey=k", map[string]string{"User-Agent": "Nuvio/test"}, nil, false)
	if err != nil || len(files) == 0 {
		t.Fatalf("download: %v", err)
	}
	want := "http://indexer.example/getnzb?id=1&apikey=k Basic " + base64.StdEncoding.EncodeToString([]byte("me:pw")) + " Nuvio/test"
	if got, _ := seen.Load().(string); got != want {
		t.Fatalf("proxy saw %q", got)
	}
}

// HTTPS indexers are reached with CONNECT; TLS is still verified end to end.
func TestNZBDownloadTunnelsHTTPSThroughProxy(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, nzbTestPlain) }))
	defer target.Close()
	var tunnels atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "example.com:443" {
			http.Error(w, "unexpected", 400)
			return
		}
		tunnels.Add(1)
		upstream, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			http.Error(w, "dial", 502)
			return
		}
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { io.Copy(upstream, conn); upstream.Close() }()
		io.Copy(conn, upstream)
		conn.Close()
	}))
	defer proxy.Close()
	client := proxyClient(t, target.Client(), proxy.URL, false)
	files, err := FetchNZB(context.Background(), client, "https://example.com/getnzb?id=1", nil, nil, true)
	if err != nil || len(files) == 0 || tunnels.Load() != 1 {
		t.Fatalf("tunnel: %v, %d tunnels", err, tunnels.Load())
	}
}

// A minimal SOCKS5 server without authentication: the target name reaches the proxy.
func TestNZBDownloadUsesSOCKS5Proxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, nzbTestPlain) }))
	defer target.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var asked atomic.Value
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				head := make([]byte, 2)
				io.ReadFull(r, head)
				io.ReadFull(r, make([]byte, head[1]))
				conn.Write([]byte{5, 0})
				req := make([]byte, 4)
				io.ReadFull(r, req)
				if req[3] != 3 { // domain name
					return
				}
				n, _ := r.ReadByte()
				name := make([]byte, n)
				io.ReadFull(r, name)
				port := make([]byte, 2)
				io.ReadFull(r, port)
				asked.Store(string(name) + ":" + strconv.Itoa(int(binary.BigEndian.Uint16(port))))
				upstream, err := net.Dial("tcp", target.Listener.Addr().String())
				if err != nil {
					return
				}
				defer upstream.Close()
				conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go io.Copy(upstream, r)
				io.Copy(conn, upstream)
			}()
		}
	}()
	client := proxyClient(t, http.DefaultClient, "socks5h://"+ln.Addr().String(), false)
	files, err := FetchNZB(context.Background(), client, "http://indexer.example/getnzb?id=2", nil, nil, false)
	if err != nil || len(files) == 0 {
		t.Fatalf("socks download: %v", err)
	}
	if got, _ := asked.Load().(string); got != "indexer.example:80" {
		t.Fatalf("proxy asked for %q", got)
	}
}

// An unreachable proxy fails the download; it never falls back to a direct connection.
func TestNZBProxyFailureDoesNotFallBack(t *testing.T) {
	var direct atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { direct.Add(1); io.WriteString(w, nzbTestPlain) }))
	defer target.Close()
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	for _, scheme := range []string{"http", "socks5"} {
		client := proxyClient(t, http.DefaultClient, scheme+"://"+closed, true)
		_, err := FetchNZB(context.Background(), client, target.URL, nil, nil, false)
		if !errors.Is(err, errNZBProxy) {
			t.Errorf("%s: %v", scheme, err)
		}
	}
	if direct.Load() != 0 {
		t.Fatal("download bypassed the proxy")
	}
}

func TestNZBProxyAuthenticationFailure(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer proxy.Close()
	client := proxyClient(t, http.DefaultClient, proxy.URL, false)
	if _, err := FetchNZB(context.Background(), client, "http://indexer.example/getnzb", nil, nil, false); !errors.Is(err, errNZBProxy) {
		t.Fatalf("plain: %v", err)
	}
	if _, err := FetchNZB(context.Background(), client, "https://indexer.example/getnzb", nil, nil, false); !errors.Is(err, errNZBProxy) {
		t.Fatalf("tunnel: %v", err)
	}
}

// Without Allow self-hosted servers, a proxy may not be used to reach a private target.
func TestNZBProxyKeepsPrivateNetworkPolicy(t *testing.T) {
	var calls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://192.168.1.10/nzb", http.StatusFound)
			return
		}
		io.WriteString(w, nzbTestPlain)
	}))
	defer proxy.Close()
	client := proxyClient(t, http.DefaultClient, proxy.URL, false)
	if _, err := FetchNZB(context.Background(), client, "http://127.0.0.1:9/nzb", nil, nil, false); !errors.Is(err, errPrivateNetwork) {
		t.Fatalf("literal: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("private target reached the proxy")
	}
	if _, err := FetchNZB(context.Background(), client, "http://indexer.example/redirect", nil, nil, false); !errors.Is(err, errPrivateNetwork) {
		t.Fatalf("redirect: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("redirect target reached the proxy: %d", calls.Load())
	}
}

func TestServerReusesProxyClients(t *testing.T) {
	s := NewServer(context.Background(), "t", nil, http.DefaultClient)
	defer s.Close()
	a := s.proxied.get(s.base, mustURL("http://p.example:1"), false)
	if s.proxied.get(s.base, mustURL("http://p.example:1"), false) != a || s.proxied.get(s.base, mustURL("http://p.example:1"), true) == a {
		t.Fatal("proxy clients not keyed by proxy and policy")
	}
}

func mustURL(raw string) *url.URL { u, _ := url.Parse(raw); return u }
