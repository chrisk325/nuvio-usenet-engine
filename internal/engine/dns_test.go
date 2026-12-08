package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDoH answers A queries for the names in [known] and NXDOMAIN otherwise.
func fakeDoH(t *testing.T, known map[string]netip.Addr, queries *atomic.Int32) (*httptest.Server, *nzbResolver) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		packed, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		var query dnsmessage.Message
		if err != nil || r.URL.Path != "/dns-query" || query.Unpack(packed) != nil || len(query.Questions) != 1 {
			http.Error(w, "bad query", 400)
			return
		}
		q := query.Questions[0]
		answer := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions}
		ip, ok := known[strings.TrimSuffix(q.Name.String(), ".")]
		if !ok {
			answer.RCode = dnsmessage.RCodeNameError
		} else if q.Type == dnsmessage.TypeA {
			answer.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: ip.As4()},
			}}
		}
		out, _ := answer.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	t.Cleanup(srv.Close)
	endpoint := dohEndpoint{host: "doh.test", bootstrap: []string{srv.Listener.Addr().String()}}
	resolver := &nzbResolver{
		endpoints: map[string]dohEndpoint{"cloudflare": endpoint},
		fallback:  []string{"cloudflare"},
	}
	resolver.client = func(dohEndpoint) *http.Client {
		client := srv.Client()
		transport := client.Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.ServerName = "example.com" // httptest's certificate
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		return &http.Client{Transport: transport}
	}
	return srv, resolver
}

// notFoundDirect stands for a system resolver that does not know [host].
func notFoundDirect(host string, allowPrivate bool) func(context.Context, string, string) (net.Conn, error) {
	guarded := guardedDial(allowPrivate)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if h, _, _ := net.SplitHostPort(address); h == host {
			return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
		}
		return guarded(ctx, network, address)
	}
}

func nzbServer(t *testing.T) *httptest.Server {
	xml, _ := fixture([]inputFile{{"movie.mkv", payload(1024), nil}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, xml) }))
	t.Cleanup(srv.Close)
	return srv
}

func clientWith(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	client := nzbHTTPClient(http.DefaultClient, true)
	client.Transport.(*http.Transport).DialContext = dial
	return client
}

func TestNZBHostTheSystemCannotFindIsLookedUpOverHTTPS(t *testing.T) {
	nzb := nzbServer(t)
	var queries atomic.Int32
	_, resolver := fakeDoH(t, map[string]netip.Addr{"indexer.example": netip.MustParseAddr("127.0.0.1")}, &queries)
	_, port, _ := net.SplitHostPort(nzb.Listener.Addr().String())
	client := clientWith(nzbDial(true, resolver, notFoundDirect("indexer.example", true)))
	defer client.CloseIdleConnections()
	files, err := FetchNZB(context.Background(), client, "http://indexer.example:"+port+"/get", nil, nil, false)
	if err != nil || len(files) != 1 || queries.Load() == 0 {
		t.Fatalf("files=%d queries=%d err=%v", len(files), queries.Load(), err)
	}
}

func TestNZBHostUnknownEverywhereStillReportsNotFound(t *testing.T) {
	var queries atomic.Int32
	_, resolver := fakeDoH(t, nil, &queries)
	client := clientWith(nzbDial(true, resolver, notFoundDirect("gone.example", true)))
	defer client.CloseIdleConnections()
	_, err := FetchNZB(context.Background(), client, "http://gone.example/get", nil, nil, false)
	if err == nil || err.Error() != "could not download NZB: gone.example does not exist in public DNS either; the addon links to a name only its own network knows" || queries.Load() == 0 {
		t.Fatalf("queries=%d err=%v", queries.Load(), err)
	}
}

func TestNZBLocalNamesAreNotSentToPublicDNS(t *testing.T) {
	var queries atomic.Int32
	_, resolver := fakeDoH(t, nil, &queries)
	client := clientWith(nzbDial(true, resolver, notFoundDirect("aiostreams", true)))
	defer client.CloseIdleConnections()
	_, err := FetchNZB(context.Background(), client, "http://aiostreams:3000/get", nil, nil, false)
	if err == nil || queries.Load() != 0 || err.Error() != "could not download NZB: aiostreams is a local name that only the addon's own network knows" {
		t.Fatalf("queries=%d err=%v", queries.Load(), err)
	}
}

func TestNZBHostUsesTheAppsDNSProviderFirst(t *testing.T) {
	nzb := nzbServer(t)
	var queries atomic.Int32
	_, resolver := fakeDoH(t, map[string]netip.Addr{"indexer.example": netip.MustParseAddr("127.0.0.1")}, &queries)
	_, port, _ := net.SplitHostPort(nzb.Listener.Addr().String())
	var systemAsked atomic.Bool
	direct := notFoundDirect("indexer.example", true)
	client := clientWith(nzbDial(true, resolver, func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(address, "indexer.example") {
			systemAsked.Store(true)
		}
		return direct(ctx, network, address)
	}))
	defer client.CloseIdleConnections()
	ctx := withDNSPreference(context.Background(), "cloudflare")
	if _, err := FetchNZB(ctx, client, "http://indexer.example:"+port+"/get", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if systemAsked.Load() || queries.Load() == 0 {
		t.Fatalf("system asked=%v queries=%d", systemAsked.Load(), queries.Load())
	}
}

func TestNZBAddressesFromDNSOverHTTPSKeepThePrivateNetworkPolicy(t *testing.T) {
	nzb := nzbServer(t)
	var queries atomic.Int32
	_, resolver := fakeDoH(t, map[string]netip.Addr{"indexer.example": netip.MustParseAddr("127.0.0.1")}, &queries)
	_, port, _ := net.SplitHostPort(nzb.Listener.Addr().String())
	client := clientWith(nzbDial(false, resolver, notFoundDirect("indexer.example", false)))
	defer client.CloseIdleConnections()
	_, err := FetchNZB(context.Background(), client, "http://indexer.example:"+port+"/get", nil, nil, false)
	if !errors.Is(err, errPrivateNetwork) {
		t.Fatalf("err=%v", err)
	}
}

func TestDNSPreferenceIgnoresUnknownProviders(t *testing.T) {
	for _, name := range []string{"", "system", "https://evil.example/dns-query"} {
		if got := dnsPreference(withDNSPreference(context.Background(), name)); got != "" {
			t.Fatalf("%q kept as %q", name, got)
		}
	}
	if got := dnsPreference(withDNSPreference(context.Background(), "quad9")); got != "quad9" {
		t.Fatal(got)
	}
}

func TestNZBLookupSaysWhenDNSOverHTTPSCouldNotBeReached(t *testing.T) {
	var queries atomic.Int32
	srv, resolver := fakeDoH(t, nil, &queries)
	srv.Close()
	client := clientWith(nzbDial(true, resolver, notFoundDirect("blocked.example", true)))
	defer client.CloseIdleConnections()
	_, err := FetchNZB(context.Background(), client, "http://blocked.example/get", nil, nil, false)
	want := "could not download NZB: blocked.example was not found, and DNS over HTTPS could not be reached to check it"
	if err == nil || err.Error() != want {
		t.Fatalf("err=%v", err)
	}
}
