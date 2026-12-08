package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNZBFetchErrorsNameTheCauseWithoutTheURL(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + listener.Addr().String() + "/api?t=get&apikey=secretkey"
	listener.Close()
	client := nzbHTTPClient(http.DefaultClient, true)
	defer client.CloseIdleConnections()
	_, err = FetchNZB(context.Background(), client, closed, nil, nil, false)
	if err == nil || err.Error() != "could not download NZB: the NZB server refused the connection" {
		t.Fatalf("refused connection: %v", err)
	}
	if strings.Contains(err.Error(), "secretkey") || strings.Contains(err.Error(), "://") {
		t.Fatalf("error repeats the URL: %v", err)
	}
}

func TestNZBFetchNamesASlowServer(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	base := *srv.Client()
	base.Timeout = 200 * time.Millisecond
	client := nzbHTTPClient(&base, true)
	defer client.CloseIdleConnections()
	_, err := FetchNZB(context.Background(), client, srv.URL+"/slow.nzb", nil, nil, false)
	if err == nil || err.Error() != "could not download NZB: the NZB server did not answer in time" {
		t.Fatalf("slow server: %v", err)
	}
}

func TestNZBClientWaitsForAddonsThatFetchFirst(t *testing.T) {
	base := &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 30 * time.Second}}
	client := nzbHTTPClient(base, false)
	if got := client.Transport.(*http.Transport).ResponseHeaderTimeout; got < 90*time.Second {
		t.Fatalf("NZB response header timeout = %v", got)
	}
	proxied := nzbProxyHTTPClient(base, mustParseURL(t, "http://proxy.example:8080"), false)
	if got := proxied.Transport.(proxyGuard).next.ResponseHeaderTimeout; got < 90*time.Second {
		t.Fatalf("proxied NZB response header timeout = %v", got)
	}
}

func TestNZBFetchFollowsHTTPSToHTTPRedirect(t *testing.T) {
	xml, _ := fixture([]inputFile{{"movie.mkv", payload(1024), nil}})
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			t.Error("addon header sent over HTTP")
		}
		io.WriteString(w, xml)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/release.nzb", http.StatusFound)
	}))
	defer secure.Close()
	client := nzbHTTPClient(secure.Client(), true)
	defer client.CloseIdleConnections()
	files, err := FetchNZB(context.Background(), client, secure.URL+"/get", map[string]string{"X-Api-Key": "secret"}, nil, false)
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%d err=%v", len(files), err)
	}
}

func TestNZBFetchKeepsCookiesAcrossItsRedirects(t *testing.T) {
	xml, _ := fixture([]inputFile{{"movie.mkv", payload(1024), nil}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil && c.Value == "ok" {
			io.WriteString(w, xml)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
		http.Redirect(w, r, r.URL.String(), http.StatusFound)
	}))
	defer srv.Close()
	client := nzbHTTPClient(srv.Client(), true)
	defer client.CloseIdleConnections()
	if _, err := FetchNZB(context.Background(), client, srv.URL+"/get", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if client.Jar != nil {
		t.Fatal("the shared client kept the download's cookies")
	}
}

func TestNZBFetchRetriesADroppedConnectionOnce(t *testing.T) {
	defer func(d time.Duration) { nzbRetryDelay = d }(nzbRetryDelay)
	nzbRetryDelay = time.Millisecond
	xml, _ := fixture([]inputFile{{"movie.mkv", payload(1024), nil}})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		io.WriteString(w, xml)
	}))
	defer srv.Close()
	client := nzbHTTPClient(srv.Client(), true)
	defer client.CloseIdleConnections()
	if _, err := FetchNZB(context.Background(), client, srv.URL+"/get", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestNZBFetchKeepsPolicyErrors(t *testing.T) {
	for _, want := range []error{errPrivateNetwork, errNZBProxy} {
		if got := nzbFetchError(context.Background(), &net.OpError{Op: "dial", Err: want}); !errors.Is(got, want) || got.Error() != want.Error() {
			t.Fatalf("%v became %v", want, got)
		}
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
