package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNZBDownloadNamesWhatCameInstead(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"<!DOCTYPE html>\n<html><head><title>Sign in</title></head><body></body></html>",
			"invalid NZB root: the NZB link returned a web page, such as a login page from a proxy in front of the server"},
		{`<?xml version="1.0" encoding="UTF-8"?><error code="429" description="Request limit reached"/>`,
			"invalid NZB root: the indexer refused the download: Request limit reached (code 429)"},
		{`<error code="100" description="Bad key at https://x.example/api?apikey=&lt;secret&gt; for a@b"/>`,
			"invalid NZB root: the indexer refused the download: Bad key at https x.example/api?apikey=secret for ab (code 100)"},
		{`<rss version="2.0"><channel/></rss>`,
			`invalid NZB root: the NZB link returned a "rss" document instead of an NZB`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, tc.body) }))
		client := nzbHTTPClient(srv.Client(), true)
		for _, fast := range []bool{false, true} {
			_, err := FetchNZB(context.Background(), client, srv.URL+"/get", nil, nil, fast)
			if err == nil || err.Error() != tc.want {
				t.Errorf("fast=%v body %q: %v", fast, tc.body[:20], err)
			}
			if err != nil && (strings.ContainsAny(err.Error(), "<>@") || strings.Contains(err.Error(), "://")) {
				t.Errorf("reason would be hidden from the app: %v", err)
			}
		}
		client.CloseIdleConnections()
		srv.Close()
	}
}
