package engine

import "testing"

func TestFitConnectionsScalesWindowToConnections(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cfg         Config
		connections int
		memoryCap   int64
		wantAhead   int
		wantCache   int64
	}{
		{"few connections keep profile", Config{}, 6, 96 << 20, 16, 64 << 20},
		{"two articles per connection", Config{}, 10, 96 << 20, 20, 64 << 20},
		{"48 connections balanced", Config{}, 48, 96 << 20, 96, 96 << 20},
		{"48 connections throughput", Config{Profile: "throughput"}, 48, 176 << 20, 96, 176 << 20},
		{"no memory cap", Config{}, 48, 0, 96, 192 << 20},
		{"explicit read-ahead kept", Config{ReadAhead: 8}, 48, 96 << 20, 8, 64 << 20},
		{"bounded", Config{}, 1000, 0, maxAutoReadAhead, maxAutoReadAhead << 20 * 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := tc.cfg.Tuning()
			if err != nil {
				t.Fatal(err)
			}
			got := base.FitConnections(tc.cfg, tc.connections, tc.memoryCap)
			if got.ReadAhead != tc.wantAhead || got.CacheBytes != tc.wantCache {
				t.Fatalf("ahead=%d cache=%d MiB, want %d and %d MiB", got.ReadAhead, got.CacheBytes>>20, tc.wantAhead, tc.wantCache>>20)
			}
			// The window the reader can fill must hold the whole read-ahead for
			// typical (~768 KiB) articles, or connections still sit idle.
			if tc.memoryCap == 0 || tc.memoryCap >= 128<<20 {
				if limit := (&Store{limit: got.CacheBytes}).readAheadLimit(); limit < int64(got.ReadAhead)*(768<<10) {
					t.Fatalf("window %d MiB cannot hold %d articles", limit>>20, got.ReadAhead)
				}
			}
		})
	}
}

func TestPrewarmFollowsConnectionCount(t *testing.T) {
	ps, err := Providers([]string{"nntps://u:p@news.example.test:563/48"}, Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ps[0].MinConnections != 48 {
		t.Fatalf("MinConnections=%d, want 48", ps[0].MinConnections)
	}
	ps, err = Providers([]string{"nntps://u:p@news.example.test:563/48"}, Config{ReadAhead: 8}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ps[0].MinConnections != 9 {
		t.Fatalf("explicit read-ahead: MinConnections=%d, want 9", ps[0].MinConnections)
	}
}
