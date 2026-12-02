package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validSnap() *Snapshot {
	return &Snapshot{
		Version: 3,
		NodeID:  "nd_test",
		Listeners: []Listener{{
			ID:       "lsn_443",
			Bind:     "0.0.0.0",
			Port:     443,
			Protocol: "tcp",
			Routes: []Route{
				{
					ID:     "rule_a",
					Match:  Match{Type: "sni_exact", Value: "A.Example.com."},
					Target: Target{Host: "203.0.113.10", Port: 443},
				},
				{
					ID:     "rule_fb",
					Match:  Match{Type: "fallback"},
					Target: Target{Host: "203.0.113.10", Port: 8443, IP: "v4"},
					Limits: Limits{UpBps: 1024, QuotaBytes: 100, ResetID: 2, MaxConns: 10},
				},
			},
		}},
	}
}

func TestNormalizeValidateHashRoundTrip(t *testing.T) {
	s := validSnap()
	s.Normalize()
	if s.Listeners[0].Routes[0].Match.Value != "a.example.com" {
		t.Fatalf("normalize: %#v", s.Listeners[0].Routes[0].Match)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	h, err := CanonicalHash(*s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "sha256:") || len(h) != len("sha256:")+64 {
		t.Fatalf("hash %s", h)
	}
	h2, err := CanonicalHash(*s)
	if err != nil || h2 != h {
		t.Fatalf("unstable hash %s %s", h, h2)
	}
	s.Hash = h
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	if err := SaveAtomic(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Hash != h || loaded.Version != 3 {
		t.Fatalf("loaded %#v", loaded)
	}
	// Hand edit with an empty hash is accepted and rehashed.
	loaded.Hash = ""
	loaded.Version = 4
	if err := SaveAtomic(path, loaded); err != nil {
		t.Fatal(err)
	}
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Hash == "" || again.Version != 4 {
		t.Fatalf("rehash %#v", again)
	}
	again.Hash = "sha256:dead"
	if err := SaveAtomic(path, again); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected mismatch, got %v", err)
	}
}

func TestRejectAmbiguousRoutes(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Snapshot)
	}{
		{"any plus sni", func(s *Snapshot) {
			s.Listeners[0].Routes = append(s.Listeners[0].Routes, Route{
				ID: "any", Match: Match{Type: "any"}, Target: Target{Host: "1.1.1.1", Port: 1},
			})
		}},
		{"udp sni", func(s *Snapshot) {
			s.Listeners[0].Protocol = "udp"
		}},
		{"two fallback", func(s *Snapshot) {
			s.Listeners[0].Routes = append(s.Listeners[0].Routes, Route{
				ID: "fb2", Match: Match{Type: "fallback"}, Target: Target{Host: "1.1.1.1", Port: 9},
			})
		}},
		{"port zero", func(s *Snapshot) { s.Listeners[0].Port = 0 }},
		{"dup sni", func(s *Snapshot) {
			s.Listeners[0].Routes[1].Match = Match{Type: "sni_exact", Value: "a.example.com"}
			s.Listeners[0].Routes[1].ID = "other"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validSnap()
			tc.mut(s)
			s.Normalize()
			if err := s.Validate(); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestSuffixNormalize(t *testing.T) {
	s := &Snapshot{Version: 1, Listeners: []Listener{{
		ID: "l", Bind: "127.0.0.1", Port: 443, Protocol: "tcp",
		Routes: []Route{{
			ID: "s", Match: Match{Type: "sni_suffix", Value: "*.Example.COM"},
			Target: Target{Host: "10.0.0.1", Port: 443},
		}},
	}}}
	s.Normalize()
	if s.Listeners[0].Routes[0].Match.Value != "example.com" {
		t.Fatalf("%q", s.Listeners[0].Routes[0].Match.Value)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
