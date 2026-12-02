// Package config is the on-disk and on-wire snapshot the agent actually runs.
// Field order is part of the hash contract. Panel and agent must share this package.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Snapshot is a full desired config for one node.
type Snapshot struct {
	Version   int64      `json:"version"`
	Hash      string     `json:"hash"`
	NodeID    string     `json:"node_id"`
	Settings  Settings   `json:"settings"`
	Listeners []Listener `json:"listeners"`
}

// Settings are process-wide timeouts. Zero means "use default" at runtime and
// is preserved in the hash so the wire form stays stable.
type Settings struct {
	ReportIntervalMs int `json:"report_interval_ms"`
	SniffTimeoutMs   int `json:"sniff_timeout_ms"`
	SniffMaxBytes    int `json:"sniff_max_bytes"`
	ConnectTimeoutMs int `json:"connect_timeout_ms"`
	IdleTimeoutMs    int `json:"idle_timeout_ms"`
	UDPIdleMs        int `json:"udp_idle_ms"`
}

// Listener is one bound socket. Routes on it share that socket.
type Listener struct {
	ID       string  `json:"id"`
	Bind     string  `json:"bind"`
	Port     int     `json:"port"`
	Protocol string  `json:"protocol"`
	Routes   []Route `json:"routes"`
}

// Route is one forward target selected by SNI or as the port default.
type Route struct {
	ID            string `json:"id"`
	Match         Match  `json:"match"`
	Target        Target `json:"target"`
	Limits        Limits `json:"limits"`
	ProxyProtocol int    `json:"proxy_protocol"`
}

// Match types: any, sni_exact, sni_suffix, fallback.
type Match struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Target is the landing address. The landing host does not run an agent.
type Target struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	IP   string `json:"ip"`
}

// Limits use 0 as unlimited. ResetID bumps when an operator clears a quota.
type Limits struct {
	UpBps      int64 `json:"up_bps"`
	DownBps    int64 `json:"down_bps"`
	QuotaBytes int64 `json:"quota_bytes"`
	ResetID    int64 `json:"reset_id"`
	MaxConns   int   `json:"max_conns"`
}

// WithDefaults fills runtime timeouts. It does not change the hashed snapshot.
func (s Settings) WithDefaults() Settings {
	if s.ReportIntervalMs <= 0 {
		s.ReportIntervalMs = 2000
	}
	if s.SniffTimeoutMs <= 0 {
		s.SniffTimeoutMs = 3000
	}
	if s.SniffMaxBytes <= 0 {
		s.SniffMaxBytes = 16384
	}
	if s.SniffMaxBytes < 512 {
		s.SniffMaxBytes = 512
	}
	if s.ConnectTimeoutMs <= 0 {
		s.ConnectTimeoutMs = 5000
	}
	if s.IdleTimeoutMs <= 0 {
		s.IdleTimeoutMs = 600000
	}
	if s.UDPIdleMs <= 0 {
		s.UDPIdleMs = 60000
	}
	return s
}

// Normalize makes match values and binds canonical. Idempotent.
func (s *Snapshot) Normalize() {
	for i := range s.Listeners {
		l := &s.Listeners[i]
		l.Protocol = strings.ToLower(strings.TrimSpace(l.Protocol))
		l.Bind = strings.TrimSpace(l.Bind)
		if l.Bind == "" {
			l.Bind = "0.0.0.0"
		}
		for j := range l.Routes {
			r := &l.Routes[j]
			r.Match.Type = strings.ToLower(strings.TrimSpace(r.Match.Type))
			r.Match.Value = normalizeMatch(r.Match.Type, r.Match.Value)
			r.Target.Host = strings.TrimSpace(r.Target.Host)
			r.Target.IP = strings.ToLower(strings.TrimSpace(r.Target.IP))
			if r.Target.IP == "" {
				r.Target.IP = "auto"
			}
		}
	}
}

func normalizeMatch(kind, value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSuffix(value, ".")
	if kind == "sni_suffix" {
		value = strings.TrimPrefix(value, "*.")
		value = strings.TrimPrefix(value, ".")
	}
	return value
}

// Validate rejects snapshots the data plane cannot run unambiguously.
func (s *Snapshot) Validate() error {
	if s.Version < 0 {
		return fmt.Errorf("version must be >= 0")
	}
	if err := validateSettings(s.Settings); err != nil {
		return err
	}
	seenLis := map[string]struct{}{}
	seenRoute := map[string]struct{}{}
	seenKey := map[string]struct{}{}
	for _, l := range s.Listeners {
		if l.ID == "" {
			return fmt.Errorf("listener id is empty")
		}
		if _, ok := seenLis[l.ID]; ok {
			return fmt.Errorf("duplicate listener id %s", l.ID)
		}
		seenLis[l.ID] = struct{}{}
		if l.Protocol != "tcp" && l.Protocol != "udp" {
			return fmt.Errorf("listener %s: protocol must be tcp or udp", l.ID)
		}
		if l.Port < 1 || l.Port > 65535 {
			return fmt.Errorf("listener %s: port %d out of range", l.ID, l.Port)
		}
		if net.ParseIP(l.Bind) == nil {
			return fmt.Errorf("listener %s: bind %q is not an IP", l.ID, l.Bind)
		}
		key := ListenKey(l.Protocol, l.Bind, l.Port)
		if _, ok := seenKey[key]; ok {
			return fmt.Errorf("duplicate listen %s", key)
		}
		seenKey[key] = struct{}{}
		if len(l.Routes) == 0 {
			return fmt.Errorf("listener %s: no routes", l.ID)
		}
		if err := validateRoutes(l, seenRoute); err != nil {
			return err
		}
	}
	return nil
}

func validateSettings(s Settings) error {
	if s.ReportIntervalMs < 0 || s.SniffTimeoutMs < 0 || s.SniffMaxBytes < 0 ||
		s.ConnectTimeoutMs < 0 || s.IdleTimeoutMs < 0 || s.UDPIdleMs < 0 {
		return fmt.Errorf("settings must not be negative")
	}
	return nil
}

func validateRoutes(l Listener, seen map[string]struct{}) error {
	var fallback, anyN, sniN int
	for _, r := range l.Routes {
		if r.ID == "" {
			return fmt.Errorf("listener %s: route id is empty", l.ID)
		}
		if _, ok := seen[r.ID]; ok {
			return fmt.Errorf("duplicate route id %s", r.ID)
		}
		seen[r.ID] = struct{}{}
		switch r.Match.Type {
		case "any":
			anyN++
			if r.Match.Value != "" {
				return fmt.Errorf("route %s: any match must not set a value", r.ID)
			}
		case "fallback":
			fallback++
			if r.Match.Value != "" {
				return fmt.Errorf("route %s: fallback must not set a value", r.ID)
			}
		case "sni_exact", "sni_suffix":
			sniN++
			if r.Match.Value == "" {
				return fmt.Errorf("route %s: sni value is empty", r.ID)
			}
			if r.Match.Type == "sni_suffix" && net.ParseIP(r.Match.Value) != nil {
				return fmt.Errorf("route %s: sni suffix must be a domain", r.ID)
			}
		default:
			return fmt.Errorf("route %s: unknown match type %q", r.ID, r.Match.Type)
		}
		if r.Target.Host == "" || strings.ContainsAny(r.Target.Host, " \t") {
			return fmt.Errorf("route %s: bad target host", r.ID)
		}
		if r.Target.Port < 1 || r.Target.Port > 65535 {
			return fmt.Errorf("route %s: bad target port", r.ID)
		}
		switch r.Target.IP {
		case "auto", "v4", "v6":
		default:
			return fmt.Errorf("route %s: target ip must be auto, v4, or v6", r.ID)
		}
		if r.ProxyProtocol != 0 && r.ProxyProtocol != 1 {
			return fmt.Errorf("route %s: proxy_protocol must be 0 or 1", r.ID)
		}
		if r.Limits.UpBps < 0 || r.Limits.DownBps < 0 || r.Limits.QuotaBytes < 0 || r.Limits.ResetID < 0 || r.Limits.MaxConns < 0 {
			return fmt.Errorf("route %s: limits must not be negative", r.ID)
		}
		if l.Protocol == "udp" && r.ProxyProtocol != 0 {
			return fmt.Errorf("route %s: udp does not support proxy protocol", r.ID)
		}
	}
	if l.Protocol == "udp" {
		if anyN != 1 || fallback != 0 || sniN != 0 || len(l.Routes) != 1 {
			return fmt.Errorf("listener %s: udp requires exactly one any route", l.ID)
		}
		return nil
	}
	if anyN > 0 && (sniN > 0 || fallback > 0 || len(l.Routes) != 1) {
		return fmt.Errorf("listener %s: an any route cannot share the port", l.ID)
	}
	if anyN == 0 && sniN == 0 && fallback == 0 {
		return fmt.Errorf("listener %s: no usable route", l.ID)
	}
	if fallback > 1 {
		return fmt.Errorf("listener %s: more than one fallback", l.ID)
	}
	seenExact := map[string]struct{}{}
	seenSuffix := map[string]struct{}{}
	for _, r := range l.Routes {
		switch r.Match.Type {
		case "sni_exact":
			if _, ok := seenExact[r.Match.Value]; ok {
				return fmt.Errorf("listener %s: duplicate sni %s", l.ID, r.Match.Value)
			}
			seenExact[r.Match.Value] = struct{}{}
		case "sni_suffix":
			if _, ok := seenSuffix[r.Match.Value]; ok {
				return fmt.Errorf("listener %s: duplicate suffix %s", l.ID, r.Match.Value)
			}
			seenSuffix[r.Match.Value] = struct{}{}
		}
	}
	return nil
}

// ListenKey identifies one socket.
func ListenKey(proto, bind string, port int) string {
	return proto + "|" + bind + "|" + fmt.Sprint(port)
}

// CanonicalHash hashes the normalized snapshot with the hash field cleared.
func CanonicalHash(s Snapshot) (string, error) {
	s.Hash = ""
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.TrimRight(buf.Bytes(), "\n"))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// SaveAtomic writes v to path via temp file, fsync, and rename.
func SaveAtomic(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	cleanup := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := enc.Encode(v); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a snapshot, normalizes it, and checks the hash when one is set.
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	gotHash := snap.Hash
	snap.Normalize()
	if err := snap.Validate(); err != nil {
		return nil, err
	}
	want, err := CanonicalHash(snap)
	if err != nil {
		return nil, err
	}
	if gotHash != "" && gotHash != want {
		return nil, fmt.Errorf("hash mismatch: file has %s, content is %s (clear hash to accept a hand edit)", gotHash, want)
	}
	snap.Hash = want
	return &snap, nil
}
