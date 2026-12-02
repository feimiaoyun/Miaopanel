package relay

import (
	"testing"

	"relayd/internal/config"
)

func routes(rs ...config.Route) *Table {
	return BuildTable(rs, nil)
}

func TestPickPriority(t *testing.T) {
	t.Run("exact over suffix over fallback", func(t *testing.T) {
		tb := routes(
			config.Route{ID: "ex", Match: config.Match{Type: "sni_exact", Value: "a.example.com"}, Target: config.Target{Host: "1", Port: 1}},
			config.Route{ID: "suf", Match: config.Match{Type: "sni_suffix", Value: "example.com"}, Target: config.Target{Host: "2", Port: 1}},
			config.Route{ID: "long", Match: config.Match{Type: "sni_suffix", Value: "a.example.com"}, Target: config.Target{Host: "3", Port: 1}},
			config.Route{ID: "fb", Match: config.Match{Type: "fallback"}, Target: config.Target{Host: "4", Port: 1}},
		)
		if !tb.NeedsSniff() {
			t.Fatal("sniff")
		}
		if tb.Pick("a.example.com", true).ID != "ex" {
			t.Fatal("exact")
		}
		if tb.Pick("x.a.example.com", true).ID != "long" {
			t.Fatal("longest suffix")
		}
		if tb.Pick("b.example.com", true).ID != "suf" {
			t.Fatal("suffix")
		}
		if tb.Pick("", true).ID != "fb" {
			t.Fatal("empty sni")
		}
		if tb.Pick("a.example.com", false).ID != "fb" {
			t.Fatal("cleartext must not use sni")
		}
	})
	t.Run("any skips sniff", func(t *testing.T) {
		tb := routes(config.Route{ID: "all", Match: config.Match{Type: "any"}, Target: config.Target{Host: "1", Port: 1}})
		if tb.NeedsSniff() {
			t.Fatal("any sniffs")
		}
		if tb.Pick("nope", true).ID != "all" {
			t.Fatal("any")
		}
	})
	t.Run("fallback only", func(t *testing.T) {
		tb := routes(config.Route{ID: "fb", Match: config.Match{Type: "fallback"}, Target: config.Target{Host: "1", Port: 1}})
		if tb.NeedsSniff() {
			t.Fatal("fallback-only should not sniff")
		}
		if tb.Pick("", false).ID != "fb" {
			t.Fatal("pick")
		}
	})
}
