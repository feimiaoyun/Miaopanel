package relay

import (
	"strings"

	"relayd/internal/config"
	"relayd/internal/meter"
)

// Dest is one runnable route. The meter pointer is shared across hot reloads
// of the same route id so in-flight connections keep accounting.
type Dest struct {
	ID     string
	Target config.Target
	Proxy  int
	Meter  *meter.Rule
}

type suffix struct {
	val  string
	dest *Dest
}

// Table is an immutable match set swapped in with an atomic pointer.
type Table struct {
	any      *Dest
	exact    map[string]*Dest
	suffixes []suffix
	fallback *Dest
}

// BuildTable assumes the listener was already validated.
func BuildTable(routes []config.Route, meters map[string]*meter.Rule) *Table {
	t := &Table{exact: map[string]*Dest{}}
	for i := range routes {
		r := routes[i]
		d := &Dest{
			ID:     r.ID,
			Target: r.Target,
			Proxy:  r.ProxyProtocol,
			Meter:  meters[r.ID],
		}
		switch r.Match.Type {
		case "any":
			t.any = d
		case "fallback":
			t.fallback = d
		case "sni_exact":
			t.exact[r.Match.Value] = d
		case "sni_suffix":
			t.suffixes = append(t.suffixes, suffix{val: r.Match.Value, dest: d})
		}
	}
	return t
}

// NeedsSniff reports whether the first bytes must be classified.
// A port with only a fallback (or a plain any route) is forwarded untouched.
func (t *Table) NeedsSniff() bool {
	if t == nil || t.any != nil {
		return false
	}
	return len(t.exact) > 0 || len(t.suffixes) > 0
}

// Pick chooses a destination.
// Non-TLS streams never hit SNI routes; they use fallback.
// any wins unconditionally because that port is not sniffed.
func (t *Table) Pick(sni string, isTLS bool) *Dest {
	if t == nil {
		return nil
	}
	if t.any != nil {
		return t.any
	}
	if isTLS {
		sni = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
		if sni != "" {
			if d, ok := t.exact[sni]; ok {
				return d
			}
			bestLen := -1
			var best *Dest
			for _, s := range t.suffixes {
				if sni == s.val || strings.HasSuffix(sni, "."+s.val) {
					if len(s.val) > bestLen {
						bestLen = len(s.val)
						best = s.dest
					}
				}
			}
			if best != nil {
				return best
			}
		}
	}
	return t.fallback
}
