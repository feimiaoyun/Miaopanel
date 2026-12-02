// Package meter keeps per-rule quotas, connection caps, and token buckets.
// Byte totals are monotonic for a reset_id so the panel can diff them idempotently.
package meter

import (
	"sync"
	"sync/atomic"
	"time"
)

// Rule is the live limiter for one route id.
type Rule struct {
	id      string
	mu      sync.Mutex
	conns   int64
	enabled bool

	up       atomic.Int64
	down     atomic.Int64
	quota    atomic.Int64
	maxConns atomic.Int64
	resetID  atomic.Int64
	epoch    atomic.Int64

	upBkt   Bucket
	downBkt Bucket
}

// Row is the persisted and reported view of a rule.
type Row struct {
	ID      string `json:"id"`
	ResetID int64  `json:"reset_id"`
	Epoch   int64  `json:"epoch"`
	Up      int64  `json:"up"`
	Down    int64  `json:"down"`
	Conns   int64  `json:"conns,omitempty"`
}

// File is the on-disk counter document.
type File struct {
	Rules []Row `json:"rules"`
}

// New returns an enabled rule with epoch 1.
func New(id string) *Rule {
	r := &Rule{id: id, enabled: true}
	r.epoch.Store(1)
	r.upBkt.last = time.Now()
	r.downBkt.last = time.Now()
	return r
}

// ID returns the route id.
func (r *Rule) ID() string { return r.id }

// Restore loads persisted totals. Update should be called afterwards so a
// higher reset_id still clears them.
func (r *Rule) Restore(resetID, epoch, up, down int64) {
	if epoch < 1 {
		epoch = 1
	}
	r.resetID.Store(resetID)
	r.epoch.Store(epoch)
	r.up.Store(up)
	r.down.Store(down)
}

// Update applies a newly pushed limit set.
func (r *Rule) Update(upBps, downBps, quota, resetID int64, maxConns int) {
	cur := r.resetID.Load()
	if resetID > cur {
		r.up.Store(0)
		r.down.Store(0)
		r.resetID.Store(resetID)
	} else if r.resetID.Load() == 0 && resetID == 0 {
		r.resetID.Store(0)
	}
	r.quota.Store(quota)
	if maxConns < 0 {
		maxConns = 0
	}
	r.maxConns.Store(int64(maxConns))
	r.upBkt.SetBPS(upBps)
	r.downBkt.SetBPS(downBps)
	r.mu.Lock()
	r.enabled = true
	r.mu.Unlock()
}

// Disable rejects new connections. Existing ones keep their meter.
func (r *Rule) Disable() {
	r.mu.Lock()
	r.enabled = false
	r.mu.Unlock()
}

// Allow reserves one connection if quota and the cap permit it.
func (r *Rule) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enabled {
		return false
	}
	if maxC := r.maxConns.Load(); maxC > 0 && r.conns >= maxC {
		return false
	}
	if q := r.quota.Load(); q > 0 && r.up.Load()+r.down.Load() >= q {
		return false
	}
	r.conns++
	return true
}

// Release frees an Allow reservation.
func (r *Rule) Release() {
	r.mu.Lock()
	if r.conns > 0 {
		r.conns--
	}
	r.mu.Unlock()
}

// AddUp adds client-to-backend bytes.
func (r *Rule) AddUp(n int) {
	if n > 0 {
		r.up.Add(int64(n))
	}
}

// AddDown adds backend-to-client bytes.
func (r *Rule) AddDown(n int) {
	if n > 0 {
		r.down.Add(int64(n))
	}
}

// UpBucket is the shared upload limiter. Nil-safe for unlimited rules.
func (r *Rule) UpBucket() *Bucket { return &r.upBkt }

// DownBucket is the shared download limiter.
func (r *Rule) DownBucket() *Bucket { return &r.downBkt }

// Snapshot copies the current counters.
func (r *Rule) Snapshot() Row {
	r.mu.Lock()
	conns := r.conns
	r.mu.Unlock()
	return Row{
		ID:      r.id,
		ResetID: r.resetID.Load(),
		Epoch:   r.epoch.Load(),
		Up:      r.up.Load(),
		Down:    r.down.Load(),
		Conns:   conns,
	}
}

// SetEpoch is used when the counter file is corrupt and must not be diffed.
func (r *Rule) SetEpoch(epoch int64) { r.epoch.Store(epoch) }

// Bucket is a shared token bucket. A non-positive rate is unlimited.
type Bucket struct {
	mu     sync.Mutex
	bps    float64
	tokens float64
	last   time.Time
}

// BPS returns the current limit. Zero means unlimited.
func (b *Bucket) BPS() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return int64(b.bps)
}
func (b *Bucket) SetBPS(bps int64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.bps = float64(bps)
	if bps > 0 && b.tokens > b.bps {
		b.tokens = b.bps
	}
	if b.last.IsZero() {
		b.last = time.Now()
		b.tokens = b.bps
	}
}

// Take blocks until n bytes are allowed. n is a single chunk, not the whole stream.
func (b *Bucket) Take(n int) {
	if b == nil || n <= 0 {
		return
	}
	b.mu.Lock()
	if b.bps <= 0 {
		b.mu.Unlock()
		return
	}
	now := time.Now()
	if b.last.IsZero() {
		b.last = now
		b.tokens = b.bps
	} else if d := now.Sub(b.last).Seconds(); d > 0 {
		b.tokens += d * b.bps
		if b.tokens > b.bps {
			b.tokens = b.bps
		}
		b.last = now
	}
	need := float64(n)
	if b.tokens >= need {
		b.tokens -= need
		b.mu.Unlock()
		return
	}
	missing := need - b.tokens
	b.tokens = 0
	wait := time.Duration(missing / b.bps * float64(time.Second))
	b.last = now.Add(wait)
	b.mu.Unlock()
	if wait > 0 {
		time.Sleep(wait)
	}
}
