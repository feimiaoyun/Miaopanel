package meter

import (
	"testing"
	"time"
)

func TestQuotaAndCap(t *testing.T) {
	r := New("r")
	r.Update(0, 0, 10, 1, 1)
	if !r.Allow() {
		t.Fatal("first")
	}
	if r.Allow() {
		t.Fatal("cap")
	}
	r.Release()
	r.AddUp(10)
	if r.Allow() {
		t.Fatal("quota")
	}
	r.Update(0, 0, 10, 2, 0)
	if snap := r.Snapshot(); snap.Up != 0 || snap.ResetID != 2 {
		t.Fatalf("reset %#v", snap)
	}
	if !r.Allow() {
		t.Fatal("after reset")
	}
}

func TestBucketWaits(t *testing.T) {
	var b Bucket
	b.SetBPS(100000) // 100KB/s burst
	b.Take(100000)
	start := time.Now()
	b.Take(20000) // 200ms
	if elapsed := time.Since(start); elapsed < 120*time.Millisecond {
		t.Fatalf("too fast: %s", elapsed)
	}
}

func TestRestoreThenUpdate(t *testing.T) {
	r := New("r")
	r.Restore(4, 1, 50, 70)
	r.Update(0, 0, 0, 4, 0)
	s := r.Snapshot()
	if s.Up != 50 || s.Down != 70 || s.ResetID != 4 {
		t.Fatalf("%#v", s)
	}
}
