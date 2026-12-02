package sysstat

import (
	"testing"
	"time"
)

func TestSample(t *testing.T) {
	s := New()
	first := s.Sample()
	if first.MemTotal == 0 {
		t.Fatal("mem")
	}
	time.Sleep(30 * time.Millisecond)
	second := s.Sample()
	if second.MemTotal == 0 {
		t.Fatal("mem2")
	}
	if len(second.Net) == 0 {
		t.Log("no countable nic on this host; that is allowed")
	}
}
