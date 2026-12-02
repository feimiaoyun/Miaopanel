package engine

import (
	"testing"
	"time"

	"relayd/internal/config"
	"relayd/internal/relay"
)

func TestSpliceDelivery(t *testing.T) {
	relay.SetBufferKB(256)
	sh, sp, sunk, stop := sinkServer(t)
	defer stop()
	port := freePort(t)
	e := New(t.TempDir())
	defer e.Close()
	snap := &config.Snapshot{Version: 1, Listeners: []config.Listener{{
		ID: "in", Bind: "127.0.0.1", Port: port, Protocol: "tcp",
		Routes: []config.Route{route("r", "any", "", sh, sp)},
	}}}
	res, err := e.Apply(snap)
	if err != nil || !res.OK {
		t.Fatal(err, res)
	}
	beforeS := relay.SpliceChunks.Load()
	beforeU := relay.UserspaceChunks.Load()
	if err := pump(res.Listeners[0].Addr, 8<<20); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sunk.Load() < 8<<20 {
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("sunk=%d splice=%d userspace=%d", sunk.Load(), relay.SpliceChunks.Load()-beforeS, relay.UserspaceChunks.Load()-beforeU)
	if sunk.Load() != 8<<20 {
		t.Fatalf("short %d", sunk.Load())
	}
}
