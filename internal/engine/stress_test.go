package engine

import (
	"bytes"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relayd/internal/config"
	"relayd/internal/relay"
	"relayd/internal/sniff"
)

type procSnap struct {
	rssKB int
	fds   int
	gr    int
	cpu   float64
}

func sampleProc() procSnap {
	s := procSnap{gr: runtime.NumGoroutine()}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					s.rssKB, _ = strconv.Atoi(fields[1])
				}
			}
		}
	}
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		s.fds = len(ents)
	}
	s.cpu = procCPU()
	return s
}

func procCPU() float64 {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	i := bytes.LastIndex(b, []byte(")"))
	if i < 0 || i+2 >= len(b) {
		return 0
	}
	fields := strings.Fields(string(b[i+2:]))
	if len(fields) < 13 {
		return 0
	}
	ut, _ := strconv.ParseFloat(fields[11], 64)
	st, _ := strconv.ParseFloat(fields[12], 64)
	return (ut + st) / 100
}

func sinkServer(tb testing.TB) (host string, port int, got *atomic.Int64, stop func()) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 32*1024)
				for {
					k, err := c.Read(buf)
					if k > 0 {
						n.Add(int64(k))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	h, p := hostPort(ln.Addr().String())
	return h, p, &n, func() { ln.Close() }
}

func echoMark(tb testing.TB) (host string, port int, mu *sync.Mutex, lines *[]string, stop func()) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	var lock sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 8192)
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				k, _ := c.Read(buf)
				if k > 0 {
					lock.Lock()
					got = append(got, string(buf[:k]))
					lock.Unlock()
				}
			}(c)
		}
	}()
	h, p := hostPort(ln.Addr().String())
	return h, p, &lock, &got, func() { ln.Close() }
}

func pump(addr string, total int) error {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	buf := make([]byte, 128*1024)
	left := total
	for left > 0 {
		n := len(buf)
		if n > left {
			n = left
		}
		if _, err := c.Write(buf[:n]); err != nil {
			return err
		}
		left -= n
	}
	return nil
}

func echoAddr(tb testing.TB) (string, int) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 32*1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return hostPort(ln.Addr().String())
}

func TestHold4k(t *testing.T) {
	sh, sp, _, stop := sinkServer(t)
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
		t.Fatal(err)
	}
	addr := res.Listeners[0].Addr
	idle := sampleProc()
	var cs []net.Conn
	for i := 0; i < 4000; i++ {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		cs = append(cs, c)
	}
	time.Sleep(300 * time.Millisecond)
	held := sampleProc()
	for _, c := range cs {
		c.Close()
	}
	time.Sleep(2 * time.Second)
	runtime.GC()
	after := sampleProc()
	t.Logf("idle rss=%dKB fds=%d gr=%d held rss=%dKB fds=%d gr=%d after rss=%dKB fds=%d gr=%d",
		idle.rssKB, idle.fds, idle.gr, held.rssKB, held.fds, held.gr, after.rssKB, after.fds, after.gr)
	if held.gr < 4000 {
		t.Fatalf("expected a goroutine per conn, got %d", held.gr)
	}
	if after.fds > idle.fds+80 {
		t.Fatalf("fds %d -> %d", idle.fds, after.fds)
	}
	if after.gr > idle.gr+40 {
		t.Fatalf("goroutines %d -> %d", idle.gr, after.gr)
	}
}

func TestProdStress(t *testing.T) {
	base := sampleProc()
	t.Logf("base rss=%dKB fds=%d goroutines=%d", base.rssKB, base.fds, base.gr)

	ah, ap, muA, linesA, stopA := echoMark(t)
	defer stopA()
	bh, bp, muB, linesB, stopB := echoMark(t)
	defer stopB()
	port := freePort(t)
	e := New(t.TempDir())
	defer e.Close()
	snap := &config.Snapshot{
		Version: 1,
		Listeners: []config.Listener{{
			ID: "sni", Bind: "127.0.0.1", Port: port, Protocol: "tcp",
			Routes: []config.Route{
				route("ra", "sni_exact", "a.example.com", ah, ap),
				route("rb", "sni_exact", "b.example.com", bh, bp),
			},
		}},
	}
	res, err := e.Apply(snap)
	if err != nil || !res.OK {
		t.Fatalf("sni apply %+v %v", res, err)
	}
	front := res.Listeners[0].Addr
	sendHello := func(name string) {
		c, err := net.Dial("tcp", front)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		hello := sniff.BuildClientHello(name)
		if _, err := c.Write(append(hello, []byte("MARK-"+name)...)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	sendHello("a.example.com")
	sendHello("b.example.com")
	joined := func(mu *sync.Mutex, lines *[]string) string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(*lines, "\n")
	}
	gotA := joined(muA, linesA)
	gotB := joined(muB, linesB)
	if !strings.Contains(gotA, "a.example.com") || strings.Contains(gotA, "b.example.com") {
		t.Fatalf("A crossed or missed: %q", gotA)
	}
	if !strings.Contains(gotB, "b.example.com") || strings.Contains(gotB, "a.example.com") {
		t.Fatalf("B crossed or missed: %q", gotB)
	}

	sh, sp, sunk, stopS := sinkServer(t)
	defer stopS()
	for _, kb := range []int{128, 256} {
		relay.SetBufferKB(kb)
		for _, nconn := range []int{1, 4} {
			snap.Version++
			snap.Hash = ""
			snap.Listeners[0].Routes = []config.Route{route("bulk", "any", "", sh, sp)}
			if _, err := e.Apply(snap); err != nil {
				t.Fatal(err)
			}
			sunk.Store(0)
			per := 8 << 20
			cpu0 := procCPU()
			start := time.Now()
			var wg sync.WaitGroup
			errN := atomic.Int32{}
			for i := 0; i < nconn; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := pump(front, per); err != nil {
						errN.Add(1)
					}
				}()
			}
			wg.Wait()
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) && sunk.Load() < int64(nconn*per) && errN.Load() == 0 {
				time.Sleep(20 * time.Millisecond)
			}
			el := time.Since(start).Seconds()
			if el < 0.001 {
				el = 0.001
			}
			mbps := float64(sunk.Load()) * 8 / el / 1e6
			pk := sampleProc()
			if errN.Load() != 0 {
				t.Fatalf("pump errors %d", errN.Load())
			}
			if sunk.Load() < int64(nconn*per) {
				t.Fatalf("short sink %d want %d", sunk.Load(), nconn*per)
			}
			t.Logf("pipe=%dKB conns=%d %.0f Mb/s cpu=%.2fs rss=%dKB gr=%d fds=%d", kb, nconn, mbps, procCPU()-cpu0, pk.rssKB, pk.gr, pk.fds)
		}
	}
	runtime.GC()
	idle := sampleProc()

	eh, ep := echoAddr(t)
	snap.Version++
	snap.Hash = ""
	snap.Listeners[0].Routes = []config.Route{route("echo", "any", "", eh, ep)}
	if _, err := e.Apply(snap); err != nil {
		t.Fatal(err)
	}
	const total = 3000
	const inflight = 250
	stormErr := atomic.Int32{}
	sem := make(chan struct{}, inflight)
	var swg sync.WaitGroup
	stormStart := time.Now()
	for i := 0; i < total; i++ {
		sem <- struct{}{}
		swg.Add(1)
		go func() {
			defer swg.Done()
			defer func() { <-sem }()
			c, err := net.Dial("tcp", front)
			if err != nil {
				stormErr.Add(1)
				return
			}
			defer c.Close()
			if _, err := c.Write([]byte("z")); err != nil {
				stormErr.Add(1)
				return
			}
			buf := make([]byte, 1)
			if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 'z' {
				stormErr.Add(1)
			}
		}()
	}
	swg.Wait()
	stormPeak := sampleProc()
	t.Logf("storm %d in %s errors=%d rss=%dKB fds=%d gr=%d", total, time.Since(stormStart), stormErr.Load(), stormPeak.rssKB, stormPeak.fds, stormPeak.gr)

	sunk.Store(0)
	snap.Version++
	snap.Hash = ""
	snap.Listeners[0].Routes = []config.Route{route("bulk2", "any", "", sh, sp)}
	if _, err := e.Apply(snap); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- pump(front, 8<<20) }()
	time.Sleep(20 * time.Millisecond)
	snap.Version++
	snap.Hash = ""
	extra := freePort(t)
	snap.Listeners = append(snap.Listeners, config.Listener{
		ID: "extra", Bind: "127.0.0.1", Port: extra, Protocol: "tcp",
		Routes: []config.Route{route("extra", "any", "", sh, sp)},
	})
	if _, err := e.Apply(snap); err != nil {
		t.Fatal(err)
	}
	snap.Listeners = snap.Listeners[:1]
	snap.Version++
	snap.Hash = ""
	if _, err := e.Apply(snap); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("reload interrupted pump: %v", err)
	}

	time.Sleep(10 * time.Second)
	runtime.GC()
	after := sampleProc()
	t.Logf("after rss=%dKB fds=%d goroutines=%d base rss=%d fds=%d gr=%d", after.rssKB, after.fds, after.gr, base.rssKB, base.fds, base.gr)
	t.Logf("idle rss=%dKB fds=%d gr=%d peak-storm rss=%dKB fds=%d gr=%d", idle.rssKB, idle.fds, idle.gr, stormPeak.rssKB, stormPeak.fds, stormPeak.gr)
	if stormErr.Load() > 0 {
		t.Fatalf("storm errors %d", stormErr.Load())
	}
	if after.gr > idle.gr+30 {
		t.Fatalf("goroutines stuck: idle %d after %d peak %d", idle.gr, after.gr, stormPeak.gr)
	}
	if after.fds > idle.fds+30 {
		ents, _ := os.ReadDir("/proc/self/fd")
		kind := map[string]int{}
		for _, ent := range ents {
			target, _ := os.Readlink("/proc/self/fd/" + ent.Name())
			switch {
			case strings.HasPrefix(target, "pipe:"):
				kind["pipe"]++
			case strings.HasPrefix(target, "socket:"):
				kind["socket"]++
			default:
				kind["other"]++
			}
		}
		t.Fatalf("fds stuck: idle %d after %d peak %d kinds %v openPipes=%d", idle.fds, after.fds, stormPeak.fds, kind, relay.OpenPipes.Load())
	}
}
