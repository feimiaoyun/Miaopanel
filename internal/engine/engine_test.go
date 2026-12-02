package engine

import (
	"bytes"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"relayd/internal/config"
	"relayd/internal/sniff"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func freeUDP(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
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
	return ln.Addr().String()
}

func hostPort(addr string) (string, int) {
	h, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return h, n
}

func route(id, kind, value, host string, port int) config.Route {
	return config.Route{
		ID:     id,
		Match:  config.Match{Type: kind, Value: value},
		Target: config.Target{Host: host, Port: port, IP: "v4"},
	}
}

func TestTCPPlainHotReloadAndDisk(t *testing.T) {
	a := echoTCP(t)
	b := echoTCP(t)
	ah, ap := hostPort(a)
	bh, bp := hostPort(b)
	port := freePort(t)
	dir := t.TempDir()
	e := New(dir)
	defer e.Close()

	snap := &config.Snapshot{
		Version: 1,
		Listeners: []config.Listener{{
			ID: "in", Bind: "127.0.0.1", Port: port, Protocol: "tcp",
			Routes: []config.Route{route("r1", "any", "", ah, ap)},
		}},
	}
	res, err := e.Apply(snap)
	if err != nil || !res.OK {
		t.Fatalf("apply %+v %v", res, err)
	}
	addr := res.Listeners[0].Addr

	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if _, err := c1.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(c1, buf); err != nil || string(buf) != "one" {
		t.Fatalf("one %q %v", buf, err)
	}

	snap.Version = 2
	snap.Hash = ""
	snap.Listeners[0].Routes[0].Target.Host = bh
	snap.Listeners[0].Routes[0].Target.Port = bp
	res, err = e.Apply(snap)
	if err != nil || !res.OK {
		t.Fatalf("reload %+v %v", res, err)
	}
	if _, err := c1.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c1, buf); err != nil || string(buf) != "two" {
		t.Fatalf("old conn moved: %q %v", buf, err)
	}

	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "new" {
		t.Fatalf("new conn %q %v", buf, err)
	}
	c2.Close()

	if _, err := e.Apply(&config.Snapshot{Version: 3, Listeners: []config.Listener{{
		ID: "bad", Port: 0, Protocol: "tcp",
		Routes: []config.Route{route("x", "any", "", ah, ap)},
	}}}); err == nil {
		t.Fatal("invalid snapshot applied")
	}
	if _, err := c1.Write([]byte("ok!")); err != nil {
		t.Fatal(err)
	}
	buf4 := make([]byte, 3)
	if _, err := io.ReadFull(c1, buf4); err != nil || string(buf4) != "ok!" {
		t.Fatalf("still up %q %v", buf4, err)
	}

	e.Close()
	e2 := New(dir)
	defer e2.Close()
	if err := e2.LoadAndStart(); err != nil {
		t.Fatal(err)
	}
	rep := e2.Report()
	if rep.AppliedVersion != 2 {
		t.Fatalf("restart version %d", rep.AppliedVersion)
	}
	c3, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if _, err := c3.Write([]byte("disk")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c3, got); err != nil || string(got) != "disk" {
		t.Fatalf("disk %q %v", got, err)
	}
}

func TestSNIFallbackAndQuota(t *testing.T) {
	record := func(t *testing.T) (string, func() []byte) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		ch := make(chan []byte, 4)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					b, _ := io.ReadAll(c)
					ch <- b
				}(c)
			}
		}()
		return ln.Addr().String(), func() []byte {
			t.Helper()
			select {
			case b := <-ch:
				return b
			case <-time.After(2 * time.Second):
				t.Fatal("backend timeout")
				return nil
			}
		}
	}

	addrA, readA := record(t)
	addrF, readF := record(t)
	ah, ap := hostPort(addrA)
	fh, fp := hostPort(addrF)
	port := freePort(t)
	e := New(t.TempDir())
	defer e.Close()
	res, err := e.Apply(&config.Snapshot{
		Version: 1,
		Settings: config.Settings{
			SniffTimeoutMs: 500, IdleTimeoutMs: 2000, ConnectTimeoutMs: 1000,
		},
		Listeners: []config.Listener{{
			ID: "in", Bind: "127.0.0.1", Port: port, Protocol: "tcp",
			Routes: []config.Route{
				route("exact", "sni_exact", "a.example.com", ah, ap),
				route("suf", "sni_suffix", "*.example.com", ah, ap),
				{
					ID: "fb", Match: config.Match{Type: "fallback"},
					Target: config.Target{Host: fh, Port: fp, IP: "v4"},
					Limits: config.Limits{QuotaBytes: 1, ResetID: 1},
				},
			},
		}},
	})
	if err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	listen := res.Listeners[0].Addr

	hello := sniff.BuildClientHello("a.example.com")
	c, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(append(hello, []byte("TAIL")...)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	gotA := readA()
	if !bytes.Contains(gotA, []byte("a.example.com")) || !bytes.Contains(gotA, []byte("TAIL")) {
		t.Fatalf("exact backend missing hello or tail (%d bytes)", len(gotA))
	}

	raw, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	gotF := readF()
	if !bytes.Contains(gotF, []byte("hello")) {
		t.Fatalf("fallback %q", gotF)
	}

	refused, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Close()
	if _, err := refused.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = refused.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = refused.Read(make([]byte, 8))
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("quota did not close the new connection promptly")
	}
}

func TestSNINoMatchCloses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tcpLn := ln.(*net.TCPListener)
	h, p := hostPort(ln.Addr().String())
	port := freePort(t)
	e := New("")
	defer e.Close()
	res, err := e.Apply(&config.Snapshot{
		Version: 1,
		Listeners: []config.Listener{{
			ID: "in", Bind: "127.0.0.1", Port: port, Protocol: "tcp",
			Routes: []config.Route{route("only", "sni_exact", "good.example", h, p)},
		}},
	})
	if err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	if res.Listeners[0].Addr == ln.Addr().String() {
		t.Fatalf("relay and backend collided on %s", ln.Addr())
	}
	c, err := net.Dial("tcp", res.Listeners[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	hello := sniff.BuildClientHello("evil.example")
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 8)); err == nil {
		t.Fatal("expected close")
	}
	// Unrelated local connections can land on a fresh port. Only a forwarded
	// ClientHello means the miss was routed.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_ = tcpLn.SetDeadline(deadline)
		bc, err := ln.Accept()
		if err != nil {
			break
		}
		_ = bc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, len(hello))
		n, _ := io.ReadFull(bc, buf)
		_ = bc.Close()
		if n > 0 && (buf[0] == 0x16 || bytes.Contains(buf[:n], []byte("evil.example"))) {
			t.Fatalf("backend was contacted with client bytes %q", buf[:n])
		}
	}
}

func TestMaxConns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	hold := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		<-hold
	}()
	h, p := hostPort(ln.Addr().String())
	port := freePort(t)
	e := New("")
	defer e.Close()
	r := route("r", "any", "", h, p)
	r.Limits.MaxConns = 1
	res, err := e.Apply(&config.Snapshot{
		Version:  1,
		Settings: config.Settings{IdleTimeoutMs: 5000, ConnectTimeoutMs: 1000},
		Listeners: []config.Listener{{
			ID: "in", Bind: "127.0.0.1", Port: port, Protocol: "tcp", Routes: []config.Route{r},
		}},
	})
	if err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	c1, err := net.Dial("tcp", res.Listeners[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	time.Sleep(100 * time.Millisecond) // let Allow happen
	c2, err := net.Dial("tcp", res.Listeners[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4)
	if _, err := c2.Read(buf); err == nil {
		t.Fatal("second conn stayed open")
	}
	close(hold)
}

func TestPartialBind(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port
	okPort := freePort(t)
	be := echoTCP(t)
	h, p := hostPort(be)
	e := New(t.TempDir())
	defer e.Close()
	res, err := e.Apply(&config.Snapshot{
		Version: 7,
		Listeners: []config.Listener{
			{ID: "bad", Bind: "127.0.0.1", Port: busyPort, Protocol: "tcp", Routes: []config.Route{route("a", "any", "", h, p)}},
			{ID: "good", Bind: "127.0.0.1", Port: okPort, Protocol: "tcp", Routes: []config.Route{route("b", "any", "", h, p)}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatal("expected partial failure")
	}
	var good string
	var badErr string
	for _, l := range res.Listeners {
		if l.ID == "good" {
			good = l.Addr
		}
		if l.ID == "bad" {
			badErr = l.Err
		}
	}
	if badErr == "" || good == "" {
		t.Fatalf("%+v", res.Listeners)
	}
	c, err := net.Dial("tcp", good)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Fatal(err)
	}
}

func TestUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(append([]byte("ok:"), buf[:n]...), addr)
		}
	}()
	h, p := hostPort(pc.LocalAddr().String())
	port := freeUDP(t)
	e := New("")
	defer e.Close()
	res, err := e.Apply(&config.Snapshot{
		Version: 1,
		Listeners: []config.Listener{{
			ID: "u", Bind: "127.0.0.1", Port: port, Protocol: "udp",
			Routes: []config.Route{route("wg", "any", "", h, p)},
		}},
	})
	if err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	c, err := net.Dial("udp", res.Listeners[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ok:ping" {
		t.Fatalf("%q", buf[:n])
	}
}

func TestCountersSurviveRestart(t *testing.T) {
	be := echoTCP(t)
	h, p := hostPort(be)
	port := freePort(t)
	dir := t.TempDir()
	e := New(dir)
	res, err := e.Apply(&config.Snapshot{
		Version: 1,
		Listeners: []config.Listener{{
			ID: "in", Bind: "127.0.0.1", Port: port, Protocol: "tcp",
			Routes: []config.Route{route("r", "any", "", h, p)},
		}},
	})
	if err != nil || !res.OK {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", res.Listeners[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("z"), 4096)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	c.Close()
	time.Sleep(50 * time.Millisecond)
	rep := e.Report()
	var up int64
	for _, row := range rep.Rules {
		if row.ID == "r" {
			up = row.Up
		}
	}
	if up < int64(len(payload)) {
		t.Fatalf("up %d", up)
	}
	e.Close()

	e2 := New(dir)
	defer e2.Close()
	if err := e2.LoadAndStart(); err != nil {
		t.Fatal(err)
	}
	rep = e2.Report()
	var up2 int64
	for _, row := range rep.Rules {
		if row.ID == "r" {
			up2 = row.Up
		}
	}
	if up2 < up {
		t.Fatalf("lost counters %d < %d", up2, up)
	}
}
