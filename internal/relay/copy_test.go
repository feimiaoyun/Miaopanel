package relay

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestRelaySpliceAndPrefix(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf, _ := io.ReadAll(c)
		got <- buf
		_, _ = c.Write(buf)
	}()

	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()
	errCh := make(chan error, 1)
	go func() {
		c, err := frontLn.Accept()
		if err != nil {
			errCh <- err
			return
		}
		b, err := net.Dial("tcp", backendLn.Addr().String())
		if err != nil {
			errCh <- err
			return
		}
		Relay(c, b, []byte("PRE:"), nil, nil, 2*time.Second, nil, nil)
		errCh <- nil
	}()

	client, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("abc123"), 100000) // 600KB
	before := SpliceChunks.Load()
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = client.(*net.TCPConn).CloseWrite()
	buf := make([]byte, len(payload)+4)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:4], []byte("PRE:")) || !bytes.Equal(buf[4:], payload) {
		t.Fatalf("echo mismatch head=%q", buf[:4])
	}
	if SpliceChunks.Load() <= before {
		t.Fatalf("expected splice, chunks=%d", SpliceChunks.Load()-before)
	}
	select {
	case b := <-got:
		if !bytes.HasPrefix(b, []byte("PRE:")) {
			t.Fatalf("backend %q", b[:4])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("backend timeout")
	}
}

func TestRelayIdle(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// net.Pipe is not a socket, so this stays on the userspace path.
	done := make(chan struct{})
	go func() {
		Relay(a, b, nil, nil, nil, 200*time.Millisecond, nil, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle did not fire")
	}
}
