//go:build linux

package relay

import (
	"net"
	"syscall"
	"testing"
)

func TestPipeAndLowat(t *testing.T) {
	SetBufferKB(256)
	pr, pw, size, err := newPipe()
	if err != nil {
		t.Fatal(err)
	}
	syscall.Close(pr)
	syscall.Close(pw)
	if size < 64*1024 || size > pipeLimit() {
		t.Fatalf("pipe size %d", size)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := c.(*net.TCPConn)
	setTCPLowat(tc)
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	if err := raw.Control(func(fd uintptr) {
		got, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat)
	}); err != nil {
		t.Fatal(err)
	}
	if got != pipeLimit() {
		t.Fatalf("TCP_NOTSENT_LOWAT %d", got)
	}
	if peer := <-accepted; peer != nil {
		peer.Close()
	}
}
