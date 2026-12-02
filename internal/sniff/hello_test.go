package sniff

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestParseRoundTrip(t *testing.T) {
	hello := BuildClientHello("a.example.com")
	if parseSNI(hello) != "a.example.com" {
		t.Fatalf("sni %q", parseSNI(hello))
	}
	ext := []byte{0x00, 0x0b, 0x00, 0x02, 0x01, 0x00} // dummy extension before SNI
	with := BuildClientHelloWithPrefixExt("cdn.example.com", ext)
	if parseSNI(with) != "cdn.example.com" {
		t.Fatalf("prefixed sni %q", parseSNI(with))
	}
}

func TestPeekPartialAndCleartext(t *testing.T) {
	hello := BuildClientHello("split.example")
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		_, _ = s.Write(hello[:7])
		time.Sleep(20 * time.Millisecond)
		_, _ = s.Write(hello[7:])
	}()
	prefix, sni, isTLS, err := Peek(c, 16384, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !isTLS || sni != "split.example" || len(prefix) != len(hello) {
		t.Fatalf("prefix=%d sni=%s tls=%v", len(prefix), sni, isTLS)
	}

	// net.Pipe delivers the whole Write only as it is read, so closing the
	// writer drops whatever the sniffer has not pulled yet. A real TCP buffer
	// keeps the tail.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	payload := []byte("GET / HTTP/1.1\r\n")
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		_, _ = sc.Write(payload)
	}()
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	prefix, sni, isTLS, err = Peek(c2, 16384, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if isTLS || sni != "" || string(prefix) != "G" {
		t.Fatalf("clear prefix=%q tls=%v", prefix, isTLS)
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	rest, err := io.ReadAll(c2)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "ET / HTTP/1.1\r\n" {
		t.Fatalf("remainder %q", rest)
	}
}

func TestPeekTooLarge(t *testing.T) {
	hello := BuildClientHello("a.example.com")
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() { _, _ = s.Write(hello) }()
	_, _, isTLS, err := Peek(c, 5, time.Second)
	if err != ErrTooLarge || !isTLS {
		t.Fatalf("err=%v tls=%v", err, isTLS)
	}
}
