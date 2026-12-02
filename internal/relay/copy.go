package relay

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"relayd/internal/meter"
)

// Copied with splice (Linux) or a userspace buffer.
var (
	SpliceChunks    atomic.Int64
	UserspaceChunks atomic.Int64
)

var bufPool = sync.Pool{New: func() any {
	b := make([]byte, 256*1024)
	return &b
}}

// Relay copies bytes both ways until EOF, idle timeout, or error.
// prefix is written to backend first (sniffed ClientHello and optional PROXY line).
// A clean EOF half-closes that direction. Idle or a hard error closes both.
func Relay(client, backend net.Conn, prefix []byte, up, down *meter.Bucket, idle time.Duration, onUp, onDown func(int)) {
	var once sync.Once
	kill := func() {
		once.Do(func() {
			client.Close()
			backend.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		err := copyDir(backend, client, prefix, up, idle, onUp)
		if err == nil {
			closeWrite(backend)
			return
		}
		kill()
	}()
	go func() {
		defer wg.Done()
		err := copyDir(client, backend, nil, down, idle, onDown)
		if err == nil {
			closeWrite(client)
			return
		}
		kill()
	}()
	wg.Wait()
	kill()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func copyDir(dst, src net.Conn, prefix []byte, bucket *meter.Bucket, idle time.Duration, onBytes func(int)) error {
	if len(prefix) > 0 {
		if err := writeAll(dst, prefix, bucket, idle, onBytes); err != nil {
			return err
		}
	}
	if err := spliceLoop(dst, src, bucket, idle, onBytes); err != nil {
		if errors.Is(err, errNoSplice) {
			return userspaceLoop(dst, src, bucket, idle, onBytes)
		}
		return err
	}
	return nil
}

func writeAll(dst net.Conn, p []byte, bucket *meter.Bucket, idle time.Duration, onBytes func(int)) error {
	if idle > 0 {
		_ = dst.SetWriteDeadline(time.Now().Add(idle))
	}
	if bucket != nil {
		bucket.Take(len(p))
	}
	if _, err := dst.Write(p); err != nil {
		return err
	}
	if onBytes != nil {
		onBytes(len(p))
	}
	return nil
}

func userspaceLoop(dst, src net.Conn, bucket *meter.Bucket, idle time.Duration, onBytes func(int)) error {
	bp := bufPool.Get().(*[]byte)
	nbuf := pipeLimit()
	if nbuf < 4096 {
		nbuf = 4096
	}
	if cap(*bp) < nbuf {
		bufPool.Put(bp)
		b := make([]byte, nbuf)
		bp = &b
	}
	buf := (*bp)[:nbuf]
	defer bufPool.Put(bp)
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		n, err := src.Read(buf)
		if n > 0 {
			UserspaceChunks.Add(1)
			if werr := writeAll(dst, buf[:n], bucket, idle, onBytes); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
