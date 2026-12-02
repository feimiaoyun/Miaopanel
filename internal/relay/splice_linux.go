//go:build linux

package relay

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"relayd/internal/meter"
)

// OpenPipes is the number of splice pipes not yet closed. Tests use it.
var OpenPipes atomic.Int64

// pipeLimit is the per-direction splice pipe and the TCP unsent cap.
// It is set from --buffer-size at startup. Default 256KB.

// tcpNotSentLowat is TCP_NOTSENT_LOWAT. It stops the send buffer growing
// ahead of what the congestion window can actually send.
const tcpNotSentLowat = 25

func setTCPLowat(c *net.TCPConn) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotSentLowat, pipeLimit())
	})
}

var errNoSplice = errors.New("splice unavailable")

// SPLICE_F_NONBLOCK. Not exported by package syscall.
const spliceNonblock = 0x2

// Raw splice(2) is used instead of io.Copy when we need chunk boundaries:
// idle deadlines must be refreshed, and a rate limit has to sleep between chunks.
// Go's sockets are nonblocking and owned by the netpoller, so the syscall runs
// inside RawConn.Read/Write. A direct splice on those fds returns EAGAIN and
// never arms the poller.
func spliceLoop(dst, src net.Conn, bucket *meter.Bucket, idle time.Duration, onBytes func(int)) error {
	sRaw, dRaw, err := rawPair(src, dst)
	if err != nil {
		return errNoSplice
	}
	pr, pw, pipeSize, err := newPipe()
	if err != nil {
		return errNoSplice
	}
	defer func() {
		syscall.Close(pr)
		syscall.Close(pw)
		OpenPipes.Add(-1)
	}()

	limit := pipeLimit()
	chunk := limit
	if chunk > pipeSize {
		chunk = pipeSize
	}
	if chunk < 4096 {
		chunk = 4096
	}
	if bucket != nil {
		if bps := bucketBPS(bucket); bps > 0 && bps < chunk {
			chunk = bps
			if chunk < 4096 {
				chunk = 4096
			}
		}
	}

	for {
		if idle > 0 {
			deadline := time.Now().Add(idle)
			_ = src.SetReadDeadline(deadline)
			_ = dst.SetWriteDeadline(deadline)
		}
		n, err := spliceChunk(dRaw, sRaw, pr, pw, chunk)
		if n > 0 {
			SpliceChunks.Add(1)
			if bucket != nil {
				bucket.Take(int(n))
			}
			if onBytes != nil {
				onBytes(int(n))
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, errNoSplice) {
				return err
			}
			return err
		}
	}
}

func bucketBPS(b *meter.Bucket) int {
	if b == nil {
		return 0
	}
	return int(b.BPS())
}

func rawPair(src, dst net.Conn) (syscall.RawConn, syscall.RawConn, error) {
	sc, ok1 := src.(syscall.Conn)
	dc, ok2 := dst.(syscall.Conn)
	if !ok1 || !ok2 {
		return nil, nil, errNoSplice
	}
	sr, err := sc.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	dr, err := dc.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	return sr, dr, nil
}

func newPipe() (pr, pw, size int, err error) {
	var fds [2]int
	if err = syscall.Pipe2(fds[:], syscall.O_CLOEXEC|syscall.O_NONBLOCK); err != nil {
		return 0, 0, 0, err
	}
	OpenPipes.Add(1)
	size = 64 * 1024
	limit := pipeLimit()
	// F_SETPIPE_SZ = 1031. Ignore failure and keep the default 64KiB pipe.
	if n, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[1]), 1031, uintptr(limit)); e == 0 && n > 0 {
		size = int(n)
	}
	return fds[0], fds[1], size, nil
}

func spliceChunk(dst, src syscall.RawConn, pr, pw, chunk int) (int64, error) {
	var moved int64
	var serr error
	tries := 0
	err := src.Read(func(fd uintptr) bool {
		var n int64
		var e error
		for {
			n, e = syscall.Splice(int(fd), nil, pw, nil, chunk, spliceNonblock)
			if e == syscall.EINTR {
				continue
			}
			break
		}
		if e == syscall.EAGAIN {
			tries++
			if tries > 8 {
				serr = errNoSplice
				return true
			}
			return false
		}
		moved = n
		serr = e
		if n == 0 && e == nil {
			serr = io.EOF
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	if moved == 0 {
		return 0, io.EOF
	}

	remain := moved
	var written int64
	for remain > 0 {
		var n int64
		var werr error
		wtries := 0
		err = dst.Write(func(fd uintptr) bool {
			var e error
			for {
				n, e = syscall.Splice(pr, nil, int(fd), nil, int(remain), spliceNonblock)
				if e == syscall.EINTR {
					continue
				}
				break
			}
			if e == syscall.EAGAIN {
				wtries++
				if wtries > 8 {
					werr = errNoSplice
					return true
				}
				return false
			}
			werr = e
			return true
		})
		if err != nil {
			return written, err
		}
		if werr != nil {
			return written, werr
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
		remain -= n
		written += n
	}
	return written, nil
}

// silence unused in case os import is needed by callers of isTimeout via deadlines
var _ = os.ErrDeadlineExceeded
