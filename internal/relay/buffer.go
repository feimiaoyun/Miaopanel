package relay

import (
	"net"
	"sync/atomic"
)

// bufferKB is the per-direction pipe, in kilobytes. 256 is the install default.
var bufferKB atomic.Int64

func init() { bufferKB.Store(256) }

// SetBufferKB sets the pipe used by TCP splice and the UDP socket buffers.
// A non-positive value falls back to 256. Anything above 4096 is capped,
// so one flow cannot reserve tens of megabytes.
func SetBufferKB(kb int) int {
	if kb <= 0 {
		kb = 256
	}
	if kb > 4096 {
		kb = 4096
	}
	bufferKB.Store(int64(kb))
	return kb
}

func pipeLimit() int {
	kb := int(bufferKB.Load())
	if kb <= 0 {
		kb = 256
	}
	return kb * 1024
}

// SetUDPListenBuffers sizes the shared UDP socket. One socket serves every
// session, so it stays large enough for a burst without tracking each flow.
func SetUDPListenBuffers(c *net.UDPConn) {
	if c == nil {
		return
	}
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
}

// SetUDPSessionBuffers sizes one dialed UDP session. Capped so thousands of
// idle peers cannot pin a pipe-sized buffer each.
func SetUDPSessionBuffers(c *net.UDPConn) {
	if c == nil {
		return
	}
	n := pipeLimit()
	if n > 64*1024 {
		n = 64 * 1024
	}
	_ = c.SetReadBuffer(n)
	_ = c.SetWriteBuffer(n)
}
