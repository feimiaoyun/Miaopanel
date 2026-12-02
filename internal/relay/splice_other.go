//go:build !linux

package relay

import (
	"errors"
	"net"
	"time"

	"relayd/internal/meter"
)

func setTCPLowat(c *net.TCPConn) {}

func spliceLoop(dst, src net.Conn, bucket *meter.Bucket, idle time.Duration, onBytes func(int)) error {
	return errNoSplice
}
