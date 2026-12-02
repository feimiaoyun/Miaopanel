package relay

import (
	"fmt"
	"log"
	"net"
	"time"

	"relayd/internal/config"
	"relayd/internal/meter"
	"relayd/internal/sniff"
)

// HandleTCP serves one accepted client. table and settings are captured for
// this connection; a later hot reload does not move it.
func HandleTCP(client net.Conn, table *Table, st config.Settings, dial *Dialer) {
	if table == nil {
		client.Close()
		return
	}
	tuneTCP(client)
	var prefix []byte
	var dest *Dest
	if table.NeedsSniff() {
		var sni string
		var isTLS bool
		var err error
		prefix, sni, isTLS, err = sniff.Peek(client, st.SniffMaxBytes, time.Duration(st.SniffTimeoutMs)*time.Millisecond)
		if err != nil {
			// A timeout or a partial hello is not a classification. Sending it
			// to fallback would land this client on someone else's backend.
			client.Close()
			return
		}
		dest = table.Pick(sni, isTLS)
	} else {
		dest = table.Pick("", false)
	}
	if dest == nil {
		client.Close()
		return
	}
	serveDest(client, dest, prefix, st, dial)
	client.Close()
}

func serveDest(client net.Conn, dest *Dest, prefix []byte, st config.Settings, dial *Dialer) {
	if dest.Meter != nil && !dest.Meter.Allow() {
		return
	}
	if dest.Meter != nil {
		defer dest.Meter.Release()
	}
	timeout := time.Duration(st.ConnectTimeoutMs) * time.Millisecond
	backend, err := dial.DialTCP(dest.Target, timeout)
	if err != nil {
		log.Printf("relayd: dial rule=%s target=%s:%d: %v", dest.ID, dest.Target.Host, dest.Target.Port, err)
		return
	}
	defer backend.Close()
	tuneTCP(backend)
	if dest.Proxy == 1 {
		if hdr, err := proxyV1(client); err == nil {
			prefix = append(hdr, prefix...)
		}
	}
	idle := time.Duration(st.IdleTimeoutMs) * time.Millisecond
	var up, down *meter.Bucket
	if dest.Meter != nil {
		up = dest.Meter.UpBucket()
		down = dest.Meter.DownBucket()
	}
	Relay(client, backend, prefix, up, down, idle, func(n int) {
		if dest.Meter != nil {
			dest.Meter.AddUp(n)
		}
	}, func(n int) {
		if dest.Meter != nil {
			dest.Meter.AddDown(n)
		}
	})
}

func proxyV1(client net.Conn) ([]byte, error) {
	c, ok1 := client.RemoteAddr().(*net.TCPAddr)
	l, ok2 := client.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || c.IP == nil || l.IP == nil {
		return nil, fmt.Errorf("missing tcp addr")
	}
	fam := "TCP4"
	src, dst := c.IP, l.IP
	if src.To4() != nil && dst.To4() != nil {
		src, dst = src.To4(), dst.To4()
	} else {
		fam = "TCP6"
	}
	line := fmt.Sprintf("PROXY %s %s %s %d %d\r\n", fam, src.String(), dst.String(), c.Port, l.Port)
	return []byte(line), nil
}

func tuneTCP(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	_ = tc.SetNoDelay(true)
	// Leave SO_RCVBUF/SO_SNDBUF to kernel autotune. Pinning them to the splice
	// pipe reserves megabytes per socket and blows up at a few thousand flows.
	setTCPLowat(tc)
}
