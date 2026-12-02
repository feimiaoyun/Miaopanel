package relay

import (
	"log"
	"net"
	"sync"
	"time"

	"relayd/internal/config"
)

// maxUDPSessions caps the NAT table. Past this, new peers are dropped instead
// of pinning another goroutine and socket.
const maxUDPSessions = 8192

var udpBufPool = sync.Pool{New: func() any {
	b := make([]byte, 65535)
	return &b
}}

// ServeUDP blocks until pc is closed. New sessions follow the current table;
// an existing session keeps the backend it dialed.
func ServeUDP(done <-chan struct{}, pc *net.UDPConn, table func() *Table, settings func() config.Settings, dial *Dialer) {
	s := newUDPSessions()
	defer s.shutdown()
	sweepStop := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-sweepStop:
				return
			case <-t.C:
				st := settings()
				idle := time.Duration(st.UDPIdleMs) * time.Millisecond
				if idle > 0 {
					s.sweep(idle)
				}
			}
		}
	}()
	defer close(sweepStop)
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	var lastSweep time.Time
	for {
		n, addr, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		st := settings()
		idle := time.Duration(st.UDPIdleMs) * time.Millisecond
		if idle > 0 && time.Since(lastSweep) > 5*time.Second {
			s.sweep(idle)
			lastSweep = time.Now()
		}
		t := table()
		if t == nil {
			continue
		}
		dest := t.Pick("", false)
		if dest == nil {
			continue
		}
		s.handle(done, pc, addr, buf[:n], dest, st, dial)
	}
}

type udpSessions struct {
	mu     sync.Mutex
	closed bool
	m      map[string]*udpSession
	wg     sync.WaitGroup
}

type udpSession struct {
	backend *net.UDPConn
	last    time.Time
	meterOK bool
	dest    *Dest
}

func newUDPSessions() *udpSessions {
	return &udpSessions{m: map[string]*udpSession{}}
}

func (s *udpSessions) handle(done <-chan struct{}, pc *net.UDPConn, addr *net.UDPAddr, payload []byte, dest *Dest, st config.Settings, dial *Dialer) {
	key := addr.String()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if sess, ok := s.m[key]; ok {
		sess.last = time.Now()
		backend := sess.backend
		s.mu.Unlock()
		writeUDP(backend, payload, dest, true)
		return
	}
	if len(s.m) >= maxUDPSessions {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if dest.Meter != nil && !dest.Meter.Allow() {
		return
	}
	timeout := time.Duration(st.ConnectTimeoutMs) * time.Millisecond
	backend, err := dial.DialUDP(dest.Target, timeout)
	if err != nil {
		if dest.Meter != nil {
			dest.Meter.Release()
		}
		log.Printf("relayd: udp dial rule=%s target=%s:%d: %v", dest.ID, dest.Target.Host, dest.Target.Port, err)
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		backend.Close()
		if dest.Meter != nil {
			dest.Meter.Release()
		}
		return
	}
	if sess, ok := s.m[key]; ok {
		s.mu.Unlock()
		backend.Close()
		if dest.Meter != nil {
			dest.Meter.Release()
		}
		writeUDP(sess.backend, payload, dest, true)
		return
	}
	sess := &udpSession{backend: backend, last: time.Now(), meterOK: dest.Meter != nil, dest: dest}
	s.m[key] = sess
	s.wg.Add(1)
	s.mu.Unlock()

	go s.readBackend(done, pc, addr, sess, dest)
	writeUDP(backend, payload, dest, true)
}

func writeUDP(backend *net.UDPConn, payload []byte, dest *Dest, upload bool) {
	if dest != nil && dest.Meter != nil {
		bkt := dest.Meter.UpBucket()
		if !upload {
			bkt = dest.Meter.DownBucket()
		}
		bkt.Take(len(payload))
	}
	if _, err := backend.Write(payload); err != nil {
		return
	}
	if dest != nil && dest.Meter != nil && upload {
		dest.Meter.AddUp(len(payload))
	}
}

func (s *udpSessions) readBackend(done <-chan struct{}, pc *net.UDPConn, addr *net.UDPAddr, sess *udpSession, dest *Dest) {
	defer s.wg.Done()
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	for {
		_ = sess.backend.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := sess.backend.Read(buf)
		if n > 0 {
			if dest.Meter != nil {
				dest.Meter.DownBucket().Take(n)
				dest.Meter.AddDown(n)
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
			s.mu.Lock()
			sess.last = time.Now()
			s.mu.Unlock()
		}
		if err != nil {
			if isTimeout(err) {
				select {
				case <-done:
					return
				default:
				}
				s.mu.Lock()
				closed := s.closed
				s.mu.Unlock()
				if closed {
					return
				}
				continue
			}
			s.drop(addr.String())
			return
		}
	}
}

func (s *udpSessions) drop(key string) {
	s.mu.Lock()
	sess, ok := s.m[key]
	if ok {
		delete(s.m, key)
	}
	s.mu.Unlock()
	if !ok {
		return
	}
	sess.backend.Close()
	if sess.meterOK && sess.dest != nil && sess.dest.Meter != nil {
		sess.dest.Meter.Release()
	}
}

func (s *udpSessions) sweep(idle time.Duration) {
	cut := time.Now().Add(-idle)
	var stale []string
	s.mu.Lock()
	for k, sess := range s.m {
		if sess.last.Before(cut) {
			stale = append(stale, k)
		}
	}
	s.mu.Unlock()
	for _, k := range stale {
		s.drop(k)
	}
}

func (s *udpSessions) shutdown() {
	s.mu.Lock()
	s.closed = true
	keys := make([]string, 0, len(s.m))
	for k := range s.m {
		keys = append(keys, k)
	}
	s.mu.Unlock()
	for _, k := range keys {
		s.drop(k)
	}
	s.wg.Wait()
}
