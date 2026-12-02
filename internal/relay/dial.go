package relay

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"relayd/internal/config"
)

// Dialer resolves targets and tries up to three addresses.
type Dialer struct {
	ttl time.Duration

	mu    sync.Mutex
	cache map[string]cacheItem
}

type cacheItem struct {
	ips []net.IP
	exp time.Time
}

// NewDialer returns a dialer with a DNS cache.
func NewDialer(ttl time.Duration) *Dialer {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	return &Dialer{ttl: ttl, cache: map[string]cacheItem{}}
}

// DialTCP connects to target. Each address gets its own timeout.
func (d *Dialer) DialTCP(target config.Target, timeout time.Duration) (net.Conn, error) {
	ips, err := d.lookup(target)
	if err != nil {
		return nil, err
	}
	return dialIPs(ips, target.Port, timeout, func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	})
}

// DialUDP returns a connected UDP socket.
func (d *Dialer) DialUDP(target config.Target, timeout time.Duration) (*net.UDPConn, error) {
	ips, err := d.lookup(target)
	if err != nil {
		return nil, err
	}
	c, err := dialIPs(ips, target.Port, timeout, func(ctx context.Context, addr string) (net.Conn, error) {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		return net.DialUDP("udp", nil, ua)
	})
	if err != nil {
		return nil, err
	}
	SetUDPSessionBuffers(c.(*net.UDPConn))
	return c.(*net.UDPConn), nil
}

func dialIPs(ips []net.IP, port int, timeout time.Duration, dial func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address")
	}
	if len(ips) > 3 {
		ips = ips[:3]
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var last error
	for _, ip := range ips {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		addr := net.JoinHostPort(ip.String(), fmt.Sprint(port))
		c, err := dial(ctx, addr)
		cancel()
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func (d *Dialer) lookup(target config.Target) ([]net.IP, error) {
	if ip := net.ParseIP(target.Host); ip != nil {
		ips := filterIPs([]net.IP{ip}, target.IP)
		if len(ips) == 0 {
			return nil, fmt.Errorf("address family mismatch for %s", target.Host)
		}
		return ips, nil
	}
	key := target.Host + "|" + target.IP
	now := time.Now()
	d.mu.Lock()
	if it, ok := d.cache[key]; ok && now.Before(it.exp) {
		ips := append([]net.IP(nil), it.ips...)
		d.mu.Unlock()
		return ips, nil
	}
	d.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", target.Host)
	if err != nil {
		return nil, err
	}
	ips = filterIPs(ips, target.IP)
	if len(ips) == 0 {
		return nil, fmt.Errorf("no %s address for %s", target.IP, target.Host)
	}
	d.mu.Lock()
	d.cache[key] = cacheItem{ips: append([]net.IP(nil), ips...), exp: time.Now().Add(d.ttl)}
	d.mu.Unlock()
	return ips, nil
}

func filterIPs(ips []net.IP, pref string) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	switch pref {
	case "v4":
		return v4
	case "v6":
		return v6
	default:
		return append(v4, v6...)
	}
}
