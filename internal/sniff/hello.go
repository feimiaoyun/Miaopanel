// Package sniff reads just enough of a TCP stream to classify TLS ClientHello.
// It never wraps the conn in bufio: bytes pulled into userspace must be written
// back to the backend before the rest of the stream can be spliced.
package sniff

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// ErrTooLarge is returned when the first TLS record exceeds maxBytes.
var ErrTooLarge = errors.New("client hello larger than sniff limit")

// Peek reads a prefix from conn.
// isTLS is true when the stream starts with a TLS handshake record.
// sni is empty when the name is absent, encrypted, or the record is not a ClientHello.
// On a clean non-TLS byte, prefix contains only what was already pulled.
func Peek(conn net.Conn, maxBytes int, timeout time.Duration) (prefix []byte, sni string, isTLS bool, err error) {
	if maxBytes < 5 {
		maxBytes = 5
	}
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer conn.SetReadDeadline(time.Time{})
	}
	buf := make([]byte, 0, 512)
	buf, err = readMore(conn, buf, 1)
	if err != nil {
		return buf, "", false, err
	}
	if buf[0] != 0x16 {
		return buf, "", false, nil
	}
	buf, err = readMore(conn, buf, 5)
	if err != nil {
		return buf, "", true, err
	}
	recLen := int(buf[3])<<8 | int(buf[4])
	total := 5 + recLen
	if total > maxBytes {
		return buf, "", true, ErrTooLarge
	}
	buf, err = readMore(conn, buf, total)
	if err != nil {
		return buf, "", true, err
	}
	return buf[:total], parseSNI(buf[:total]), true, nil
}

func readMore(conn net.Conn, buf []byte, n int) ([]byte, error) {
	for len(buf) < n {
		need := n - len(buf)
		tmp := make([]byte, need)
		k, err := conn.Read(tmp)
		if k > 0 {
			buf = append(buf, tmp[:k]...)
		}
		if err != nil {
			if len(buf) >= n {
				return buf, nil
			}
			return buf, err
		}
	}
	return buf, nil
}

// parseSNI returns the first host_name in the first handshake record.
func parseSNI(rec []byte) string {
	if len(rec) < 5 || rec[0] != 0x16 {
		return ""
	}
	hs := rec[5:]
	if len(hs) < 4 || hs[0] != 0x01 {
		return ""
	}
	body := hs[4:]
	if len(body) < 35 {
		return ""
	}
	i := 34 // legacy_version(2) + random(32)
	if i >= len(body) {
		return ""
	}
	sidLen := int(body[i])
	i++
	if sidLen > 32 || i+sidLen > len(body) {
		return ""
	}
	i += sidLen
	if i+2 > len(body) {
		return ""
	}
	csLen := int(body[i])<<8 | int(body[i+1])
	i += 2
	if csLen < 2 || csLen%2 != 0 || i+csLen > len(body) {
		return ""
	}
	i += csLen
	if i >= len(body) {
		return ""
	}
	compLen := int(body[i])
	i++
	if compLen < 1 || i+compLen > len(body) {
		return ""
	}
	i += compLen
	if i+2 > len(body) {
		return ""
	}
	extLen := int(body[i])<<8 | int(body[i+1])
	i += 2
	end := i + extLen
	if end > len(body) {
		end = len(body)
	}
	for i+4 <= end {
		typ := int(body[i])<<8 | int(body[i+1])
		l := int(body[i+2])<<8 | int(body[i+3])
		i += 4
		if l < 0 || i+l > end {
			return ""
		}
		if typ == 0 {
			return sniExtension(body[i : i+l])
		}
		i += l
	}
	return ""
}

func sniExtension(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	listLen := int(b[0])<<8 | int(b[1])
	j := 2
	end := 2 + listLen
	if end > len(b) {
		end = len(b)
	}
	for j+3 <= end {
		nameType := b[j]
		n := int(b[j+1])<<8 | int(b[j+2])
		j += 3
		if n <= 0 || j+n > end {
			return ""
		}
		if nameType == 0 {
			name := b[j : j+n]
			for _, c := range name {
				if c == 0 {
					return ""
				}
			}
			return string(name)
		}
		j += n
	}
	return ""
}

// BuildClientHello constructs a minimal TLS 1.2 ClientHello containing sni.
// Intended for tests and local fixtures.
func BuildClientHello(sni string) []byte {
	return buildClientHello(sni, nil)
}

// BuildClientHelloWithPrefixExt inserts raw extension bytes before SNI.
func BuildClientHelloWithPrefixExt(sni string, ext []byte) []byte {
	return buildClientHello(sni, ext)
}

func buildClientHello(sni string, prefixExt []byte) []byte {
	name := []byte(sni)
	// name entry: type(1) + len(2) + name
	entry := make([]byte, 3+len(name))
	entry[0] = 0
	entry[1] = byte(len(name) >> 8)
	entry[2] = byte(len(name))
	copy(entry[3:], name)
	sniData := make([]byte, 2+len(entry))
	sniData[0] = byte(len(entry) >> 8)
	sniData[1] = byte(len(entry))
	copy(sniData[2:], entry)
	sniExt := make([]byte, 4+len(sniData))
	// type server_name = 0
	sniExt[2] = byte(len(sniData) >> 8)
	sniExt[3] = byte(len(sniData))
	copy(sniExt[4:], sniData)

	exts := append(append([]byte{}, prefixExt...), sniExt...)
	extBlock := make([]byte, 2+len(exts))
	extBlock[0] = byte(len(exts) >> 8)
	extBlock[1] = byte(len(exts))
	copy(extBlock[2:], exts)

	// version + random + session(0) + one cipher suite + null compression + extensions
	body := make([]byte, 0, 64+len(extBlock))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00) // session id length
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00) // compression
	body = append(body, extBlock...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	rec[3] = byte(len(hs) >> 8)
	rec[4] = byte(len(hs))
	copy(rec[5:], hs)
	return rec
}

// ReadFullPrefix is a small helper used by tests that drive partial writes.
func ReadFullPrefix(conn net.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(conn, buf)
	return buf, err
}

// FormatAddr is used by proxy-protocol headers.
func FormatAddr(addr net.Addr) (ip string, port int, v4 bool, err error) {
	ta, ok := addr.(*net.TCPAddr)
	if !ok || ta == nil || ta.IP == nil {
		return "", 0, false, fmt.Errorf("not a tcp address")
	}
	if v4ip := ta.IP.To4(); v4ip != nil {
		return v4ip.String(), ta.Port, true, nil
	}
	return ta.IP.String(), ta.Port, false, nil
}
