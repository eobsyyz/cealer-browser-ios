package proxy

import (
	"net"
	"sync"
	"time"
)

// TLSRecordSplitConn wraps a net.Conn with TCP_NODELAY enabled and splits the
// first outbound TLS ClientHello handshake record into two valid TLS Handshake
// records cut inside the SNI hostname field, separated by a brief delay.
// This bypasses stateless SNI DPI inspection while remaining 100% RFC-compliant
// for upstream servers such as GitHub's GLB / Azure Anycast edges.
type TLSRecordSplitConn struct {
	net.Conn
	mu        sync.Mutex
	splitDone bool
	delay     time.Duration
}

// NewTLSRecordSplitConn wraps conn with TCP_NODELAY and enables ClientHello
// TLS record splitting on its first Write.
func NewTLSRecordSplitConn(conn net.Conn) *TLSRecordSplitConn {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &TLSRecordSplitConn{
		Conn:  conn,
		delay: 2 * time.Millisecond,
	}
}

// CloseWrite forwards TCP half-close to the underlying connection when supported.
func (c *TLSRecordSplitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *TLSRecordSplitConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.splitDone || len(b) < 5 || b[0] != 0x16 {
		c.splitDone = true
		c.mu.Unlock()
		return c.Conn.Write(b)
	}

	recLen := int(b[3])<<8 | int(b[4])
	if recLen < 2 || len(b) < 5+recLen {
		c.splitDone = true
		c.mu.Unlock()
		return c.Conn.Write(b)
	}

	payload := b[5 : 5+recLen]
	// Only split ClientHello (HandshakeType == 0x01).
	if payload[0] != 0x01 {
		c.splitDone = true
		c.mu.Unlock()
		return c.Conn.Write(b)
	}

	c.splitDone = true
	delay := c.delay
	c.mu.Unlock()

	split := findClientHelloSNISplit(payload)
	if split <= 0 || split >= len(payload) {
		split = len(payload) / 2
	}
	if split <= 0 || split >= len(payload) {
		return c.Conn.Write(b)
	}

	part1 := payload[:split]
	part2 := payload[split:]

	rec1 := make([]byte, 5+len(part1))
	rec1[0] = 0x16
	rec1[1] = b[1]
	rec1[2] = b[2]
	rec1[3] = byte(len(part1) >> 8)
	rec1[4] = byte(len(part1))
	copy(rec1[5:], part1)

	if _, err := writeAll(c.Conn, rec1); err != nil {
		return 0, err
	}

	if delay > 0 {
		time.Sleep(delay)
	}

	rec2 := make([]byte, 5+len(part2))
	rec2[0] = 0x16
	rec2[1] = b[1]
	rec2[2] = b[2]
	rec2[3] = byte(len(part2) >> 8)
	rec2[4] = byte(len(part2))
	copy(rec2[5:], part2)

	if _, err := writeAll(c.Conn, rec2); err != nil {
		return 0, err
	}

	if len(b) > 5+recLen {
		if _, err := writeAll(c.Conn, b[5+recLen:]); err != nil {
			return 0, err
		}
	}

	// Satisfy io.Writer contract: caller passed len(b) plaintext record bytes.
	return len(b), nil
}

func writeAll(w net.Conn, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		n, err := w.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// findClientHelloSNISplit returns a byte offset inside the TLS ClientHello
// handshake payload located in the middle of the SNI host_name field, or -1
// if no SNI extension is present or the payload is malformed.
func findClientHelloSNISplit(payload []byte) int {
	// ClientHello: msg_type(1) + length(3) + legacy_version(2) + random(32)
	if len(payload) < 39 || payload[0] != 0x01 {
		return -1
	}
	pos := 38

	// Session ID
	sidLen := int(payload[pos])
	pos++
	if pos+sidLen > len(payload) {
		return -1
	}
	pos += sidLen

	// Cipher suites
	if pos+2 > len(payload) {
		return -1
	}
	csLen := int(payload[pos])<<8 | int(payload[pos+1])
	pos += 2
	if pos+csLen > len(payload) {
		return -1
	}
	pos += csLen

	// Compression methods
	if pos+1 > len(payload) {
		return -1
	}
	cmLen := int(payload[pos])
	pos++
	if pos+cmLen > len(payload) {
		return -1
	}
	pos += cmLen

	// Extensions
	if pos+2 > len(payload) {
		return -1
	}
	extTotal := int(payload[pos])<<8 | int(payload[pos+1])
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(payload) {
		extEnd = len(payload)
	}

	for pos+4 <= extEnd {
		extType := int(payload[pos])<<8 | int(payload[pos+1])
		extLen := int(payload[pos+2])<<8 | int(payload[pos+3])
		pos += 4
		if pos+extLen > extEnd {
			return -1
		}
		if extType == 0x0000 && extLen >= 5 { // server_name extension
			listLen := int(payload[pos])<<8 | int(payload[pos+1])
			namePos := pos + 2
			listEnd := namePos + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for namePos+3 <= listEnd {
				nameType := payload[namePos]
				nameLen := int(payload[namePos+1])<<8 | int(payload[namePos+2])
				namePos += 3
				if namePos+nameLen > listEnd {
					return -1
				}
				if nameType == 0x00 && nameLen >= 2 {
					return namePos + nameLen/2
				}
				namePos += nameLen
			}
			return -1
		}
		pos += extLen
	}
	return -1
}
