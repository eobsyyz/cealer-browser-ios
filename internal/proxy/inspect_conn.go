package proxy

import (
	"encoding/hex"
	"net"
	"sync"
)

const inspectHexCap = 16

// InspectConn wraps a client net.Conn before tls.Server to record exact
// byte-level TLS handshake telemetry: total bytes read/written, first <=16 bytes
// received (e.g. 16 03 ... confirms ClientHello arrived), and last <=16 bytes
// received before EOF/close (e.g. 15 03 ... reveals a TLS Alert).
type InspectConn struct {
	net.Conn
	mu           sync.Mutex
	bytesRead    int64
	bytesWritten int64
	firstRead    []byte
	lastRead     []byte
}

// NewInspectConn wraps conn with byte-level TLS handshake inspection.
func NewInspectConn(conn net.Conn) *InspectConn {
	return &InspectConn{Conn: conn}
}

func (c *InspectConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.bytesRead += int64(n)
		if len(c.firstRead) < inspectHexCap {
			need := inspectHexCap - len(c.firstRead)
			if need > n {
				need = n
			}
			c.firstRead = append(c.firstRead, p[:need]...)
		}
		tailStart := 0
		if n > inspectHexCap {
			tailStart = n - inspectHexCap
		}
		c.lastRead = append(c.lastRead[:0], p[tailStart:n]...)
		c.mu.Unlock()
	}
	return n, err
}

func (c *InspectConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.mu.Lock()
		c.bytesWritten += int64(n)
		c.mu.Unlock()
	}
	return n, err
}

// CloseWrite forwards TCP half-close when supported by the underlying conn.
func (c *InspectConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Snapshot returns bytesRead, bytesWritten, firstReadHex, and lastReadHex.
func (c *InspectConn) Snapshot() (int64, int64, string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytesRead, c.bytesWritten, hex.EncodeToString(c.firstRead), hex.EncodeToString(c.lastRead)
}
