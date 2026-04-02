package proxy

import (
	"net"
	"sync/atomic"
	"time"
)

type countingConn struct {
	net.Conn
	bytesRead    atomic.Int64
	bytesWritten atomic.Int64
	start        time.Time
	onClose      func(read, written int64, duration time.Duration)
}

func newCountingConn(c net.Conn, onClose func(int64, int64, time.Duration)) *countingConn {
	return &countingConn{
		Conn:    c,
		start:   time.Now(),
		onClose: onClose,
	}
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.bytesRead.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.bytesWritten.Add(int64(n))
	return n, err
}

func (c *countingConn) Close() error {
	if c.onClose != nil {
		c.onClose(c.bytesRead.Load(), c.bytesWritten.Load(), time.Since(c.start))
	}
	return c.Conn.Close()
}
