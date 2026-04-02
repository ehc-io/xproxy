package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

func (p *HTTPProxy) mitmConnect(clientConn net.Conn, host string, connectStart time.Time) {
	defer clientConn.Close()

	// Strip port for SNI-based cert generation
	hostname, _, err := net.SplitHostPort(host)
	if err != nil {
		hostname = host
	}

	tlsConfig := &tls.Config{
		GetCertificate: p.ca.GetCertificate,
		ServerName:     hostname,
	}

	tlsConn := tls.Server(clientConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		p.log.Error("MITM handshake failed", "host", host, "error", err.Error())
		return
	}
	defer tlsConn.Close()

	reader := bufio.NewReader(tlsConn)

	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				p.log.Debug("MITM read error", "host", host, "error", err.Error())
			}
			return
		}

		start := time.Now()

		req.URL.Scheme = "https"
		req.URL.Host = host
		req.RequestURI = ""

		// Remove hop-by-hop headers
		for _, h := range hopHeaders {
			req.Header.Del(h)
		}

		resp, err := p.transport.RoundTrip(req)
		if err != nil {
			p.log.Error("MITM upstream error",
				"method", req.Method,
				"url", req.URL.String(),
				"error", err.Error(),
			)
			// Send 502 back through the TLS connection
			errResp := &http.Response{
				StatusCode: http.StatusBadGateway,
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
				Body:       http.NoBody,
			}
			errResp.Write(tlsConn)
			continue
		}

		resp.Write(tlsConn)

		var bodySize int64
		if resp.ContentLength > 0 {
			bodySize = resp.ContentLength
		}
		resp.Body.Close()

		p.log.Info("HTTPS",
			"method", req.Method,
			"url", req.URL.String(),
			"status", fmt.Sprintf("%d", resp.StatusCode),
			"latency", time.Since(start).Round(time.Millisecond).String(),
			"bytes", formatBytes(bodySize),
			"mitm", "true",
		)
	}
}
