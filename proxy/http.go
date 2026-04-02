package proxy

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/ehc-io/web-proxy/auth"
	"github.com/ehc-io/web-proxy/bypass"
	"github.com/ehc-io/web-proxy/ca"
)

// Hop-by-hop headers to remove
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

type HTTPProxy struct {
	auth      *auth.Authenticator
	bypass    *bypass.List
	ca        *ca.Authority
	transport *http.Transport
	log       *slog.Logger
}

func NewHTTPProxy(
	a *auth.Authenticator,
	b *bypass.List,
	authority *ca.Authority,
	log *slog.Logger,
	connTimeout, idleTimeout time.Duration,
) *HTTPProxy {
	return &HTTPProxy{
		auth:   a,
		bypass: b,
		ca:     authority,
		log:    log,
		transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: connTimeout}).DialContext,
			IdleConnTimeout:    idleTimeout,
			MaxIdleConns:       100,
			DisableCompression: true,
		},
	}
}

func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *HTTPProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	if p.auth != nil && !p.auth.Check(w, r) {
		return
	}

	bypassed := p.bypass.Contains(r.URL.Host)

	// Remove hop-by-hop headers
	for _, h := range hopHeaders {
		r.Header.Del(h)
	}

	resp, err := p.transport.RoundTrip(r)
	if err != nil {
		p.log.Error("upstream error",
			"method", r.Method,
			"url", r.URL.String(),
			"error", err.Error(),
			"client", r.RemoteAddr,
		)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy response headers
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	written, _ := io.Copy(w, resp.Body)

	p.log.Info("HTTP",
		"method", r.Method,
		"url", r.URL.String(),
		"status", fmt.Sprintf("%d", resp.StatusCode),
		"latency", time.Since(start).Round(time.Millisecond).String(),
		"client", r.RemoteAddr,
		"bytes", formatBytes(written),
		"bypass", fmt.Sprintf("%v", bypassed),
	)
}

func (p *HTTPProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	if p.auth != nil && !p.auth.CheckConnect(r) {
		http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	host := r.Host

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		p.log.Error("hijack failed", "error", err.Error())
		return
	}

	clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	if p.bypass.Contains(host) {
		p.tunnel(clientConn, host, start)
		return
	}

	p.mitmConnect(clientConn, host, start)
}

// tunnel creates a raw TCP tunnel (no TLS inspection) for bypassed hosts.
func (p *HTTPProxy) tunnel(clientConn net.Conn, host string, start time.Time) {
	upstream, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		p.log.Error("tunnel dial failed", "host", host, "error", err.Error())
		clientConn.Close()
		return
	}

	var totalRead, totalWritten int64
	done := make(chan struct{}, 2)

	go func() {
		n, _ := io.Copy(upstream, clientConn)
		totalWritten += n
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(clientConn, upstream)
		totalRead += n
		done <- struct{}{}
	}()

	<-done
	clientConn.Close()
	upstream.Close()
	<-done

	p.log.Info("TUNNEL",
		"url", "https://"+host,
		"latency", time.Since(start).Round(time.Millisecond).String(),
		"bytes", formatBytes(totalRead+totalWritten),
		"bypass", "true",
	)
}

func formatBytes(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}
