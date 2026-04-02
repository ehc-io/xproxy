package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/ehc-io/web-proxy/auth"
	"github.com/ehc-io/web-proxy/bypass"
)

// SOCKS5 constants (RFC 1928, RFC 1929)
const (
	socks5Version = 0x05

	authNone     = 0x00
	authUserPass = 0x02
	authNoAccept = 0xFF

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess         = 0x00
	repGeneralFailure  = 0x01
	repConnRefused     = 0x05
	repCmdNotSupported = 0x07
	repAddrNotSupported = 0x08
)

type SOCKS5Server struct {
	auth        *auth.Authenticator
	bypass      *bypass.List
	log         *slog.Logger
	connTimeout time.Duration
}

func NewSOCKS5Server(
	a *auth.Authenticator,
	b *bypass.List,
	log *slog.Logger,
	connTimeout time.Duration,
) (*SOCKS5Server, error) {
	return &SOCKS5Server{
		auth:        a,
		bypass:      b,
		log:         log,
		connTimeout: connTimeout,
	}, nil
}

func (s *SOCKS5Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go s.handleConn(conn)
	}
}

func (s *SOCKS5Server) handleConn(conn net.Conn) {
	defer conn.Close()

	// 1. Greeting: client sends version + auth methods
	if err := s.negotiate(conn); err != nil {
		s.log.Debug("SOCKS5 negotiate failed", "error", err.Error(), "client", conn.RemoteAddr())
		return
	}

	// 2. Read connect request
	dest, err := s.readRequest(conn)
	if err != nil {
		s.log.Debug("SOCKS5 request failed", "error", err.Error(), "client", conn.RemoteAddr())
		return
	}

	// 3. Connect upstream
	start := time.Now()
	upstream, err := net.DialTimeout("tcp", dest, s.connTimeout)
	if err != nil {
		s.log.Error("SOCKS5 dial failed", "dest", dest, "error", err.Error())
		s.sendReply(conn, repConnRefused, "0.0.0.0", 0)
		return
	}

	// Send success reply
	localAddr := upstream.LocalAddr().(*net.TCPAddr)
	s.sendReply(conn, repSuccess, localAddr.IP.String(), uint16(localAddr.Port))

	bypassed := s.bypass.Contains(dest)
	s.log.Debug("SOCKS5 connect", "dest", dest, "bypass", fmt.Sprintf("%v", bypassed), "client", conn.RemoteAddr().String())

	// 4. Bidirectional copy
	var totalRead, totalWritten int64
	done := make(chan struct{}, 2)

	go func() {
		n, _ := io.Copy(upstream, conn)
		totalWritten += n
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(conn, upstream)
		totalRead += n
		done <- struct{}{}
	}()

	<-done
	conn.Close()
	upstream.Close()
	<-done

	s.log.Info("SOCKS5",
		"url", fmt.Sprintf("tcp://%s", dest),
		"latency", time.Since(start).Round(time.Millisecond).String(),
		"client", conn.RemoteAddr().String(),
		"bytes", formatBytes(totalRead+totalWritten),
	)
}

func (s *SOCKS5Server) negotiate(conn net.Conn) error {
	// Read: VER | NMETHODS | METHODS
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version: %d", header[0])
	}

	methods := make([]byte, header[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	if s.auth != nil {
		// Require username/password auth
		if !containsByte(methods, authUserPass) {
			conn.Write([]byte{socks5Version, authNoAccept})
			return errors.New("client does not support user/pass auth")
		}
		conn.Write([]byte{socks5Version, authUserPass})

		// RFC 1929: username/password sub-negotiation
		// VER | ULEN | UNAME | PLEN | PASSWD
		authVer := make([]byte, 1)
		if _, err := io.ReadFull(conn, authVer); err != nil {
			return err
		}

		ulenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, ulenBuf); err != nil {
			return err
		}
		uname := make([]byte, ulenBuf[0])
		if _, err := io.ReadFull(conn, uname); err != nil {
			return err
		}

		plenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, plenBuf); err != nil {
			return err
		}
		passwd := make([]byte, plenBuf[0])
		if _, err := io.ReadFull(conn, passwd); err != nil {
			return err
		}

		if !s.auth.Valid(string(uname), string(passwd)) {
			conn.Write([]byte{0x01, 0x01}) // auth failure
			return errors.New("invalid SOCKS5 credentials")
		}
		conn.Write([]byte{0x01, 0x00}) // auth success
	} else {
		// No auth
		if !containsByte(methods, authNone) {
			conn.Write([]byte{socks5Version, authNoAccept})
			return errors.New("client does not support no-auth")
		}
		conn.Write([]byte{socks5Version, authNone})
	}

	return nil
}

func (s *SOCKS5Server) readRequest(conn net.Conn) (string, error) {
	// VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", err
	}

	if header[0] != socks5Version {
		return "", fmt.Errorf("unsupported version: %d", header[0])
	}
	if header[1] != cmdConnect {
		s.sendReply(conn, repCmdNotSupported, "0.0.0.0", 0)
		return "", fmt.Errorf("unsupported command: %d", header[1])
	}

	var host string
	switch header[3] {
	case atypIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", err
		}
		host = net.IP(addr).String()

	case atypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", err
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return "", err
		}
		host = string(domain)

	case atypIPv6:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", err
		}
		host = net.IP(addr).String()

	default:
		s.sendReply(conn, repAddrNotSupported, "0.0.0.0", 0)
		return "", fmt.Errorf("unsupported address type: %d", header[3])
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf)

	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func (s *SOCKS5Server) sendReply(conn net.Conn, rep byte, bindAddr string, bindPort uint16) {
	ip := net.ParseIP(bindAddr)
	if ip == nil {
		ip = net.IPv4zero
	}
	ip4 := ip.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}

	reply := []byte{socks5Version, rep, 0x00, atypIPv4}
	reply = append(reply, ip4...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, bindPort)
	reply = append(reply, portBytes...)
	conn.Write(reply)
}

func containsByte(s []byte, b byte) bool {
	for _, v := range s {
		if v == b {
			return true
		}
	}
	return false
}
