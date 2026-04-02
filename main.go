package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/ehc-io/web-proxy/auth"
	"github.com/ehc-io/web-proxy/bypass"
	"github.com/ehc-io/web-proxy/ca"
	"github.com/ehc-io/web-proxy/config"
	"github.com/ehc-io/web-proxy/logger"
	"github.com/ehc-io/web-proxy/proxy"
)

func main() {
	cfg, err := config.Parse()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	log := logger.New(os.Stderr, cfg.LogLevel)

	authority, err := ca.LoadOrGenerate(cfg.CADir, log)
	if err != nil {
		log.Error("failed to initialize CA", "error", err)
		os.Exit(1)
	}

	bypassList, err := bypass.Parse(cfg.BypassFile, cfg.BypassList)
	if err != nil {
		log.Error("failed to parse bypass list", "error", err)
		os.Exit(1)
	}

	var authenticator *auth.Authenticator
	if cfg.AuthEnabled {
		authenticator = auth.New(cfg.AuthUser, cfg.AuthPass)
		log.Info("authentication enabled")
	}

	httpProxy := proxy.NewHTTPProxy(authenticator, bypassList, authority, log, cfg.ConnTimeout, cfg.IdleTimeout)

	socksServer, err := proxy.NewSOCKS5Server(authenticator, bypassList, log, cfg.ConnTimeout)
	if err != nil {
		log.Error("failed to create SOCKS5 server", "error", err)
		os.Exit(1)
	}

	httpLn, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		log.Error("failed to listen", "addr", cfg.HTTPAddr, "error", err)
		os.Exit(1)
	}

	socksLn, err := net.Listen("tcp", cfg.SOCKS5Addr)
	if err != nil {
		log.Error("failed to listen", "addr", cfg.SOCKS5Addr, "error", err)
		os.Exit(1)
	}

	log.Info("web-proxy started",
		"http", cfg.HTTPAddr,
		"socks5", cfg.SOCKS5Addr,
		"auth", cfg.AuthEnabled,
		"ca_dir", cfg.CADir,
	)

	go func() {
		if err := http.Serve(httpLn, httpProxy); err != nil {
			log.Error("HTTP proxy error", "error", err)
		}
	}()

	go func() {
		if err := socksServer.Serve(socksLn); err != nil {
			log.Error("SOCKS5 proxy error", "error", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Info("shutting down")
	httpLn.Close()
	socksLn.Close()
}
