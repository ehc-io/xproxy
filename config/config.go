package config

import (
	"flag"
	"fmt"
	"os"
	"time"
)

type Config struct {
	HTTPAddr    string
	SOCKS5Addr  string
	CADir       string
	BypassFile  string
	BypassList  string
	AuthEnabled bool
	AuthUser    string
	AuthPass    string
	LogLevel    string
	ConnTimeout time.Duration
	IdleTimeout time.Duration
}

func Parse() (*Config, error) {
	c := &Config{}

	flag.StringVar(&c.HTTPAddr, "http-addr", ":8080", "HTTP proxy listen address")
	flag.StringVar(&c.SOCKS5Addr, "socks5-addr", ":1080", "SOCKS5 proxy listen address")
	flag.StringVar(&c.CADir, "ca-dir", "./certs", "Directory for CA cert and key")
	flag.StringVar(&c.BypassFile, "bypass-file", "", "Path to bypass list file")
	flag.StringVar(&c.BypassList, "bypass", "", "Comma-separated bypass entries (domains, IPs, CIDRs)")
	flag.BoolVar(&c.AuthEnabled, "auth", false, "Enable proxy authentication")
	flag.StringVar(&c.AuthUser, "auth-user", "", "Auth username (or WEB_PROXY_USER env)")
	flag.StringVar(&c.AuthPass, "auth-pass", "", "Auth password (or WEB_PROXY_PASS env)")
	flag.StringVar(&c.LogLevel, "log-level", "info", "Log level: debug, info, warn, error")
	flag.DurationVar(&c.ConnTimeout, "conn-timeout", 10*time.Second, "Upstream connection timeout")
	flag.DurationVar(&c.IdleTimeout, "idle-timeout", 60*time.Second, "Idle connection timeout")

	flag.Parse()

	// Env var fallbacks
	if c.AuthUser == "" {
		c.AuthUser = os.Getenv("WEB_PROXY_USER")
	}
	if c.AuthPass == "" {
		c.AuthPass = os.Getenv("WEB_PROXY_PASS")
	}

	if c.AuthEnabled && (c.AuthUser == "" || c.AuthPass == "") {
		return nil, fmt.Errorf("auth enabled but credentials not provided (use -auth-user/-auth-pass or WEB_PROXY_USER/WEB_PROXY_PASS)")
	}

	return c, nil
}
