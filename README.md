# xproxy

A lightweight forward proxy built in Go with **zero external dependencies**. Supports HTTP proxying, HTTPS interception (MITM), and SOCKS5 tunneling — all from a single binary.

## Features

- **HTTP Forward Proxy** — Proxies plain HTTP requests with full URL and latency logging
- **HTTPS MITM Inspection** — Intercepts TLS connections using auto-generated certificates, enabling full visibility into HTTPS traffic
- **SOCKS5 Proxy** — TCP-level tunneling supporting CONNECT with username/password authentication (RFC 1928/1929)
- **Auto-generated CA** — Creates an ECDSA P-256 root CA on first run; just trust it on your clients
- **Bypass List** — Skip proxy inspection for specific domains, IPs, or CIDRs
- **Optional Authentication** — Basic auth for both HTTP and SOCKS5, configurable via CLI or environment variables
- **Colored Logs** — Human-readable output with URL, HTTP method, status code, latency, client IP, and bytes transferred
- **Docker Ready** — Multi-stage Dockerfile with distroless runtime image; Docker Compose included

## Quick Start

### Docker Compose (recommended)

```bash
docker compose up -d
```

The proxy listens on:
- **Port 8080** — HTTP/HTTPS proxy
- **Port 1080** — SOCKS5 proxy

Override host ports with environment variables:

```bash
HTTP_PORT=8888 SOCKS5_PORT=11080 docker compose up -d
```

### Build from Source

Requires Go 1.24+.

```bash
go build -o xproxy .
./xproxy -http-addr :8080 -socks5-addr :1080
```

## Usage

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-http-addr` | `:8080` | HTTP proxy listen address |
| `-socks5-addr` | `:1080` | SOCKS5 proxy listen address |
| `-ca-dir` | `./certs` | Directory for auto-generated CA cert and key |
| `-bypass-file` | | Path to newline-delimited bypass list file |
| `-bypass` | | Comma-separated bypass entries (domains, IPs, CIDRs) |
| `-auth` | `false` | Enable proxy authentication |
| `-auth-user` | | Auth username (or `WEB_PROXY_USER` env var) |
| `-auth-pass` | | Auth password (or `WEB_PROXY_PASS` env var) |
| `-log-level` | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `-conn-timeout` | `10s` | Upstream connection timeout |
| `-idle-timeout` | `60s` | Idle connection timeout |

### Examples

**Basic proxy:**

```bash
./xproxy
```

**Custom ports with authentication:**

```bash
./xproxy -http-addr :9090 -socks5-addr :9091 -auth -auth-user admin -auth-pass secret
```

**With bypass list and debug logging:**

```bash
./xproxy -bypass-file bypass.txt -bypass "*.internal.corp,10.0.0.0/8" -log-level debug
```

**Using environment variables for credentials:**

```bash
export WEB_PROXY_USER=admin
export WEB_PROXY_PASS=secret
./xproxy -auth
```

## Client Configuration

### HTTP Proxy

```bash
# Plain HTTP
curl -x http://localhost:8080 http://example.com

# HTTPS with MITM (trust the CA cert)
curl -x http://localhost:8080 --cacert certs/ca.crt https://example.com

# With authentication
curl -x http://admin:secret@localhost:8080 http://example.com
```

### SOCKS5 Proxy

```bash
# SOCKS5
curl --socks5-hostname localhost:1080 http://example.com

# SOCKS5 with authentication
curl --socks5-hostname localhost:1080 --proxy-user admin:secret http://example.com
```

### Browser (Chrome/Firefox)

To use xproxy with a browser for HTTPS inspection, you need to trust the auto-generated CA certificate.

**1. Extract the CA certificate:**

```bash
# From Docker
docker compose cp web-proxy:/certs/ca.crt ./ca.crt

# Or find it locally
ls certs/ca.crt
```

**2. Install on macOS:**

```bash
# Option A: GUI
# Double-click ca.crt → Keychain Access opens
# Find "Web Proxy CA" → double-click → Trust → "Always Trust"

# Option B: Terminal
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ca.crt
```

**3. Install on Linux:**

```bash
sudo cp ca.crt /usr/local/share/ca-certificates/xproxy-ca.crt
sudo update-ca-certificates
```

**4. Install on Windows:**

```powershell
certutil -addstore -f "ROOT" ca.crt
```

**5. Configure your system/browser proxy** to point to `<host>:8080`.

### Docker Compose with Authentication

```bash
WEB_PROXY_AUTH=true \
WEB_PROXY_USER=admin \
WEB_PROXY_PASS=secret \
docker compose up -d
```

## Bypass List

The bypass list controls which destinations skip MITM inspection. Bypassed HTTPS connections are tunneled as raw TCP (no decryption). Supports three entry types:

| Type | Example | Matches |
|------|---------|---------|
| CIDR | `10.0.0.0/8` | Any IP in the range |
| IP | `192.168.1.1` | Exact IP match |
| Domain | `api.trusted.com` | Exact domain match |
| Domain glob | `*.internal.corp` | Any subdomain of `internal.corp` |

**Example `bypass.txt`:**

```
# Private networks
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16

# Loopback
127.0.0.1
localhost

# Domain patterns
*.internal.corp
api.trusted.com
```

## Log Output

Logs are human-readable with ANSI colors. Each request shows timestamp, level, protocol, method, URL, status, latency, client IP, and bytes transferred.

```
2026-04-02 18:48:19  INFO  HTTP      GET  http://httpbin.org/get            200  220ms  172.26.0.1  252B
2026-04-02 18:48:25  INFO  HTTPS     GET  https://httpbin.org:443/get       200  74ms   253B  mitm=true
2026-04-02 18:48:29  INFO  SOCKS5    tcp://httpbin.org:80                        38ms   172.26.0.1  559B
```

Color coding:
- **Status**: 2xx green, 3xx cyan, 4xx yellow, 5xx red
- **Latency**: >1s red, >500ms yellow
- **Level**: DEBUG cyan, INFO green, WARN yellow, ERROR red

## Architecture

```
┌─────────────┐     ┌──────────────────────────────────┐
│   Client     │────▶│  HTTP Listener (:8080)            │
│  (browser,   │     │                                    │
│   curl, etc) │     │  GET/POST → handleHTTP()           │
│              │     │    ├─ auth check                   │
│              │     │    ├─ bypass check                 │
│              │     │    ├─ forward via transport         │
│              │     │    └─ log (method, url, status,    │
│              │     │         latency, bytes)            │
│              │     │                                    │
│              │     │  CONNECT → handleConnect()         │
│              │     │    ├─ auth check                   │
│              │     │    ├─ if bypass: raw TCP tunnel    │
│              │     │    └─ else: MITM TLS intercept     │
│              │     │         ├─ generate leaf cert      │
│              │     │         ├─ TLS handshake w/ client │
│              │     │         ├─ read inner HTTP reqs    │
│              │     │         ├─ forward upstream        │
│              │     │         └─ log each request        │
└─────────────┘     └──────────────────────────────────┘

┌─────────────┐     ┌──────────────────────────────────┐
│   Client     │────▶│  SOCKS5 Listener (:1080)          │
│  (any TCP)   │     │                                    │
│              │     │  ├─ RFC 1928 handshake             │
│              │     │  ├─ optional user/pass auth        │
│              │     │  ├─ CONNECT to destination         │
│              │     │  ├─ bidirectional copy              │
│              │     │  └─ log (dest, latency, bytes)     │
└─────────────┘     └──────────────────────────────────┘
```

### Package Structure

| Package | Responsibility |
|---------|---------------|
| `main` | Entrypoint, wiring, graceful shutdown |
| `config` | CLI flag parsing, env var fallbacks, validation |
| `logger` | Colored `slog.Handler` with ANSI output |
| `ca` | Root CA generation/loading, on-the-fly leaf cert signing |
| `bypass` | Bypass list parsing and matching (domain, IP, CIDR) |
| `auth` | Basic auth for HTTP (`Proxy-Authorization`) and SOCKS5 |
| `proxy` | HTTP proxy, MITM interception, SOCKS5 server, connection tracking |

### Key Design Decisions

- **Zero external dependencies** — everything is Go stdlib. The SOCKS5 server is a custom RFC 1928/1929 implementation (~200 lines)
- **ECDSA P-256** for all certificates — faster key generation than RSA, universally supported
- **24-hour leaf certs** with in-memory cache — short-lived to avoid stale certs, cache lost on restart
- **Single binary, dual listeners** — HTTP and SOCKS5 run in the same process sharing config and auth

## Docker

### Dockerfile

Multi-stage build: `golang:1.24-alpine` for building, `distroless/static` for runtime. Final image contains only the static binary (~7MB).

### docker-compose.yml

```yaml
services:
  web-proxy:
    build: .
    ports:
      - "${HTTP_PORT:-8080}:8080"
      - "${SOCKS5_PORT:-1080}:1080"
    volumes:
      - ./certs:/certs
      - ./bypass.txt:/bypass.txt:ro
    environment:
      - WEB_PROXY_USER=${WEB_PROXY_USER:-}
      - WEB_PROXY_PASS=${WEB_PROXY_PASS:-}
    command:
      - "-http-addr=:8080"
      - "-socks5-addr=:1080"
      - "-ca-dir=/certs"
      - "-bypass-file=/bypass.txt"
      - "-auth=${WEB_PROXY_AUTH:-false}"
      - "-log-level=${LOG_LEVEL:-info}"
    restart: unless-stopped
```

## License

MIT
