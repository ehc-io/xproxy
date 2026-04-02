package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
)

type Authenticator struct {
	user string
	pass string
}

func New(user, pass string) *Authenticator {
	return &Authenticator{user: user, pass: pass}
}

// Check validates Proxy-Authorization header. Returns true if valid.
// Writes 407 and returns false if invalid.
func (a *Authenticator) Check(w http.ResponseWriter, r *http.Request) bool {
	authHeader := r.Header.Get("Proxy-Authorization")
	if authHeader == "" {
		w.Header().Set("Proxy-Authenticate", `Basic realm="web-proxy"`)
		http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
		return false
	}

	if !strings.HasPrefix(authHeader, "Basic ") {
		http.Error(w, "Unsupported auth method", http.StatusProxyAuthRequired)
		return false
	}

	decoded, err := base64.StdEncoding.DecodeString(authHeader[6:])
	if err != nil {
		http.Error(w, "Invalid auth encoding", http.StatusProxyAuthRequired)
		return false
	}

	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		http.Error(w, "Invalid auth format", http.StatusProxyAuthRequired)
		return false
	}

	userOK := subtle.ConstantTimeCompare([]byte(parts[0]), []byte(a.user)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(parts[1]), []byte(a.pass)) == 1
	if !userOK || !passOK {
		http.Error(w, "Invalid credentials", http.StatusProxyAuthRequired)
		return false
	}

	return true
}

// CheckConnect validates auth for CONNECT requests where we can't use http.Error.
// Returns true if valid. Writes 407 directly to the hijacked connection if invalid.
func (a *Authenticator) CheckConnect(r *http.Request) bool {
	authHeader := r.Header.Get("Proxy-Authorization")
	if authHeader == "" {
		return false
	}

	if !strings.HasPrefix(authHeader, "Basic ") {
		return false
	}

	decoded, err := base64.StdEncoding.DecodeString(authHeader[6:])
	if err != nil {
		return false
	}

	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return false
	}

	userOK := subtle.ConstantTimeCompare([]byte(parts[0]), []byte(a.user)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(parts[1]), []byte(a.pass)) == 1
	return userOK && passOK
}

// Valid implements the go-socks5 CredentialStore interface.
func (a *Authenticator) Valid(user, password string) bool {
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(a.user)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(password), []byte(a.pass)) == 1
	return userOK && passOK
}
