// Package source defines where Dex client definitions are read from.
package source

import (
	"context"
	"net"
	"net/url"
	"strings"
	"time"
)

// Entry is one client definition in a source. Data is nil when the secret is
// deleted (for example a KV v2 soft delete) or could not be read; then Err
// says why. Err never contains secret values.
type Entry struct {
	Key  string
	Data map[string]any
	Err  string
}

// Source is a secret backend.
type Source interface {
	// Name identifies the backend in logs and metrics.
	Name() string
	// Connect connects and authenticates.
	Connect(ctx context.Context) error
	// EnsureSession keeps credentials valid for at least minTTL.
	EnsureSession(ctx context.Context, minTTL time.Duration) error
	// ReadSecrets returns all client definitions. It fails only when the
	// definitions cannot be listed; a bad single secret is an Entry with Err.
	ReadSecrets(ctx context.Context) ([]Entry, error)
	// Close releases connections and credentials.
	Close(ctx context.Context)
}

// Error means the source cannot be read: a sync must not act on partial data.
type Error struct {
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.Err }

// Errorf wraps err in a source Error.
func Errorf(err error, message string) *Error { return &Error{Message: message, Err: err} }

// IsPlaintextRemote reports whether rawURL is an http:// URL that leaves the
// machine, where credentials and secrets would travel unencrypted.
// Loopback addresses are fine, local tests need them.
func IsPlaintextRemote(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return true
}
