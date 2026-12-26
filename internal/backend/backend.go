package backend

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"swapbench/internal/compile"
)

// The error classes of a connection that did not succeed.
const (
	HandshakeFailure = "handshake_failure" // the two sides could not agree
	Timeout          = "timeout"
	ConfigRejected   = "config_rejected" // the stack refused the settings
	Other            = "other"           // anything else; Detail has the raw text
)

// DefaultTimeout is the time limit of one handshake.
const DefaultTimeout = 5 * time.Second

// Result is what one client connection did.
type Result struct {
	OK         bool    `json:"ok"`
	Group      string  `json:"group"` // the policy name of the negotiated group
	TLSVersion string  `json:"tls_version"`
	ErrorClass string  `json:"error_class"`
	Detail     string  `json:"detail,omitempty"` // the stack's own error text
	DurationMS float64 `json:"duration_ms"`      // TCP connect to the client's handshake end
}

// Backend is one TLS stack. It listens and connects on 127.0.0.1 only.
type Backend interface {
	// Serve starts a server with these settings and the run's certificate.
	// Settings the stack refuses give a *ConfigError.
	Serve(ctx context.Context, s compile.Settings) (Server, error)
	// Dial makes one connection and verifies the server against the run's test
	// CA. A connection that fails is a Result; the error is for a run that
	// could not be carried out.
	Dial(ctx context.Context, addr string, s compile.Settings) (Result, error)
}

// Server is a running test server.
type Server interface {
	Addr() string
	Close() error
}

// ConfigError means a stack refused its settings.
type ConfigError struct{ Detail string }

func (e *ConfigError) Error() string { return ConfigRejected + ": " + e.Detail }

// loopbackPort refuses every address that is not 127.0.0.1.
func loopbackPort(addr string) (int, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(port)
	if host != "127.0.0.1" || err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("refusing to connect to %q: only 127.0.0.1 is allowed", addr)
	}
	return n, nil
}

var errServerClosed = errors.New("server already closed")
