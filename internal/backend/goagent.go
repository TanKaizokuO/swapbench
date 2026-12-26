package backend

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"swapbench/internal/compile"
	"swapbench/internal/policy"
)

// GoBackend is Go's crypto/tls, in this process.
type GoBackend struct {
	pki     *PKI
	Timeout time.Duration // of one handshake
}

// NewGo returns the go backend.
func NewGo(pki *PKI) *GoBackend { return &GoBackend{pki: pki, Timeout: DefaultTimeout} }

// goConfig refuses what crypto/tls would quietly accept: an empty list means its
// default groups, and it skips a CurveID it does not implement.
func goConfig(s compile.Settings) (*tls.Config, error) {
	config := &tls.Config{}
	switch s.MinVersion {
	case "VersionTLS12":
		config.MinVersion = tls.VersionTLS12
	case "VersionTLS13":
		config.MinVersion = tls.VersionTLS13
	default:
		return nil, &ConfigError{fmt.Sprintf("unknown MinVersion %q", s.MinVersion)}
	}
	if len(s.CurvePreferences) == 0 {
		return nil, &ConfigError{"CurvePreferences is empty"}
	}
	for _, name := range s.CurvePreferences {
		id, ok := curveByName(name)
		if !ok {
			return nil, &ConfigError{fmt.Sprintf("unknown CurveID %q", name)}
		}
		config.CurvePreferences = append(config.CurvePreferences, id)
	}
	return config, nil
}

func curveByName(name string) (tls.CurveID, bool) {
	for _, g := range policy.Groups() {
		if g.GoID.String() == name {
			return g.GoID, true
		}
	}
	return 0, false
}

func groupName(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	for _, g := range policy.Groups() {
		if g.GoID == id {
			return g.Name
		}
	}
	return id.String()
}

type goServer struct {
	listener net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func (s *goServer) Addr() string { return s.listener.Addr().String() }

// Close stops the server and waits for its connections.
func (s *goServer) Close() error {
	s.cancel()
	err := s.listener.Close()
	s.wg.Wait()
	if errors.Is(err, net.ErrClosed) {
		return errServerClosed
	}
	return err
}

// Serve implements Backend.
func (b *GoBackend) Serve(ctx context.Context, settings compile.Settings) (Server, error) {
	config, err := goConfig(settings)
	if err != nil {
		return nil, err
	}
	config.Certificates = []tls.Certificate{b.pki.server}
	config.SessionTicketsDisabled = true
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	// The server outlives ctx, which only bounds its start.
	serving, cancel := context.WithCancel(context.Background())
	s := &goServer{listener: listener, cancel: cancel}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				b.answer(serving, raw, config)
			}()
		}
	}()
	return s, nil
}

func (b *GoBackend) answer(ctx context.Context, raw net.Conn, config *tls.Config) {
	ctx, cancel := context.WithTimeout(ctx, b.Timeout)
	defer cancel()
	conn := tls.Server(raw, config)
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(b.Timeout)); err != nil {
		return
	}
	if conn.HandshakeContext(ctx) == nil {
		// Tells the client that this side finished the handshake too.
		_, _ = conn.Write([]byte("ok\n"))
	}
}

// Dial implements Backend.
func (b *GoBackend) Dial(ctx context.Context, addr string, settings compile.Settings) (Result, error) {
	if _, err := loopbackPort(addr); err != nil {
		return Result{}, err
	}
	config, err := goConfig(settings)
	var rejected *ConfigError
	if errors.As(err, &rejected) {
		return Result{ErrorClass: ConfigRejected, Detail: rejected.Detail}, nil
	}
	config.RootCAs = b.pki.roots
	config.ServerName = "127.0.0.1"

	limited, cancel := context.WithTimeout(ctx, b.Timeout)
	defer cancel()
	start := time.Now()
	elapsed := func() float64 { return float64(time.Since(start).Microseconds()) / 1000 }
	failed := func(err error) (Result, error) {
		if ctx.Err() != nil { // the caller gave up: nothing was measured
			return Result{}, ctx.Err()
		}
		return Result{ErrorClass: classify(err), Detail: err.Error(), DurationMS: elapsed()}, nil
	}

	raw, err := (&net.Dialer{}).DialContext(limited, "tcp", addr)
	if err != nil {
		return failed(err)
	}
	conn := tls.Client(raw, config)
	defer conn.Close()
	deadline, _ := limited.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return failed(err)
	}
	if err := conn.HandshakeContext(limited); err != nil {
		return failed(err)
	}
	duration := elapsed()
	if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
		return failed(err)
	}
	state := conn.ConnectionState()
	return Result{
		OK:         true,
		Group:      groupName(state.CurveID),
		TLSVersion: strings.Replace(tls.VersionName(state.Version), "TLS ", "TLSv", 1),
		DurationMS: duration,
	}, nil
}

// classify reads the error text, because crypto/tls does not export the type of
// a TCP alert.
func classify(err error) string {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.As(err, &netErr) && netErr.Timeout() {
		return Timeout
	}
	for _, text := range []string{
		"remote error: tls: handshake failure",
		"remote error: tls: protocol version not supported",
		"tls: server selected unsupported",
		"tls: no supported key exchange",
		"tls: no supported versions",
	} {
		if strings.Contains(err.Error(), text) {
			return HandshakeFailure
		}
	}
	return Other
}
