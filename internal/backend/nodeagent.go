package backend

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"
	"time"

	opensslnode "swapbench/backends/openssl-node"
	"swapbench/internal/compile"
	"swapbench/internal/policy"
)

const (
	maxLine = 64 << 10 // of one message to or from the agent, as in agent.mjs
	// startTimeout covers starting Node; replyMargin is the time an agent has
	// beyond its own limit before it is taken to be stuck.
	startTimeout = 10 * time.Second
	replyMargin  = 5 * time.Second
	exitGrace    = time.Second
)

// NodeOptions says how to start the openssl backend.
type NodeOptions struct {
	Path    string // the Node binary
	PKI     *PKI
	Timeout time.Duration // of one handshake; DefaultTimeout if zero

	stderr *os.File // tests only: given to the child as it is
}

// NodeBackend is OpenSSL through the tls module of a Node child process.
type NodeBackend struct {
	NodeVersion    string
	OpenSSLVersion string

	pki     *PKI
	timeout time.Duration
	child   *child
	stdin   *os.File
	stdout  *os.File
	lines   chan agentLine
	closed  chan struct{}
	close   sync.Once
	stop    func() bool // detaches the parent context

	mu     sync.Mutex // one request at a time
	lastID int
	broken error // set once; the agent is then dead
}

type agentLine struct {
	data []byte
	err  error
}

type agentReply struct {
	ID         int     `json:"id"`
	Error      string  `json:"error"` // the request could not be carried out
	Node       string  `json:"node"`
	OpenSSL    string  `json:"openssl"`
	Server     int     `json:"server"`
	Port       int     `json:"port"`
	OK         bool    `json:"ok"`
	Group      string  `json:"group"`
	TLSVersion string  `json:"tls_version"`
	ErrorClass string  `json:"error_class"`
	Detail     string  `json:"detail"`
	DurationMS float64 `json:"duration_ms"`
}

// StartNode starts the agent. It is killed when ctx is cancelled, on Close, and
// by the kernel if this program dies.
func StartNode(ctx context.Context, opts NodeOptions) (*NodeBackend, error) {
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	stdinRead, stdinWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stdoutRead, stdoutWrite, err := os.Pipe()
	if err != nil {
		stdinRead.Close()
		stdinWrite.Close()
		return nil, err
	}
	cmd := exec.Command(opts.Path, "--input-type=module", "--eval", opensslnode.Agent)
	cmd.Stdin, cmd.Stdout = stdinRead, stdoutWrite
	stderr := &limited{max: 2 << 10}
	if opts.stderr != nil {
		cmd.Stderr = opts.stderr
	} else {
		cmd.Stderr = stderr
	}
	c, err := startChild(cmd)
	stdinRead.Close()
	stdoutWrite.Close()
	if err != nil {
		stdinWrite.Close()
		stdoutRead.Close()
		return nil, fmt.Errorf("start the node agent: %w", err)
	}
	b := &NodeBackend{
		pki:     opts.PKI,
		timeout: opts.Timeout,
		child:   c,
		stdin:   stdinWrite,
		stdout:  stdoutRead,
		lines:   make(chan agentLine),
		closed:  make(chan struct{}),
	}
	go b.read()
	b.stop = context.AfterFunc(ctx, b.kill)

	reply, err := b.call(ctx, map[string]any{"op": "hello"}, startTimeout)
	if err == nil && (reply.Node == "" || reply.OpenSSL == "") {
		err = errors.New("node agent: hello has no versions")
	}
	if err != nil {
		b.Close()
		if text := bytes.TrimSpace(stderr.buf.Bytes()); len(text) > 0 {
			err = fmt.Errorf("%w; stderr: %s", err, text)
		}
		return nil, err
	}
	b.NodeVersion, b.OpenSSLVersion = reply.Node, reply.OpenSSL
	return b, nil
}

// read passes the agent's lines on, one at a time, until the first that cannot
// be read.
func (b *NodeBackend) read() {
	r := bufio.NewReaderSize(b.stdout, maxLine)
	for {
		data, err := r.ReadSlice('\n')
		line := agentLine{data: slices.Clone(data)}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			line.err = fmt.Errorf("reply is longer than %d bytes", maxLine)
		case errors.Is(err, io.EOF) && len(data) > 0:
			line.err = errors.New("reply was cut off")
		case err != nil:
			line.err = fmt.Errorf("no reply, the agent is gone: %w", err)
		}
		select {
		case b.lines <- line:
		case <-b.closed:
			return
		}
		if line.err != nil {
			return
		}
	}
}

// call sends one request and waits for its reply, within a time limit. Any
// failure of the exchange kills the agent: what it would say next is unknown.
// Errors never quote a message, because a request can hold the server's key.
func (b *NodeBackend) call(ctx context.Context, request map[string]any, timeout time.Duration) (agentReply, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var reply agentReply
	if b.broken != nil {
		return reply, b.broken
	}
	b.lastID++
	request["id"] = b.lastID
	data, err := json.Marshal(request)
	if err != nil {
		return reply, err
	}
	if len(data) >= maxLine {
		return reply, fmt.Errorf("node agent: request is longer than %d bytes", maxLine)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fail := func(err error) (agentReply, error) {
		b.broken = fmt.Errorf("node agent: %w", err)
		b.kill()
		return agentReply{}, b.broken
	}

	deadline, _ := ctx.Deadline()
	if err := b.stdin.SetWriteDeadline(deadline); err != nil {
		return fail(err)
	}
	if _, err := b.stdin.Write(append(data, '\n')); err != nil {
		return fail(fmt.Errorf("send the request: %w", err))
	}
	var line agentLine
	select {
	case line = <-b.lines:
	case <-ctx.Done():
		return fail(fmt.Errorf("no reply in time: %w", ctx.Err()))
	case <-b.closed:
		return fail(errors.New("closed"))
	}
	if line.err != nil {
		return fail(line.err)
	}
	dec := json.NewDecoder(bytes.NewReader(line.data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reply); err != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		return fail(fmt.Errorf("broken reply line of %d bytes", len(line.data)))
	}
	switch {
	case reply.ID != b.lastID && reply.Error != "":
		return fail(errors.New(reply.Error))
	case reply.ID != b.lastID:
		return fail(fmt.Errorf("reply has id %d, want %d", reply.ID, b.lastID))
	case reply.Error != "":
		return reply, fmt.Errorf("node agent: %s", reply.Error)
	}
	return reply, nil
}

// kill ends the agent now.
func (b *NodeBackend) kill() {
	b.close.Do(func() {
		close(b.closed)
		b.stdin.Close()
		b.child.stop()
		b.stdout.Close()
	})
}

// Close ends the agent: it exits by itself when its stdin closes, and is killed
// if it does not.
func (b *NodeBackend) Close() error {
	if b.stop != nil {
		b.stop()
	}
	b.stdin.Close()
	select {
	case <-b.child.done:
	case <-time.After(exitGrace):
	}
	b.kill()
	return nil
}

type nodeServer struct {
	backend *NodeBackend
	id      int
	addr    string
}

func (s *nodeServer) Addr() string { return s.addr }

func (s *nodeServer) Close() error {
	_, err := s.backend.call(context.Background(), map[string]any{"op": "close", "server": s.id}, replyMargin)
	return err
}

// Serve implements Backend.
func (b *NodeBackend) Serve(ctx context.Context, s compile.Settings) (Server, error) {
	reply, err := b.call(ctx, map[string]any{
		"op":         "serve",
		"cert":       string(b.pki.certPEM),
		"key":        string(b.pki.keyPEM),
		"ecdhCurve":  s.ECDHCurve,
		"minVersion": s.NodeMinVersion,
		"timeoutMs":  b.timeout.Milliseconds(),
	}, b.timeout+replyMargin)
	switch {
	case err != nil:
		return nil, err
	case reply.ErrorClass == ConfigRejected:
		return nil, &ConfigError{reply.Detail}
	case reply.Port == 0 || reply.ErrorClass != "":
		return nil, errors.New("node agent: serve gave no port")
	}
	return &nodeServer{backend: b, id: reply.Server, addr: fmt.Sprintf("127.0.0.1:%d", reply.Port)}, nil
}

// Dial implements Backend.
func (b *NodeBackend) Dial(ctx context.Context, addr string, s compile.Settings) (Result, error) {
	port, err := loopbackPort(addr)
	if err != nil {
		return Result{}, err
	}
	reply, err := b.call(ctx, map[string]any{
		"op":         "dial",
		"port":       port,
		"ca":         string(b.pki.caPEM),
		"ecdhCurve":  s.ECDHCurve,
		"minVersion": s.NodeMinVersion,
		"timeoutMs":  b.timeout.Milliseconds(),
	}, b.timeout+replyMargin)
	if err != nil {
		return Result{}, err
	}
	classes := []string{HandshakeFailure, Timeout, ConfigRejected, Other}
	if reply.OK && (reply.ErrorClass != "" || reply.TLSVersion == "") ||
		!reply.OK && !slices.Contains(classes, reply.ErrorClass) {
		return Result{}, errors.New("node agent: dial reply is not a result")
	}
	return Result{
		OK:         reply.OK,
		Group:      openSSLGroupName(reply.Group),
		TLSVersion: reply.TLSVersion,
		ErrorClass: reply.ErrorClass,
		Detail:     reply.Detail,
		DurationMS: reply.DurationMS,
	}, nil
}

// openSSLGroupName turns OpenSSL's name into the policy name.
func openSSLGroupName(name string) string {
	for _, g := range policy.Groups() {
		if g.OpenSSL == name {
			return g.Name
		}
	}
	return name
}

// limited keeps the first max bytes written to it.
type limited struct {
	buf bytes.Buffer
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	n := len(p)
	l.buf.Write(p[:min(n, l.max-l.buf.Len())])
	return n, nil
}
