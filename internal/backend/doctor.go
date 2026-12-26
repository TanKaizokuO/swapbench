// Package backend drives the TLS stacks that SwapBench measures.
//
// Experimental. Not audited. Not for production use.
package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"swapbench/internal/policy"
)

// DefaultNode is the Node binary used when SWAPBENCH_NODE is not set.
const DefaultNode = "/usr/bin/node"

const (
	probeTimeout = 5 * time.Second
	maxProbeOut  = 64 << 10
)

//go:embed probe.mjs
var probeScript string

// Report is what doctor found. The groups are measured, not looked up.
type Report struct {
	GoVersion      string
	Go             Groups
	NodePath       string
	NodeVersion    string
	OpenSSLVersion string
	OpenSSL        Groups
}

// Groups sorts the known groups by whether a backend negotiated them.
type Groups struct {
	Hybrid    []string
	Classical []string
	Rejected  []string // "name: reason"
}

func (g *Groups) add(group policy.Group, ok bool, reason string) {
	switch {
	case !ok:
		g.Rejected = append(g.Rejected, group.Name+": "+reason)
	case group.Hybrid:
		g.Hybrid = append(g.Hybrid, group.Name)
	default:
		g.Classical = append(g.Classical, group.Name)
	}
}

// Diagnose measures both backends. The report is filled as far as it got, also
// when the error says why this machine cannot run SwapBench.
func Diagnose(ctx context.Context, nodePath string) (Report, error) {
	r := Report{GoVersion: runtime.Version(), NodePath: nodePath}
	pki, err := NewPKI()
	if err != nil {
		return r, err
	}
	for _, g := range policy.Groups() {
		err := probeGo(ctx, pki, g)
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		r.Go.add(g, err == nil, reason)
	}
	if err := probeNode(ctx, pki, &r); err != nil {
		return r, fmt.Errorf("node %s: %w", nodePath, err)
	}
	if !atLeast35(r.OpenSSLVersion) {
		return r, fmt.Errorf("OpenSSL %q inside Node is older than 3.5: set SWAPBENCH_NODE to a newer Node", r.OpenSSLVersion)
	}
	return r, missingHybrid(r)
}

func missingHybrid(r Report) error {
	want := 0
	for _, g := range policy.Groups() {
		if g.Hybrid {
			want++
		}
	}
	if len(r.Go.Hybrid) != want || len(r.OpenSSL.Hybrid) != want {
		return fmt.Errorf("a backend did not negotiate all %d hybrid groups", want)
	}
	return nil
}

func atLeast35(version string) bool {
	major, rest, _ := strings.Cut(version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	a, errA := strconv.Atoi(major)
	b, errB := strconv.Atoi(minor)
	return errA == nil && errB == nil && (a > 3 || a == 3 && b >= 5)
}

// probeGo runs one loopback handshake with both ends restricted to g.
func probeGo(ctx context.Context, pki *PKI, g policy.Group) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()

	served := make(chan struct{})
	go func() {
		defer close(served)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		conn := tls.Server(raw, &tls.Config{
			Certificates:     []tls.Certificate{pki.server},
			CurvePreferences: []tls.CurveID{g.GoID},
			MinVersion:       tls.VersionTLS13,
		})
		defer conn.Close()
		if conn.HandshakeContext(ctx) == nil {
			_, _ = conn.Write([]byte("ok\n"))
		}
	}()
	defer func() {
		listener.Close()
		<-served
	}()

	dialer := tls.Dialer{Config: &tls.Config{
		RootCAs:          pki.roots,
		CurvePreferences: []tls.CurveID{g.GoID},
		MinVersion:       tls.VersionTLS13,
	}}
	conn, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
		return err
	}
	if id := conn.(*tls.Conn).ConnectionState().CurveID; id != g.GoID {
		return fmt.Errorf("negotiated %v", id)
	}
	return nil
}

func probeNode(ctx context.Context, pki *PKI, r *Report) error {
	var names []string
	for _, g := range policy.Groups() {
		names = append(names, g.OpenSSL)
	}
	request, err := json.Marshal(map[string]any{
		"ca":        string(pki.caPEM),
		"cert":      string(pki.certPEM),
		"key":       string(pki.keyPEM),
		"groups":    names,
		"timeoutMs": probeTimeout.Milliseconds(),
	})
	if err != nil {
		return err
	}
	// Each group has its own limit in the script; this one bounds the whole run.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(len(names)+1)*probeTimeout)
	defer cancel()
	out, err := runOnce(ctx, request, r.NodePath, "--input-type=module", "--eval", probeScript)
	if err != nil {
		return err
	}
	var reply struct {
		Node    string `json:"node"`
		OpenSSL string `json:"openssl"`
		Groups  []struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Detail string `json:"detail"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(out, &reply); err != nil {
		return fmt.Errorf("unreadable reply (%d bytes): %w", len(out), err)
	}
	if reply.Node == "" || reply.OpenSSL == "" {
		return errors.New("reply has no versions")
	}
	r.NodeVersion, r.OpenSSLVersion = reply.Node, reply.OpenSSL
	for _, got := range reply.Groups {
		for _, g := range policy.Groups() {
			if g.OpenSSL == got.Name {
				r.OpenSSL.add(g, got.OK, got.Detail)
			}
		}
	}
	return nil
}

// limited keeps the first max bytes written to it and notes that more came.
type limited struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	n := len(p)
	if room := l.max - l.buf.Len(); n > room {
		p, l.over = p[:room], true
	}
	l.buf.Write(p)
	return n, nil
}

// runOnce runs a child to completion with limits on its time and output.
func runOnce(ctx context.Context, stdin []byte, path string, args ...string) ([]byte, error) {
	stdout := &limited{max: maxProbeOut}
	stderr := &limited{max: 1 << 10}
	cmd := exec.Command(path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(stdin), stdout, stderr
	c, err := startChild(cmd)
	if err != nil {
		return nil, err
	}
	select {
	case <-c.done:
	case <-ctx.Done():
		c.stop()
		return nil, fmt.Errorf("no reply in time: %w", ctx.Err())
	}
	if c.err != nil {
		return nil, fmt.Errorf("%w: %s", c.err, strings.TrimSpace(stderr.buf.String()))
	}
	if stdout.over {
		return nil, fmt.Errorf("reply is longer than %d bytes", maxProbeOut)
	}
	return stdout.buf.Bytes(), nil
}

// Write prints the report.
func (r Report) Write(w io.Writer) {
	fmt.Fprintf(w, "go: %s, crypto/tls\n", r.GoVersion)
	r.Go.write(w)
	if r.NodeVersion == "" {
		fmt.Fprintf(w, "openssl: Node at %s gave no answer\n", r.NodePath)
		return
	}
	fmt.Fprintf(w, "openssl: OpenSSL %s through the tls module of Node %s (%s)\n",
		r.OpenSSLVersion, r.NodeVersion, r.NodePath)
	r.OpenSSL.write(w)
}

func (g Groups) write(w io.Writer) {
	fmt.Fprintf(w, "  hybrid groups negotiated (%d): %s\n", len(g.Hybrid), strings.Join(g.Hybrid, " "))
	fmt.Fprintf(w, "  classical groups negotiated (%d): %s\n", len(g.Classical), strings.Join(g.Classical, " "))
	for _, reason := range g.Rejected {
		fmt.Fprintf(w, "  not negotiated: %s\n", reason)
	}
}
