// Package backend drives the TLS stacks that SwapBench measures.
//
// Experimental. Not audited. Not for production use.
package backend

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"

	"swapbench/internal/compile"
	"swapbench/internal/policy"
)

// DefaultNode is the Node binary used when SWAPBENCH_NODE is not set.
const DefaultNode = "/usr/bin/node"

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
	err = measureGroups(ctx, NewGo(pki), &r.Go, func(g policy.Group) compile.Settings {
		return compile.Settings{CurvePreferences: []string{g.GoID.String()}, MinVersion: "VersionTLS13"}
	})
	if err != nil {
		return r, fmt.Errorf("go: %w", err)
	}

	node, err := StartNode(ctx, NodeOptions{Path: nodePath, PKI: pki})
	if err != nil {
		return r, fmt.Errorf("node %s: %w", nodePath, err)
	}
	defer node.Close()
	r.NodeVersion, r.OpenSSLVersion = node.NodeVersion, node.OpenSSLVersion
	if !atLeast35(r.OpenSSLVersion) {
		return r, fmt.Errorf("OpenSSL %q inside Node is older than 3.5: set SWAPBENCH_NODE to a newer Node", r.OpenSSLVersion)
	}
	err = measureGroups(ctx, node, &r.OpenSSL, func(g policy.Group) compile.Settings {
		return compile.Settings{ECDHCurve: g.OpenSSL, NodeMinVersion: "TLSv1.3"}
	})
	if err != nil {
		return r, fmt.Errorf("node %s: %w", nodePath, err)
	}
	return r, missingHybrid(r)
}

// measureGroups makes, for every group, one handshake with both ends restricted
// to it.
func measureGroups(ctx context.Context, b Backend, found *Groups, settings func(policy.Group) compile.Settings) error {
	for _, g := range policy.Groups() {
		result, err := handshake(ctx, b, b, settings(g), settings(g))
		var reason string
		switch {
		case err != nil:
			return fmt.Errorf("%s: %w", g.Name, err)
		case !result.OK:
			reason = result.ErrorClass + ": " + result.Detail
		case result.Group != g.Name:
			reason = fmt.Sprintf("negotiated %q instead", result.Group)
		}
		found.add(g, reason == "", reason)
	}
	return nil
}

// handshake starts a server, dials it once and closes it. A server that refuses
// its settings gives a config_rejected result.
func handshake(ctx context.Context, client, server Backend, cs, ss compile.Settings) (result Result, err error) {
	s, err := server.Serve(ctx, ss)
	if rejected, ok := err.(*ConfigError); ok {
		return Result{ErrorClass: ConfigRejected, Detail: rejected.Detail}, nil
	}
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if cerr := s.Close(); err == nil {
			err = cerr
		}
	}()
	return client.Dial(ctx, s.Addr(), cs)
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
