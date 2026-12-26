package observe

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"time"

	"swapbench/internal/backend"
	"swapbench/internal/compile"
	"swapbench/internal/policy"
)

// The outcomes of a cell.
const (
	Hybrid            = "hybrid"             // connected with a hybrid group
	ClassicalFallback = "classical-fallback" // connected without one
	Failed            = "failed"
	Unstable          = "unstable" // the repeats disagree
)

// MaxRepeat bounds how often one pairing is measured.
const MaxRepeat = 100

// Names lists the backends in the order of every table.
var Names = []string{compile.Go, compile.OpenSSL}

// Versions says what was measured with.
type Versions struct {
	Go      string `json:"go"`
	Node    string `json:"node"`
	OpenSSL string `json:"openssl"` // the OpenSSL inside Node
	OS      string `json:"os"`
}

// Stacks are the backends of one run, for each role by name.
type Stacks struct {
	Clients  map[string]backend.Backend
	Servers  map[string]backend.Backend
	Versions Versions
	Close    func()
}

// Open makes the test CA of a run and starts the backends. A node client and a
// node server are two processes.
func Open(ctx context.Context, nodePath string) (*Stacks, error) {
	pki, err := backend.NewPKI()
	if err != nil {
		return nil, err
	}
	var nodes []*backend.NodeBackend
	stop := func() {
		for _, n := range nodes {
			n.Close()
		}
	}
	for range 2 {
		n, err := backend.StartNode(ctx, backend.NodeOptions{Path: nodePath, PKI: pki})
		if err != nil {
			stop()
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return &Stacks{
		Clients: map[string]backend.Backend{compile.Go: backend.NewGo(pki), compile.OpenSSL: nodes[0]},
		Servers: map[string]backend.Backend{compile.Go: backend.NewGo(pki), compile.OpenSSL: nodes[1]},
		Versions: Versions{
			Go:      runtime.Version(),
			Node:    nodes[0].NodeVersion,
			OpenSSL: nodes[0].OpenSSLVersion,
			OS:      runtime.GOOS + "/" + runtime.GOARCH,
		},
		Close: stop,
	}, nil
}

// Run is one connection.
type Run struct {
	backend.Result
	Bytes
}

// Cell is all the repeats of one pairing.
type Cell struct {
	Client     string `json:"client"`
	Server     string `json:"server"`
	Outcome    string `json:"outcome"`
	Group      string `json:"group,omitempty"`
	ErrorClass string `json:"error_class,omitempty"`
	// Medians of the repeats. An unstable cell has none: they would mix
	// different outcomes.
	Median *Median `json:"median,omitempty"`
	Runs   []Run   `json:"runs"`
}

// Median is the middle of a cell's repeats.
type Median struct {
	Bytes
	DurationMS float64 `json:"duration_ms"`
}

// outcome is what one connection counts as.
func outcome(r backend.Result) string {
	if !r.OK {
		return Failed
	}
	if g, ok := policy.Lookup(r.Group); ok && g.Hybrid {
		return Hybrid
	}
	return ClassicalFallback
}

// Summarise makes a cell of the runs of one pairing. Runs that differ in
// outcome, group or error class make it unstable. Byte counts and durations may
// differ: an ECDSA signature does not always have the same length.
func Summarise(client, server string, runs []Run) Cell {
	cell := Cell{Client: client, Server: server, Outcome: Unstable, Runs: runs}
	if len(runs) == 0 {
		return cell
	}
	first := runs[0]
	for _, r := range runs[1:] {
		if outcome(r.Result) != outcome(first.Result) || r.Group != first.Group || r.ErrorClass != first.ErrorClass {
			return cell
		}
	}
	cell.Outcome, cell.Group, cell.ErrorClass = outcome(first.Result), first.Group, first.ErrorClass
	cell.Median = &Median{
		Bytes: Bytes{
			ClientToServer: int(median(runs, func(r Run) float64 { return float64(r.ClientToServer) })),
			ServerToClient: int(median(runs, func(r Run) float64 { return float64(r.ServerToClient) })),
		},
		DurationMS: median(runs, func(r Run) float64 { return r.DurationMS }),
	}
	return cell
}

func median(runs []Run, value func(Run) float64) float64 {
	values := make([]float64, len(runs))
	for i, r := range runs {
		values[i] = value(r)
	}
	slices.Sort(values)
	mid := len(values) / 2
	if len(values)%2 == 0 {
		return (values[mid-1] + values[mid]) / 2
	}
	return values[mid]
}

// Matrix measures every client against every server, each side with its own
// policy, repeat times.
func Matrix(ctx context.Context, s *Stacks, server, client *policy.Policy, repeat int) ([]Cell, error) {
	if repeat < 1 || repeat > MaxRepeat {
		return nil, fmt.Errorf("repeat %d: want 1 to %d", repeat, MaxRepeat)
	}
	var cells []Cell
	for _, c := range Names {
		for _, sv := range Names {
			runs, err := measure(ctx, s, c, sv, client, server, repeat)
			if err != nil {
				return nil, fmt.Errorf("client %s, server %s: %w", c, sv, err)
			}
			cells = append(cells, Summarise(c, sv, runs))
		}
	}
	return cells, nil
}

func measure(ctx context.Context, s *Stacks, c, sv string, client, server *policy.Policy, repeat int) ([]Run, error) {
	serverOut, err := compile.Compile(server, sv)
	if err != nil {
		return nil, err
	}
	clientOut, err := compile.Compile(client, c)
	if err != nil {
		return nil, err
	}
	runs := make([]Run, 0, repeat)
	listening, err := s.Servers[sv].Serve(ctx, serverOut.Settings)
	var rejected *backend.ConfigError
	if errors.As(err, &rejected) { // a result: the policy cannot be served
		for range repeat {
			runs = append(runs, Run{Result: backend.Result{
				ErrorClass: backend.ConfigRejected, Detail: "server: " + rejected.Detail}})
		}
		return runs, nil
	}
	if err != nil {
		return nil, err
	}
	defer listening.Close()
	for range repeat {
		relay, err := NewRelay(ctx, listening.Addr(), backend.DefaultTimeout+time.Second)
		if err != nil {
			return nil, err
		}
		result, err := s.Clients[c].Dial(ctx, relay.Addr(), clientOut.Settings)
		counted := relay.Close()
		if err != nil {
			return nil, err
		}
		runs = append(runs, Run{result, counted})
	}
	return runs, nil
}
