package observe

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"swapbench/internal/backend"
	"swapbench/internal/compile"
	"swapbench/internal/policy"
)

func connected(group string, sent int) Run {
	return Run{backend.Result{OK: true, Group: group, TLSVersion: "TLSv1.3"}, Bytes{sent, 2 * sent}}
}

func refused() Run {
	return Run{backend.Result{ErrorClass: backend.HandshakeFailure}, Bytes{100, 7}}
}

func TestCellClassification(t *testing.T) {
	for _, c := range []struct {
		run     Run
		outcome string
	}{
		{connected("X25519MLKEM768", 10), Hybrid},
		{connected("SecP384r1MLKEM1024", 10), Hybrid},
		{connected("X25519", 10), ClassicalFallback},
		{connected("", 10), ClassicalFallback}, // no group: not hybrid
		{refused(), Failed},
	} {
		cell := Summarise("go", "openssl", []Run{c.run, c.run, c.run})
		if cell.Outcome != c.outcome || cell.Group != c.run.Group || cell.ErrorClass != c.run.ErrorClass ||
			cell.Median == nil {
			t.Errorf("%+v: %+v", c.run, cell)
		}
	}
}

func TestMedian(t *testing.T) {
	cell := Summarise("go", "go", []Run{
		connected("X25519", 30), connected("X25519", 10), connected("X25519", 11),
	})
	if cell.Outcome != ClassicalFallback || cell.Median.ClientToServer != 11 || cell.Median.ServerToClient != 22 {
		t.Errorf("%+v %+v", cell, cell.Median)
	}
}

func TestUnstableIsNotAveragedAway(t *testing.T) {
	for name, runs := range map[string][]Run{
		"one failure":   {connected("X25519", 1), connected("X25519", 1), refused()},
		"another group": {connected("X25519MLKEM768", 1), connected("SecP384r1MLKEM1024", 1)},
		"another error": {refused(), {Result: backend.Result{ErrorClass: backend.Timeout}}},
		"nothing":       nil,
	} {
		cell := Summarise("go", "go", runs)
		if cell.Outcome != Unstable || cell.Median != nil || cell.Group != "" || len(cell.Runs) != len(runs) {
			t.Errorf("%s: %+v", name, cell)
		}
	}
	cell := Summarise("go", "go", []Run{connected("X25519", 1), refused(), connected("X25519", 1)})
	want := "unstable: classical-fallback X25519 in 2 of 3, failed handshake_failure in 1 of 3"
	if cell.Describe() != want {
		t.Errorf("%q", cell.Describe())
	}
	var table bytes.Buffer
	CellTable(&table, []Cell{cell})
	if !strings.Contains(table.String(), "| unstable | classical-fallback X25519 in 2 of 3, failed") {
		t.Error(table.String())
	}
}

// The counts of real handshakes, through the Go backend only.
func TestMatrixCountsRealHandshakes(t *testing.T) {
	pki, err := backend.NewPKI()
	if err != nil {
		t.Fatal(err)
	}
	goOnly := map[string]backend.Backend{compile.Go: backend.NewGo(pki), compile.OpenSSL: onlyGo{backend.NewGo(pki)}}
	stacks := &Stacks{Clients: goOnly, Servers: goOnly}
	p := &policy.Policy{Version: 1, Groups: []string{"X25519MLKEM768"}, MinTLS: "1.3"}
	cells, err := Matrix(context.Background(), stacks, p, p, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, cell := range cells {
		// An X25519MLKEM768 key share is 1216 bytes from the client and 1120
		// from the server.
		if cell.Outcome != Hybrid || len(cell.Runs) != 3 ||
			cell.Median.ClientToServer < 1216 || cell.Median.ServerToClient < 1120 {
			t.Errorf("%+v %+v", cell, cell.Median)
		}
	}
	for _, repeat := range []int{0, MaxRepeat + 1} {
		if _, err := Matrix(context.Background(), stacks, p, p, repeat); err == nil {
			t.Errorf("repeat %d accepted", repeat)
		}
	}
}

// onlyGo stands in for the openssl backend: it takes openssl settings and
// serves them with Go.
type onlyGo struct{ *backend.GoBackend }

func (b onlyGo) goSettings(s compile.Settings) compile.Settings {
	return compile.Settings{
		CurvePreferences: strings.Split(s.ECDHCurve, "/"),
		MinVersion:       "VersionTLS" + strings.ReplaceAll(strings.TrimPrefix(s.NodeMinVersion, "TLSv"), ".", ""),
	}
}

func (b onlyGo) Serve(ctx context.Context, s compile.Settings) (backend.Server, error) {
	return b.GoBackend.Serve(ctx, b.goSettings(s))
}

func (b onlyGo) Dial(ctx context.Context, addr string, s compile.Settings) (backend.Result, error) {
	return b.GoBackend.Dial(ctx, addr, b.goSettings(s))
}
