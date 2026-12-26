package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"swapbench/internal/backend"
	"swapbench/internal/compile"
	"swapbench/internal/drill"
	"swapbench/internal/observe"
)

const (
	withdrawn       = "../../policies/mlkem768-withdrawn.yaml"
	strictBaseline  = "../../policies/strict-baseline.yaml"
	strictWithdrawn = "../../policies/strict-mlkem768-withdrawn.yaml"
)

// What the permissive and the strict drill measured, held as a test.
func TestDrill(t *testing.T) {
	dir := t.TempDir()
	jsonFile, mdFile := filepath.Join(dir, "drill.json"), filepath.Join(dir, "drill.md")
	code, stdout, stderr := runWithNode(t, testNode(), "drill",
		"--from", baseline, "--to", withdrawn,
		"--from", strictBaseline, "--to", strictWithdrawn,
		"--repeat", "2", "--json", jsonFile, "--md", mdFile)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	data, err := os.ReadFile(jsonFile)
	if err != nil {
		t.Fatal(err)
	}
	var report drill.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(mdFile)
	if err != nil || !strings.Contains(string(page), "It is not nginx.") || !strings.Contains(stdout, "not nginx") {
		t.Errorf("page or table without the note: %v\n%s", err, stdout)
	}
	all := drill.Tally{Pairings: 4, Working: 4, Hybrid: 4, Withdrawn: 4}
	after := drill.Tally{Pairings: 4, Working: 4, Hybrid: 4}
	want := map[string][]drill.Tally{
		"permissive": {all,
			{Pairings: 4, Working: 4, SilentlyClassical: 4},
			{Pairings: 4, Working: 4, SilentlyClassical: 4},
			after},
		"strict": {all, {Pairings: 4, Broken: 4}, {Pairings: 4, Broken: 4}, after},
	}
	if len(report.Drills) != len(want) {
		t.Fatalf("%d drills", len(report.Drills))
	}
	for _, d := range report.Drills {
		if len(d.Stages) != 4 {
			t.Fatalf("%s: %d stages", d.Label, len(d.Stages))
		}
		for i, s := range d.Stages {
			if s.Tally != want[d.Label][i] {
				t.Errorf("%s, %s: %+v, want %+v", d.Label, s.Name, s.Tally, want[d.Label][i])
			}
		}
	}
}

// keepsOldList is a deliberately misconfigured backend: it never applies the new
// group list.
type keepsOldList struct{ backend.Backend }

var oldList = compile.Settings{ECDHCurve: "X25519MLKEM768/X25519", NodeMinVersion: "TLSv1.3"}

func (b keepsOldList) Serve(ctx context.Context, _ compile.Settings) (backend.Server, error) {
	return b.Backend.Serve(ctx, oldList)
}

func (b keepsOldList) Dial(ctx context.Context, addr string, _ compile.Settings) (backend.Result, error) {
	return b.Backend.Dial(ctx, addr, oldList)
}

func TestAForbiddenGroupMakesTheDrillExit1(t *testing.T) {
	real := openStacks
	t.Cleanup(func() { openStacks = real })
	openStacks = func(ctx context.Context, node string) (*observe.Stacks, error) {
		s, err := real(ctx, node)
		if err == nil {
			s.Clients[compile.OpenSSL] = keepsOldList{s.Clients[compile.OpenSSL]}
			s.Servers[compile.OpenSSL] = keepsOldList{s.Servers[compile.OpenSSL]}
		}
		return s, err
	}
	code, _, stderr := runWithNode(t, testNode(), "drill", "--from", baseline, "--to", withdrawn, "--repeat", "1")
	want := "drill: forbidden: stage after, openssl client and openssl server: 1 connections used X25519MLKEM768"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestDrillUsage(t *testing.T) {
	for _, args := range [][]string{
		{"drill"},
		{"drill", "--from", baseline},
		{"drill", "--to", withdrawn},
		{"drill", "--from", baseline, "--to", withdrawn, "--to", withdrawn},
		{"drill", "--from", baseline, "--from", baseline, "--to", withdrawn},
		{"drill", "--from", baseline, "--to", withdrawn, "--repeat", "0"},
		{"drill", "--from", baseline, "--to", withdrawn, "extra"},
	} {
		if code, _, _ := runWithNode(t, "", args...); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
	code, _, stderr := runWithNode(t, "", "drill", "--from", baseline, "--to", "no-such-file")
	if code != 1 || !strings.Contains(stderr, "no-such-file") {
		t.Errorf("exit %d: %s", code, stderr)
	}
}
