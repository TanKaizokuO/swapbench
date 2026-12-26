package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"swapbench/internal/observe"
)

const baseline = "../../policies/baseline.yaml"

// testNode is the real Node binary the tests run.
func testNode() string {
	if p := os.Getenv("SWAPBENCH_NODE"); p != "" {
		return p
	}
	return "/usr/bin/node"
}

func TestMatrixOnBaselineIsHybridEverywhere(t *testing.T) {
	file := filepath.Join(t.TempDir(), "matrix.json")
	code, stdout, stderr := runWithNode(t, testNode(), "matrix",
		"--server-policy", baseline, "--client-policy", baseline, "--repeat", "3", "--out", file)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "It is not nginx.") {
		t.Error("the table does not say what openssl is:\n" + stdout)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var report observe.MatrixReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Cells) != 4 || report.Versions.OpenSSL == "" || report.Versions.Node == "" {
		t.Fatalf("%+v", report)
	}
	for _, c := range report.Cells {
		if c.Outcome != observe.Hybrid || c.Group != "X25519MLKEM768" || len(c.Runs) != 3 ||
			c.Median.ClientToServer < 1216 || c.Median.ServerToClient < 1120 {
			t.Errorf("client %s, server %s: %+v", c.Client, c.Server, c)
		}
	}
}

func TestMatrixUsage(t *testing.T) {
	for _, args := range [][]string{
		{"matrix"},
		{"matrix", "--server-policy", baseline},
		{"matrix", "--server-policy", baseline, "--client-policy", baseline, "--repeat", "0"},
		{"matrix", "--server-policy", baseline, "--client-policy", baseline, "extra"},
		{"matrix", "--nope"},
	} {
		if code, _, _ := runWithNode(t, "", args...); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
	if code, _, stderr := runWithNode(t, "", "matrix", "--server-policy", "no-such-file",
		"--client-policy", baseline); code != 1 || !strings.Contains(stderr, "no-such-file") {
		t.Errorf("exit %d: %s", code, stderr)
	}
}
