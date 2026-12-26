package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeNode is a Node binary that answers the first request with a fixed line.
func fakeNode(t *testing.T, reply string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "node")
	script := "#!/bin/sh\nread -r request\necho '" + reply + "'\ncat >/dev/null\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func runWithNode(t *testing.T, node string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	getenv := func(key string) string {
		if key == "SWAPBENCH_NODE" {
			return node
		}
		return ""
	}
	code := run(context.Background(), args, getenv, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestDoctorRejectsOldOpenSSL(t *testing.T) {
	node := fakeNode(t, `{"id":1,"node":"v18.19.1","openssl":"3.0.13"}`)
	code, stdout, stderr := runWithNode(t, node, "doctor")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stderr, "older than 3.5") || !strings.Contains(stdout, "OpenSSL 3.0.13") {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
}

func TestDoctorRejectsUnusableNode(t *testing.T) {
	for name, node := range map[string]string{
		"missing":  filepath.Join(t.TempDir(), "no-node"),
		"garbage":  fakeNode(t, `not json`),
		"no reply": fakeNode(t, ``),
		"too long": fakeNode(t, strings.Repeat("x", 70<<10)),
	} {
		t.Run(name, func(t *testing.T) {
			if code, _, stderr := runWithNode(t, node, "doctor"); code != 1 {
				t.Fatalf("exit %d, want 1; stderr: %s", code, stderr)
			}
		})
	}
}

func TestUsage(t *testing.T) {
	code, stdout, _ := runWithNode(t, "", "--version")
	if code != 0 || !strings.Contains(stdout, "Experimental. Not audited. Not for production use.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	for _, args := range [][]string{nil, {"nope"}, {"doctor", "extra"}} {
		if code, _, _ := runWithNode(t, "", args...); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
}

func TestCompile(t *testing.T) {
	const baseline = "../../policies/baseline.yaml"
	for _, args := range [][]string{
		{"compile", baseline, "--backend", "go"},
		{"compile", "--backend=go", baseline},
	} {
		code, stdout, stderr := runWithNode(t, "", args...)
		if code != 0 || !strings.Contains(stdout, "Go ignores the order of CurvePreferences") {
			t.Fatalf("%q: exit %d\n%s%s", args, code, stdout, stderr)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\ngroups: []\nmin_tls: \"1.3\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		want int
		text string
		args []string
	}{
		{1, "groups: the list is empty", []string{"compile", bad, "--backend", "go"}},
		{1, "no-such-file", []string{"compile", "no-such-file", "--backend", "go"}},
		{1, "unknown backend", []string{"compile", baseline, "--backend", "nginx"}},
		{2, "usage", []string{"compile", baseline}},
		{2, "usage", []string{"compile", "--backend", "go"}},
		{2, "usage", []string{"compile", baseline, baseline, "--backend", "go"}},
		{2, "not defined", []string{"compile", baseline, "--nope"}},
	} {
		code, _, stderr := runWithNode(t, "", c.args...)
		if code != c.want || !strings.Contains(stderr, c.text) {
			t.Errorf("%q: exit %d, stderr %q", c.args, code, stderr)
		}
	}
}
