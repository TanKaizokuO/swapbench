package compile

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"swapbench/internal/policy"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func TestGolden(t *testing.T) {
	files, err := filepath.Glob("../../policies/*.yaml")
	if err != nil || len(files) < 2 {
		t.Fatalf("policies: %v %v", files, err)
	}
	for _, file := range files {
		p, err := policy.Load(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, backend := range []string{Go, OpenSSL} {
			name := strings.TrimSuffix(filepath.Base(file), ".yaml") + "." + backend + ".json"
			t.Run(name, func(t *testing.T) {
				out, err := Compile(p, backend)
				if err != nil {
					t.Fatal(err)
				}
				got, err := json.MarshalIndent(out, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, '\n')
				golden := filepath.Join("testdata", name)
				if *update {
					if err := os.WriteFile(golden, got, 0o644); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("got:\n%s\nwant:\n%s", got, want)
				}
			})
		}
	}
}

func TestGoAlwaysReportsTheOrder(t *testing.T) {
	p := &policy.Policy{Version: 1, Groups: []string{"X25519", "X25519MLKEM768"}, MinTLS: "1.3"}
	out, err := Compile(p, Go)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Unexpressible) != 1 || out.Unexpressible[0].Field != "groups" ||
		!strings.Contains(out.Unexpressible[0].Reason, "order for these groups is X25519MLKEM768, X25519;") {
		t.Fatalf("%+v", out.Unexpressible)
	}
}

func TestOneGroupHasNoOrder(t *testing.T) {
	p := &policy.Policy{Version: 1, Groups: []string{"X25519MLKEM768"}, RequireHybrid: true, MinTLS: "1.3"}
	for _, backend := range []string{Go, OpenSSL} {
		out, err := Compile(p, backend)
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Unexpressible) != 0 {
			t.Errorf("%s: %+v", backend, out.Unexpressible)
		}
	}
}

func TestTLS12(t *testing.T) {
	p := &policy.Policy{Version: 1, Groups: []string{"secp256r1"}, MinTLS: "1.2"}
	goOut, err := Compile(p, Go)
	if err != nil {
		t.Fatal(err)
	}
	if goOut.Settings.MinVersion != "VersionTLS12" || goOut.Settings.CurvePreferences[0] != "CurveP256" {
		t.Fatalf("%+v", goOut.Settings)
	}
	node, err := Compile(p, OpenSSL)
	if err != nil {
		t.Fatal(err)
	}
	if node.Settings.NodeMinVersion != "TLSv1.2" || node.Settings.ECDHCurve != "prime256v1" ||
		len(node.Unexpressible) != 1 || node.Unexpressible[0].Field != "min_tls" {
		t.Fatalf("%+v", node)
	}
}

func TestCompileRefuses(t *testing.T) {
	if _, err := Compile(&policy.Policy{Version: 1, Groups: []string{"X25519"}, MinTLS: "1.3"}, "nginx"); err == nil {
		t.Error("unknown backend accepted")
	}
	if _, err := Compile(&policy.Policy{Version: 1, MinTLS: "1.3"}, Go); err == nil {
		t.Error("empty group list accepted: it would mean the backend's defaults")
	}
}
