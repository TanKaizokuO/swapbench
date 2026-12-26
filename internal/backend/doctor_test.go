package backend

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

func testNode() string {
	if p := os.Getenv("SWAPBENCH_NODE"); p != "" {
		return p
	}
	return DefaultNode
}

func TestDiagnoseMeasuresBothBackends(t *testing.T) {
	report, err := Diagnose(context.Background(), testNode())
	if err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]Groups{"go": report.Go, "openssl": report.OpenSSL} {
		if len(g.Hybrid) != 3 || len(g.Classical) != 4 || len(g.Rejected) != 0 {
			t.Errorf("%s: %+v", name, g)
		}
	}
}

func TestAtLeast35(t *testing.T) {
	for version, want := range map[string]bool{
		"3.5.0": true, "3.5.10": true, "3.6.1+quic": true, "4.0.0": true,
		"3.0.13": false, "3.4.9": false, "1.1.1w": false, "": false, "x.y": false,
	} {
		if got := atLeast35(version); got != want {
			t.Errorf("%q: %v", version, got)
		}
	}
}

func TestPKIDoesNotPrintItsKey(t *testing.T) {
	pki, err := NewPKI()
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, value := range []any{pki, *pki} {
			if s := fmt.Sprintf(format, value); strings.Contains(s, "PRIVATE") || len(s) > 40 {
				t.Errorf("%s of %T prints %d bytes", format, value, len(s))
			}
		}
	}
}
