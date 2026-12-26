package drill

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"swapbench/internal/backend"
	"swapbench/internal/compile"
	"swapbench/internal/observe"
	"swapbench/internal/policy"
)

func load(t *testing.T, name string) Named {
	t.Helper()
	p, err := policy.Load("../../policies/" + name + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	return Named{name, p}
}

func stacks(t *testing.T) *observe.Stacks {
	t.Helper()
	node := os.Getenv("SWAPBENCH_NODE")
	if node == "" {
		node = backend.DefaultNode
	}
	s, err := observe.Open(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestStages(t *testing.T) {
	want := []Stage{
		{"before", Old, Old}, {"servers-first", New, Old}, {"clients-first", Old, New}, {"after", New, New},
	}
	if got := Stages(); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}

// No side gets the new policy before every side has the overlap: a stage never
// pairs the old policy with the new one.
func TestOverlapStages(t *testing.T) {
	stages := overlapStages()
	reachedNew := false
	for _, s := range stages {
		if s.Server == Old && s.Client == New || s.Server == New && s.Client == Old {
			t.Errorf("%+v pairs old with new", s)
		}
		if s.Server == New || s.Client == New {
			reachedNew = true
		} else if reachedNew {
			t.Errorf("%+v comes after a side left the overlap", s)
		}
		if reachedNew && (s.Server == Old || s.Client == Old) {
			t.Errorf("%+v goes back to the old policy", s)
		}
	}
	if len(stages) != 7 || stages[0] != (Stage{"before", Old, Old}) || stages[6] != (Stage{"after", New, New}) {
		t.Errorf("%+v", stages)
	}
}

// stuck is a stack that never applies a change: whatever it is told, it keeps
// its old group list.
type stuck struct{ backend.Backend }

var oldList = compile.Settings{ECDHCurve: "X25519MLKEM768/X25519", NodeMinVersion: "TLSv1.3"}

func (s stuck) Serve(ctx context.Context, _ compile.Settings) (backend.Server, error) {
	return s.Backend.Serve(ctx, oldList)
}

func (s stuck) Dial(ctx context.Context, addr string, _ compile.Settings) (backend.Result, error) {
	return s.Backend.Dial(ctx, addr, oldList)
}

func TestAForbiddenGroupIsFound(t *testing.T) {
	s := stacks(t)
	s.Clients[compile.OpenSSL] = stuck{s.Clients[compile.OpenSSL]}
	s.Servers[compile.OpenSSL] = stuck{s.Servers[compile.OpenSSL]}
	d, err := Run(context.Background(), s, Spec{From: load(t, "baseline"), To: load(t, "mlkem768-withdrawn")}, 2)
	if err != nil {
		t.Fatal(err)
	}
	want := []Violation{{"after", compile.OpenSSL, compile.OpenSSL, "X25519MLKEM768", 2}}
	if !slices.Equal(d.Violations, want) {
		t.Fatalf("violations %+v, want %+v", d.Violations, want)
	}
	var page bytes.Buffer
	Report{Drills: []Drill{d}}.Markdown(&page)
	if !strings.Contains(page.String(), "**FAILED**") {
		t.Error("the page does not say that the check failed")
	}
}

func TestOneForbiddenConnectionIsEnough(t *testing.T) {
	ok := func(group string) observe.Run {
		return observe.Run{Result: backend.Result{OK: true, Group: group}}
	}
	cell := observe.Summarise("go", "go", []observe.Run{
		ok("SecP384r1MLKEM1024"), ok("X25519MLKEM768"), ok(""), {Result: backend.Result{Group: "X25519MLKEM768"}},
	})
	forbidden := []string{"X25519MLKEM768"}
	got := violations(StageResult{Stage: Stage{Name: "after"}, Cells: []observe.Cell{cell}}, forbidden)
	want := []Violation{{"after", "go", "go", "", 1}, {"after", "go", "go", "X25519MLKEM768", 1}}
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	if n := tally([]observe.Cell{cell}, []observe.Cell{cell}, forbidden); n.Unstable != 1 || n.Withdrawn != 1 || n.Working != 0 {
		t.Errorf("%+v", n)
	}
}

func TestSilentlyClassicalNeedsAHybridBefore(t *testing.T) {
	cell := func(outcome string) observe.Cell { return observe.Cell{Outcome: outcome} }
	before := []observe.Cell{cell(observe.Hybrid), cell(observe.ClassicalFallback), cell(observe.Hybrid)}
	now := []observe.Cell{cell(observe.ClassicalFallback), cell(observe.ClassicalFallback), cell(observe.Failed)}
	if got, want := tally(before, now, nil), (Tally{Pairings: 3, Working: 2, SilentlyClassical: 1, Broken: 1}); got != want {
		t.Errorf("%+v", got)
	}
}

func TestNothingToWithdraw(t *testing.T) {
	from := load(t, "baseline")
	if _, err := Run(context.Background(), &observe.Stacks{}, Spec{From: from, To: from}, 1); err == nil {
		t.Error("a drill that forbids nothing was run")
	}
}

// The committed page holds nothing that the committed results do not.
func TestCommittedPageMatchesResults(t *testing.T) {
	report := committed(t)
	var page bytes.Buffer
	report.Markdown(&page)
	want, err := os.ReadFile("../../docs/drill.md")
	if err != nil {
		t.Fatal(err)
	}
	if page.String() != string(want) {
		t.Error("docs/drill.md is not what docs/results/drill.json renders to; run make drill")
	}
}

func committed(t *testing.T) Report {
	t.Helper()
	data, err := os.ReadFile("../../docs/results/drill.json")
	if err != nil {
		t.Fatal(err)
	}
	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	return report
}
