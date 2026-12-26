// Package drill rehearses the withdrawal of a group: it measures every pairing
// at each step of the rollout from an old policy to a new one.
//
// Experimental. Not audited. Not for production use.
package drill

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"swapbench/internal/observe"
	"swapbench/internal/policy"
)

// The policies a side of a stage can have.
const (
	Old = "old"
	New = "new"
)

// Stage is one step of a rollout: which policy the servers and the clients have.
type Stage struct {
	Name   string `json:"name"`
	Server string `json:"servers"`
	Client string `json:"clients"`
}

// Stages lists the states a rollout without an overlap can be in. servers-first
// and clients-first are the two ways to get from before to after, not two steps
// of one rollout.
func Stages() []Stage {
	return []Stage{
		{"before", Old, Old},
		{"servers-first", New, Old},
		{"clients-first", Old, New},
		{"after", New, New},
	}
}

// Named is a policy and the name of its file.
type Named struct {
	Name   string
	Policy *policy.Policy
}

// Spec is one drill.
type Spec struct {
	From, To Named
	Overlap  *Named // nil: from the old policy straight to the new one
}

// Label says what kind of drill it is.
func (s Spec) Label() string {
	label := "permissive"
	if s.From.Policy.RequireHybrid && s.To.Policy.RequireHybrid {
		label = "strict"
	}
	if s.Overlap != nil {
		label += " with overlap"
	}
	return label
}

// Tally counts the pairings of a stage.
type Tally struct {
	Pairings          int `json:"pairings"`
	Working           int `json:"working"`
	Hybrid            int `json:"hybrid"`
	SilentlyClassical int `json:"silently_classical"` // hybrid before, classical now
	Broken            int `json:"broken"`
	Unstable          int `json:"unstable"`
	Withdrawn         int `json:"withdrawn_group_used"` // a group the new policy forbids
}

// StageResult is what one stage did.
type StageResult struct {
	Stage
	Tally Tally          `json:"tally"`
	Cells []observe.Cell `json:"cells"`
}

// Violation is a connection of the last stage that the new policy does not
// allow to exist.
type Violation struct {
	Stage       string `json:"stage"`
	Client      string `json:"client"`
	Server      string `json:"server"`
	Group       string `json:"group"`       // empty: none was reported
	Connections int    `json:"connections"` // of the pairing's repeats
}

func (v Violation) String() string {
	group := v.Group
	if group == "" {
		group = "no reported group"
	}
	return fmt.Sprintf("stage %s, %s client and %s server: %d connections used %s",
		v.Stage, v.Client, v.Server, v.Connections, group)
}

// Drill is one rehearsed withdrawal.
type Drill struct {
	Label      string                        `json:"label"`
	Policies   map[string]observe.PolicyInfo `json:"policies"` // by old, new and overlap
	Stages     []StageResult                 `json:"stages"`
	Violations []Violation                   `json:"violations"`
}

// Run measures every stage of a drill, repeat connections per pairing.
func Run(ctx context.Context, stacks *observe.Stacks, spec Spec, repeat int) (Drill, error) {
	if len(spec.To.Policy.Forbidden) == 0 {
		return Drill{}, errors.New(spec.To.Name + ": the new policy forbids no group: there is nothing to withdraw")
	}
	policies := map[string]Named{Old: spec.From, New: spec.To}
	stages := Stages()
	if spec.Overlap != nil {
		policies[Overlap], stages = *spec.Overlap, overlapStages()
	}
	d := Drill{Label: spec.Label(), Policies: map[string]observe.PolicyInfo{}, Violations: []Violation{}}
	for role, n := range policies {
		d.Policies[role] = observe.Info(n.Name, n.Policy)
	}
	var before []observe.Cell
	for _, stage := range stages {
		cells, err := observe.Matrix(ctx, stacks, policies[stage.Server].Policy, policies[stage.Client].Policy, repeat)
		if err != nil {
			return Drill{}, fmt.Errorf("stage %s: %w", stage.Name, err)
		}
		if before == nil {
			before = cells
		}
		d.Stages = append(d.Stages, StageResult{stage, tally(before, cells, spec.To.Policy.Forbidden), cells})
	}
	last := d.Stages[len(d.Stages)-1]
	d.Violations = violations(last, spec.To.Policy.Forbidden)
	return d, nil
}

// tally counts a stage against the first one. Both list the same pairings in the
// same order.
func tally(before, cells []observe.Cell, forbidden []string) Tally {
	t := Tally{Pairings: len(cells)}
	for i, c := range cells {
		switch c.Outcome {
		case observe.Hybrid:
			t.Working++
			t.Hybrid++
		case observe.ClassicalFallback:
			t.Working++
			if before[i].Outcome == observe.Hybrid {
				t.SilentlyClassical++
			}
		case observe.Failed:
			t.Broken++
		default:
			t.Unstable++
		}
		if slices.ContainsFunc(c.Runs, func(r observe.Run) bool { return r.OK && slices.Contains(forbidden, r.Group) }) {
			t.Withdrawn++
		}
	}
	return t
}

// violations looks at every connection, not at a cell's outcome: one forbidden
// connection among many is one too many. A connection without a group is one
// too, because it cannot be shown to be allowed.
func violations(last StageResult, forbidden []string) []Violation {
	found := []Violation{}
	for _, c := range last.Cells {
		count := map[string]int{}
		for _, r := range c.Runs {
			if r.OK && (r.Group == "" || slices.Contains(forbidden, r.Group)) {
				count[r.Group]++
			}
		}
		for _, group := range slices.Sorted(maps.Keys(count)) {
			found = append(found, Violation{last.Name, c.Client, c.Server, group, count[group]})
		}
	}
	return found
}
