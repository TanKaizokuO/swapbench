package drill

import (
	"fmt"
	"io"
	"strings"

	"swapbench/internal/observe"
)

// Report is the result file of one run of the drills.
type Report struct {
	Date     string           `json:"date"`
	Versions observe.Versions `json:"versions"`
	Repeat   int              `json:"repeat"`
	Drills   []Drill          `json:"drills"`
}

// Violations are those of all drills.
func (r Report) Violations() []Violation {
	var all []Violation
	for _, d := range r.Drills {
		all = append(all, d.Violations...)
	}
	return all
}

// Summary writes one table of all drills, one row per stage.
func (r Report) Summary(w io.Writer) {
	fmt.Fprintln(w, "| drill | stage | servers | clients | connect | hybrid | silently classical | broken | unstable | withdrawn group used |")
	fmt.Fprintln(w, "|---|---|---|---|---:|---:|---:|---:|---:|---:|")
	for _, d := range r.Drills {
		for _, s := range d.Stages {
			t := s.Tally
			fmt.Fprintf(w, "| %s | %s | %s | %s | %d of %d | %d | %d | %d | %d | %d |\n",
				d.Label, s.Name, s.Server, s.Client, t.Working, t.Pairings,
				t.Hybrid, t.SilentlyClassical, t.Broken, t.Unstable, t.Withdrawn)
		}
	}
}

// Legend explains the summary's counts.
const Legend = "Counts are client and server pairings: 2 client stacks times 2 server stacks. " +
	"*Silently classical* was hybrid before the change and now connects without ML-KEM. " +
	"*Withdrawn group used* counts pairings that connected with a group the new policy forbids."

// Markdown writes the report as a page. Byte counts and durations are in the
// JSON file only.
func (r Report) Markdown(w io.Writer) {
	fmt.Fprint(w, "# Swap drill: withdrawing ML-KEM-768\n\n")
	fmt.Fprint(w, "Experimental. Not audited. Not for production use. `make drill` writes this page from ")
	fmt.Fprint(w, "[results/drill.json](results/drill.json), which holds every connection.\n\n")
	fmt.Fprintf(w, "%s Each pairing ran %d times in each stage.\n\n", observe.VersionLine(r.Date, r.Versions), r.Repeat)
	fmt.Fprintf(w, "%s\n\n%s\n\n## Summary\n\n", observe.Note, Legend)
	r.Summary(w)
	for _, d := range r.Drills {
		fmt.Fprintf(w, "\n## Drill: %s\n\n", d.Label)
		for _, role := range []string{Old, New} {
			if p, ok := d.Policies[role]; ok {
				fmt.Fprintf(w, "- %s: `%s`, groups %s; require_hybrid %t\n",
					role, p.Name, strings.Join(p.Groups, ", "), p.RequireHybrid)
			}
		}
		fmt.Fprintln(w)
		pairings(w, d)
		if len(d.Violations) == 0 {
			fmt.Fprint(w, "\nForbidden-group check after the last stage: passed.\n")
			continue
		}
		fmt.Fprint(w, "\nForbidden-group check after the last stage: **FAILED**.\n\n")
		for _, v := range d.Violations {
			fmt.Fprintf(w, "- %s\n", v)
		}
	}
	fmt.Fprintf(w, "\n%s\n", observe.Note)
}

// pairings writes what each pairing did at each stage.
func pairings(w io.Writer, d Drill) {
	fmt.Fprint(w, "| stage |")
	for _, c := range d.Stages[0].Cells {
		fmt.Fprintf(w, " %s client, %s server |", c.Client, c.Server)
	}
	fmt.Fprintf(w, "\n|---|%s\n", strings.Repeat("---|", len(d.Stages[0].Cells)))
	for _, s := range d.Stages {
		fmt.Fprintf(w, "| %s |", s.Name)
		for _, c := range s.Cells {
			fmt.Fprintf(w, " %s |", c.Describe())
		}
		fmt.Fprintln(w)
	}
}
