package drill

import (
	"fmt"
	"io"
	"slices"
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
		for _, role := range []string{Old, Overlap, New} {
			if p, ok := d.Policies[role]; ok {
				fmt.Fprintf(w, "- %s: `%s`, groups %s; require_hybrid %t\n",
					role, p.Name, strings.Join(p.Groups, ", "), p.RequireHybrid)
			}
		}
		fmt.Fprintln(w)
		pairings(w, d)
		fmt.Fprintf(w, "\n%s\n", d.verdict())
		if len(d.Violations) == 0 {
			fmt.Fprint(w, "\nForbidden-group check after the last stage: passed.\n")
			continue
		}
		fmt.Fprint(w, "\nForbidden-group check after the last stage: **FAILED**.\n\n")
		for _, v := range d.Violations {
			fmt.Fprintf(w, "- %s\n", v)
		}
	}
	sizes(w, r.Drills)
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

// verdict says in which stages the drill broke or lost ML-KEM.
func (d Drill) verdict() string {
	var broken, classical, unstable, withdrawn []string
	for _, s := range d.Stages {
		for _, c := range []struct {
			list  *[]string
			count int
		}{
			{&broken, s.Tally.Broken},
			{&classical, s.Tally.SilentlyClassical},
			{&unstable, s.Tally.Unstable},
			{&withdrawn, s.Tally.Withdrawn},
		} {
			if c.count > 0 {
				*c.list = append(*c.list, s.Name)
			}
		}
	}
	list := func(stages []string) string {
		if len(stages) == 0 {
			return "none"
		}
		return strings.Join(stages, ", ")
	}
	return fmt.Sprintf("Stages with a broken pairing: %s. With a silently classical one: %s. "+
		"With an unstable one: %s. Using a group the new policy forbids: %s.",
		list(broken), list(classical), list(unstable), list(withdrawn))
}

// sizes compares the handshake before and after in the strict drill, where each
// side offers exactly one group.
func sizes(w io.Writer, drills []Drill) {
	i := slices.IndexFunc(drills, func(d Drill) bool { return d.Label == "strict" })
	if i < 0 {
		return
	}
	before, after := drills[i].Stages[0], drills[i].Stages[len(drills[i].Stages)-1]
	fmt.Fprint(w, "\n## Handshake size\n\n")
	fmt.Fprint(w, "TCP payload bytes of one handshake in the strict drill, medians: client to server, then ")
	fmt.Fprint(w, "server to client. The test certificate chain is one small ECDSA P-256 certificate.\n\n")
	fmt.Fprintln(w, "| client | server | before | bytes | after | bytes |")
	fmt.Fprintln(w, "|---|---|---|---:|---|---:|")
	size := func(c observe.Cell) string {
		if c.Median == nil {
			return "-"
		}
		return fmt.Sprintf("%d / %d", c.Median.ClientToServer, c.Median.ServerToClient)
	}
	for n, b := range before.Cells {
		a := after.Cells[n]
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n", b.Client, b.Server, b.Group, size(b), a.Group, size(a))
	}
}
