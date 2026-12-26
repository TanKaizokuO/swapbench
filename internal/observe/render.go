package observe

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"swapbench/internal/policy"
)

// Note goes under every table that has an openssl row.
const Note = "`openssl` is OpenSSL reached through Node's `tls` module. It is not nginx."

// PolicyInfo is a policy as a result file records it.
type PolicyInfo struct {
	Name          string   `json:"name"` // the file name
	Groups        []string `json:"groups"`
	Forbidden     []string `json:"forbidden"`
	RequireHybrid bool     `json:"require_hybrid"`
	MinTLS        string   `json:"min_tls"`
}

// Info records a policy under its file name.
func Info(name string, p *policy.Policy) PolicyInfo {
	return PolicyInfo{
		Name:          name,
		Groups:        slices.Clone(p.Groups),
		Forbidden:     append([]string{}, p.Forbidden...),
		RequireHybrid: p.RequireHybrid,
		MinTLS:        p.MinTLS,
	}
}

// MatrixReport is the result file of one matrix.
type MatrixReport struct {
	Date         string     `json:"date"`
	Versions     Versions   `json:"versions"`
	Repeat       int        `json:"repeat"`
	ServerPolicy PolicyInfo `json:"server_policy"`
	ClientPolicy PolicyInfo `json:"client_policy"`
	Cells        []Cell     `json:"cells"`
}

// VersionLine names what a result was measured with.
func VersionLine(date string, v Versions) string {
	return fmt.Sprintf("Measured %s on %s: %s, Node %s with OpenSSL %s.", date, v.OS, v.Go, v.Node, v.OpenSSL)
}

// Describe is what a cell's connections did, in a few words.
func (c Cell) Describe() string {
	if c.Outcome != Unstable {
		return strings.TrimSpace(c.Outcome + " " + c.Group + c.ErrorClass)
	}
	var seen []string
	count := map[string]int{}
	for _, r := range c.Runs {
		text := strings.TrimSpace(outcome(r.Result) + " " + r.Group + r.ErrorClass)
		if count[text] == 0 {
			seen = append(seen, text)
		}
		count[text]++
	}
	for i, text := range seen {
		seen[i] = fmt.Sprintf("%s in %d of %d", text, count[text], len(c.Runs))
	}
	return Unstable + ": " + strings.Join(seen, ", ")
}

// CellTable writes cells as a Markdown table.
func CellTable(w io.Writer, cells []Cell) {
	fmt.Fprintln(w, "| client | server | outcome | group or error | client to server, bytes | server to client, bytes |")
	fmt.Fprintln(w, "|---|---|---|---|---:|---:|")
	for _, c := range cells {
		detail, sent, received := c.Group+c.ErrorClass, "-", "-"
		if c.Outcome == Unstable {
			detail = strings.TrimPrefix(c.Describe(), Unstable+": ")
		}
		if c.Median != nil {
			sent, received = fmt.Sprint(c.Median.ClientToServer), fmt.Sprint(c.Median.ServerToClient)
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n", c.Client, c.Server, c.Outcome, detail, sent, received)
	}
}

// Markdown writes the report as a page. Durations stay in the JSON file only:
// loopback timings say nothing about performance.
func (r MatrixReport) Markdown(w io.Writer) {
	fmt.Fprintf(w, "# Matrix: %s servers, %s clients\n\n", r.ServerPolicy.Name, r.ClientPolicy.Name)
	fmt.Fprintf(w, "%s Each pairing ran %d times.\n\n", VersionLine(r.Date, r.Versions), r.Repeat)
	CellTable(w, r.Cells)
	fmt.Fprintf(w, "\n%s Byte counts are medians of the handshake's TCP payload.\n", Note)
}
