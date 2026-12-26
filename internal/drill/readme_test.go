package drill

import (
	"bytes"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The README's table, versions and byte counts are those of the committed
// results.
func TestReadmeNumbersComeFromResults(t *testing.T) {
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(data)
	report := committed(t)
	var table bytes.Buffer
	report.Summary(&table)
	if !strings.Contains(readme, table.String()) {
		t.Error("the README does not hold the summary table of docs/results/drill.json:\n" + table.String())
	}
	for _, v := range []string{report.Versions.Go, report.Versions.Node, report.Versions.OpenSSL} {
		if !strings.Contains(readme, v) {
			t.Errorf("the README does not name %s", v)
		}
	}
	measured := map[int]bool{}
	for _, d := range report.Drills {
		for _, s := range d.Stages {
			for _, c := range s.Cells {
				if c.Median != nil {
					measured[c.Median.ClientToServer] = true
				}
			}
		}
	}
	quoted := regexp.MustCompile(`(\d+) bytes`).FindAllStringSubmatch(readme, -1)
	if len(quoted) == 0 {
		t.Error("no byte count found to check")
	}
	for _, m := range quoted {
		if n, err := strconv.Atoi(m[1]); err != nil || !measured[n] {
			t.Errorf("%s bytes is not a client to server median in docs/results/drill.json", m[1])
		}
	}
}
