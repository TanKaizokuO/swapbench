package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"swapbench/internal/drill"
	"swapbench/internal/observe"
	"swapbench/internal/policy"
)

// drillFiles are the policy files of one drill.
type drillFiles struct{ from, overlap, to string }

func drillCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	var files []drillFiles
	flags := flag.NewFlagSet("drill", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Func("from", "the old policy; starts a drill", func(path string) error {
		files = append(files, drillFiles{from: path})
		return nil
	})
	flags.Func("to", "the new policy", func(path string) error {
		if len(files) == 0 || files[len(files)-1].to != "" {
			return errors.New("--to needs its own --from before it")
		}
		files[len(files)-1].to = path
		return nil
	})
	flags.Func("overlap", "a policy for a middle step", func(path string) error {
		if len(files) == 0 || files[len(files)-1].overlap != "" {
			return errors.New("--overlap needs its own --from before it")
		}
		files[len(files)-1].overlap = path
		return nil
	})
	repeat := flags.Int("repeat", defaultRepeat, "connections per pairing and stage")
	jsonFile := flags.String("json", "", "file for the raw results")
	mdFile := flags.String("md", "", "file for the report page")
	if err := flags.Parse(args); err != nil {
		fmt.Fprintf(stderr, "drill: %v\n%s", err, usage)
		return 2
	}
	incomplete := len(files) == 0
	for _, f := range files {
		incomplete = incomplete || f.from == "" || f.to == ""
	}
	if incomplete || flags.NArg() > 0 || *repeat < 1 || *repeat > observe.MaxRepeat {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "drill:", err)
		return 1
	}

	specs, err := loadSpecs(files)
	if err != nil {
		return fail(err)
	}
	stacks, err := openStacks(ctx, nodePath(getenv))
	if err != nil {
		return fail(err)
	}
	defer stacks.Close()
	report := drill.Report{Date: time.Now().Format(time.DateOnly), Versions: stacks.Versions, Repeat: *repeat}
	for _, spec := range specs {
		d, err := drill.Run(ctx, stacks, spec, *repeat)
		if err != nil {
			return fail(err)
		}
		report.Drills = append(report.Drills, d)
	}

	fmt.Fprintf(stdout, "%s\n\n", observe.VersionLine(report.Date, report.Versions))
	report.Summary(stdout)
	fmt.Fprintf(stdout, "\n%s\n%s\n", drill.Legend, observe.Note)
	if *jsonFile != "" {
		if err := writeJSON(*jsonFile, report); err != nil {
			return fail(err)
		}
	}
	if *mdFile != "" {
		var page bytes.Buffer
		report.Markdown(&page)
		if err := os.WriteFile(*mdFile, page.Bytes(), 0o644); err != nil {
			return fail(err)
		}
	}
	if found := report.Violations(); len(found) > 0 {
		for _, v := range found {
			fmt.Fprintln(stderr, "drill: forbidden:", v)
		}
		return 1
	}
	return 0
}

// loadSpecs reads every policy before anything is measured.
func loadSpecs(files []drillFiles) ([]drill.Spec, error) {
	load := func(path string) (drill.Named, error) {
		p, err := policy.Load(path)
		return drill.Named{Name: policyName(path), Policy: p}, err
	}
	var specs []drill.Spec
	for _, f := range files {
		from, err := load(f.from)
		if err != nil {
			return nil, err
		}
		to, err := load(f.to)
		if err != nil {
			return nil, err
		}
		spec := drill.Spec{From: from, To: to}
		if f.overlap != "" {
			overlap, err := load(f.overlap)
			if err != nil {
				return nil, err
			}
			spec.Overlap = &overlap
		}
		specs = append(specs, spec)
	}
	return specs, nil
}
