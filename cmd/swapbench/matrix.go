package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"swapbench/internal/observe"
	"swapbench/internal/policy"
)

const defaultRepeat = 5

// openStacks starts the backends; a test can put a misconfigured one in.
var openStacks = observe.Open

func matrix(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("matrix", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	serverFile := flags.String("server-policy", "", "policy of the servers")
	clientFile := flags.String("client-policy", "", "policy of the clients")
	repeat := flags.Int("repeat", defaultRepeat, "connections per pairing")
	out := flags.String("out", "", "file for the raw results (JSON)")
	if err := flags.Parse(args); err != nil {
		fmt.Fprintf(stderr, "matrix: %v\n%s", err, usage)
		return 2
	}
	if flags.NArg() > 0 || *serverFile == "" || *clientFile == "" || *repeat < 1 || *repeat > observe.MaxRepeat {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "matrix:", err)
		return 1
	}
	server, err := policy.Load(*serverFile)
	if err != nil {
		return fail(err)
	}
	client, err := policy.Load(*clientFile)
	if err != nil {
		return fail(err)
	}
	stacks, err := openStacks(ctx, nodePath(getenv))
	if err != nil {
		return fail(err)
	}
	defer stacks.Close()
	cells, err := observe.Matrix(ctx, stacks, server, client, *repeat)
	if err != nil {
		return fail(err)
	}
	report := observe.MatrixReport{
		Date:         time.Now().Format(time.DateOnly),
		Versions:     stacks.Versions,
		Repeat:       *repeat,
		ServerPolicy: observe.Info(policyName(*serverFile), server),
		ClientPolicy: observe.Info(policyName(*clientFile), client),
		Cells:        cells,
	}
	report.Markdown(stdout)
	if *out != "" {
		if err := writeJSON(*out, report); err != nil {
			return fail(err)
		}
	}
	return 0
}

// policyName is the file name without its ending.
func policyName(path string) string {
	return strings.TrimSuffix(filepath.Base(path), ".yaml")
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
