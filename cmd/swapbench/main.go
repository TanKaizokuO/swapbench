// Command swapbench measures what a TLS key exchange policy change does.
//
// Experimental. Not audited. Not for production use.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"swapbench/internal/backend"
	"swapbench/internal/compile"
	"swapbench/internal/policy"
)

const version = "swapbench 0.1.0-dev. Experimental. Not audited. Not for production use."

const usage = `usage:
  swapbench doctor     versions, and the groups each backend really negotiates
  swapbench compile POLICY --backend go|openssl
                       a policy file as the backend's own settings, and what it cannot express
  swapbench matrix --server-policy P --client-policy P [--repeat 5] [--out FILE]
                       every client stack against every server stack, on 127.0.0.1
  swapbench drill --from OLD [--overlap MID] --to NEW [--from ...] [--repeat 5] [--json FILE] [--md FILE]
                       every step of the rollout from OLD to NEW, through MID if given; exit 1
                       if the last step still uses a group NEW forbids
  swapbench --version

SWAPBENCH_NODE is the Node binary of the openssl backend (default /usr/bin/node).
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 done, 1 the command failed, 2 wrong usage.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "doctor":
		if len(args) != 1 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		return doctor(ctx, getenv, stdout, stderr)
	case "compile":
		return compilePolicy(args[1:], stdout, stderr)
	case "matrix":
		return matrix(ctx, args[1:], getenv, stdout, stderr)
	case "drill":
		return drillCommand(ctx, args[1:], getenv, stdout, stderr)
	case "--version", "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "--help", "-h", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
		return 2
	}
}

func nodePath(getenv func(string) string) string {
	if p := getenv("SWAPBENCH_NODE"); p != "" {
		return p
	}
	return backend.DefaultNode
}

func doctor(ctx context.Context, getenv func(string) string, stdout, stderr io.Writer) int {
	report, err := backend.Diagnose(ctx, nodePath(getenv))
	report.Write(stdout)
	if err != nil {
		fmt.Fprintln(stderr, "doctor:", err)
		return 1
	}
	return 0
}

// compilePolicy takes one policy file; --backend may come before or after it.
func compilePolicy(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("compile", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	name := flags.String("backend", "", "go or openssl")
	var files []string
	for len(args) > 0 {
		if err := flags.Parse(args); err != nil {
			fmt.Fprintf(stderr, "compile: %v\n%s", err, usage)
			return 2
		}
		if args = flags.Args(); len(args) > 0 {
			files, args = append(files, args[0]), args[1:]
		}
	}
	if len(files) != 1 || *name == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	p, err := policy.Load(files[0])
	if err != nil {
		fmt.Fprintln(stderr, "compile:", err)
		return 1
	}
	out, err := compile.Compile(p, *name)
	if err != nil {
		fmt.Fprintln(stderr, "compile:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(stderr, "compile:", err)
		return 1
	}
	return 0
}
