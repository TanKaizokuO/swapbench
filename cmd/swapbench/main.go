// Command swapbench measures what a TLS key exchange policy change does.
//
// Experimental. Not audited. Not for production use.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"

	"swapbench/internal/backend"
)

const version = "swapbench 0.1.0-dev. Experimental. Not audited. Not for production use."

const usage = `usage:
  swapbench doctor     versions, and the groups each backend really negotiates
  swapbench --version

SWAPBENCH_NODE is the Node binary of the openssl backend (default /usr/bin/node).
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 done, 1 the check failed, 2 wrong usage.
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
