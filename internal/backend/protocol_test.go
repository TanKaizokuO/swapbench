package backend

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	opensslnode "swapbench/backends/openssl-node"
	"swapbench/internal/compile"
)

const hello = `echo '{"id":1,"node":"v0","openssl":"3.5.0"}'`

// fakeAgent is a shell script in the place of Node.
func fakeAgent(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "node")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// Each fake answers hello well and then breaks the second exchange.
func TestBrokenRepliesAreErrors(t *testing.T) {
	const handshakeLimit = 200 * time.Millisecond
	cases := map[string]struct{ then, want string }{
		"not JSON":      {"echo nonsense", "broken reply"},
		"two objects":   {`echo '{"id":2}{"id":2}'`, "broken reply"},
		"unknown field": {`echo '{"id":2,"port":1,"extra":true}'`, "broken reply"},
		"wrong id":      {`echo '{"id":7,"port":1}'`, "id 7"},
		"too long":      {`head -c 70000 /dev/zero | tr '\0' x; echo`, "longer than"},
		"endless":       {`cat /dev/zero`, "longer than"},
		"cut off":       {`printf '{"id":2'; exit 0`, "cut off"},
		"gone":          {"exit 3", "agent"},
		"silent":        {"exec sleep 30", "no reply in time"},
		"echoes":        {`printf '%s\n' "$request"`, "broken reply"}, // the request holds the key
		"refuses":       {`echo '{"id":2,"error":"no"}'`, "node agent: no"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := fakeAgent(t, "read -r request\n"+hello+"\nread -r request\n"+c.then+"\nexec sleep 30")
			node, err := StartNode(context.Background(), NodeOptions{Path: path, PKI: newPKI(t), Timeout: handshakeLimit})
			if err != nil {
				t.Fatal(err)
			}
			defer node.Close()
			start := time.Now()
			_, err = node.Serve(context.Background(), compile.Settings{ECDHCurve: "X25519", NodeMinVersion: "TLSv1.3"})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), "PRIVATE") {
				t.Fatal("the error quotes the server key")
			}
			if took := time.Since(start); took > handshakeLimit+replyMargin+2*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

func TestBrokenHello(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":    "read -r request\necho '{'\nexec sleep 30",
		"no versions": "read -r request\necho '{\"id\":1}'\nexec sleep 30",
		"crash":       "echo boom >&2\nexit 1",
	} {
		t.Run(name, func(t *testing.T) {
			node, err := StartNode(context.Background(), NodeOptions{Path: fakeAgent(t, body), PKI: newPKI(t)})
			if err == nil {
				node.Close()
				t.Fatal("started")
			}
			if name == "crash" && !strings.Contains(err.Error(), "boom") {
				t.Errorf("stderr is lost: %v", err)
			}
		})
	}
}

// The agent enforces its own limits on what it is sent.
func TestAgentLimitsRequests(t *testing.T) {
	for name, c := range map[string]struct{ send, want string }{
		"not JSON":     {"{\"key\":\"SECRET\n", "request is not JSON"},
		"no id":        {"{\"op\":\"hello\"}\n", "request has no id"},
		"null":         {"null\n", "request has no id"},
		"too long":     {strings.Repeat("x", maxLine+1) + "\n", "request too long"},
		"no newline":   {strings.Repeat("x", maxLine+1), "request too long"},
		"never ends":   {`{"id":1,`, "request not finished in time"},
		"unknown op":   {"{\"id\":1,\"op\":\"exec\"}\n", "unknown op"},
		"no time":      {"{\"id\":1,\"op\":\"dial\"}\n", "timeoutMs out of range"},
		"no server":    {"{\"id\":1,\"op\":\"close\",\"server\":9}\n", "no such server"},
		"end of input": {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, testNode(), "--input-type=module", "--eval", opensslnode.Agent)
			cmd.Env = childEnv()
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			sent := make(chan struct{})
			go func() {
				defer close(sent)
				// The agent may exit before it has read everything.
				_, _ = io.WriteString(stdin, c.send)
				// A request that stays open must be given up by the agent, not ended here.
				if c.want == "" {
					stdin.Close()
				}
			}()
			reply := make([]byte, 4096)
			n, _ := stdout.Read(reply)
			got := string(reply[:n])
			if c.want == "" && got != "" || !strings.Contains(got, c.want) || strings.Contains(got, "SECRET") {
				t.Errorf("reply %q, want %q", got, c.want)
			}
			// Requests that only get an error reply leave the agent running.
			<-sent
			stdin.Close()
			_, _ = io.Copy(io.Discard, stdout)
			_ = cmd.Wait()
			if ctx.Err() != nil {
				t.Fatal("the agent did not exit")
			}
		})
	}
}
