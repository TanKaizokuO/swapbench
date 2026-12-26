package backend

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"swapbench/internal/compile"
)

// alive reports whether a process runs; a zombie has ended.
func alive(t *testing.T, pid int) bool {
	t.Helper()
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	// "pid (name) state ...": the name may hold spaces and brackets.
	state := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))[0]
	return state != "Z" && state != "X"
}

// openPidfd returns a file for a running process that becomes readable when the
// process ends.
func openPidfd(t *testing.T, pid int) *os.File {
	t.Helper()
	const sysPidfdOpen = 434 // the same number on every architecture
	fd, _, errno := syscall.Syscall(sysPidfdOpen, uintptr(pid), syscall.O_NONBLOCK, 0)
	if errno != 0 {
		t.Fatalf("pidfd_open %d: %v", pid, errno)
	}
	f := os.NewFile(fd, "pidfd")
	t.Cleanup(func() { f.Close() })
	return f
}

// waitGone waits for the process of a pidfd to end.
func waitGone(t *testing.T, pidfd *os.File, pid int) {
	t.Helper()
	if err := pidfd.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := pidfd.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Read(func(uintptr) bool { return !alive(t, pid) }); err != nil {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("process %d still runs: %v", pid, err)
	}
}

func waitExit(t *testing.T, c *child) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the child still runs")
	}
}

func TestCancelEndsTheAgent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	node, err := StartNode(ctx, NodeOptions{Path: testNode(), PKI: newPKI(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	settings := compile.Settings{ECDHCurve: "X25519", NodeMinVersion: "TLSv1.3"}
	if _, err := node.Serve(ctx, settings); err != nil { // a listening agent must end too
		t.Fatal(err)
	}
	pid := node.child.cmd.Process.Pid
	if !alive(t, pid) {
		t.Fatal("the agent is not running")
	}
	cancel()
	waitExit(t, node.child)
	if alive(t, pid) {
		t.Fatalf("process %d is left", pid)
	}
	if _, err := node.Serve(context.Background(), settings); err == nil {
		t.Error("a dead agent served")
	}
}

func TestAgentCrashIsAnError(t *testing.T) {
	node := startNode(t, newPKI(t), 0)
	if err := node.child.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitExit(t, node.child)
	_, err := node.Serve(context.Background(), compile.Settings{ECDHCurve: "X25519", NodeMinVersion: "TLSv1.3"})
	if err == nil {
		t.Fatal("a dead agent served")
	}
}

// An agent that ignores the end of its input is killed, with what it started.
func TestCloseKillsAnAgentThatIgnoresIt(t *testing.T) {
	// The second reply field carries the pid of the script's own child.
	body := "read -r request\nsleep 30 &\n" +
		`echo "{\"id\":1,\"node\":\"v0\",\"openssl\":\"$!\"}"` + "\nwait"
	node, err := StartNode(context.Background(), NodeOptions{Path: fakeAgent(t, body), PKI: newPKI(t)})
	if err != nil {
		t.Fatal(err)
	}
	grandchild, err := strconv.Atoi(node.OpenSSLVersion)
	if err != nil {
		t.Fatal(err)
	}
	pid := node.child.cmd.Process.Pid
	pidfd := openPidfd(t, grandchild)
	node.Close()
	if alive(t, pid) {
		t.Fatalf("process %d is left", pid)
	}
	waitGone(t, pidfd, grandchild)
}

const helperEnv = "SWAPBENCH_TEST_AGENT_PARENT"

// TestHelperAgentParent is the parent that TestKilledParentLeavesNoAgent kills.
// The agent's stderr is this process's stdout, so that pipe stays open for as
// long as either of the two runs.
func TestHelperAgentParent(t *testing.T) {
	path := os.Getenv(helperEnv)
	if path == "" {
		t.Skip("only run by TestKilledParentLeavesNoAgent")
	}
	node, err := StartNode(context.Background(), NodeOptions{Path: path, PKI: newPKI(t), stderr: os.Stdout})
	if err != nil {
		t.Fatal(err)
	}
	if node.NodeVersion != "v0" { // the real agent: leave it listening
		settings := compile.Settings{ECDHCurve: "X25519", NodeMinVersion: "TLSv1.3"}
		if _, err := node.Serve(context.Background(), settings); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Printf("agent-pid %d\n", node.child.cmd.Process.Pid)
	_, _ = io.Copy(io.Discard, os.Stdin) // until killed
}

func TestKilledParentLeavesNoAgent(t *testing.T) {
	for name, path := range map[string]string{
		"node": testNode(),
		// Never reads stdin again, so only the kernel can end it.
		"stuck agent": fakeAgent(t, "read -r request\n"+hello+"\nexec sleep 60"),
	} {
		t.Run(name, func(t *testing.T) {
			parent := exec.Command(os.Args[0], "-test.run=^TestHelperAgentParent$")
			parent.Env = append(os.Environ(), helperEnv+"="+path)
			stdin, err := parent.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			pipe, err := parent.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := parent.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = parent.Process.Kill()
				_ = parent.Wait()
			}()
			file := pipe.(*os.File)
			if err := file.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Fatal(err)
			}
			out := bufio.NewReader(file)
			var pid int
			for pid == 0 {
				line, err := out.ReadString('\n')
				if err != nil {
					t.Fatalf("the parent gave no agent: %v", err)
				}
				if rest, ok := strings.CutPrefix(line, "agent-pid "); ok {
					pid, err = strconv.Atoi(strings.TrimSpace(rest))
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			if !alive(t, pid) {
				t.Fatal("the agent is not running")
			}
			pidfd := openPidfd(t, pid)

			if err := parent.Process.Kill(); err != nil { // SIGKILL: no clean up runs
				t.Fatal(err)
			}
			waitGone(t, pidfd, pid)
			if err := file.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// End of file: neither the parent nor the agent holds the pipe.
			if _, err := io.Copy(io.Discard, out); err != nil {
				t.Fatalf("the pipe is still open: %v", err)
			}
		})
	}
}
