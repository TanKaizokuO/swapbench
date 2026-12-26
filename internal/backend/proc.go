package backend

import (
	"os"
	"os/exec"
	"runtime"
	"time"
)

// child is a subprocess that cannot outlive this program (see proc_linux.go).
type child struct {
	cmd  *exec.Cmd
	done chan struct{} // closed once the process is reaped
	err  error         // the result of Wait; read only after done
}

// childEnv is the whole environment of a child. Variables such as NODE_OPTIONS,
// OPENSSL_CONF or NODE_TLS_REJECT_UNAUTHORIZED would change what is measured,
// or turn certificate checks off, so nothing else is passed on.
func childEnv() []string {
	return []string{"PATH=" + os.Getenv("PATH"), "LANG=C"}
}

func startChild(cmd *exec.Cmd) (*child, error) {
	cmd.Env = childEnv()
	cmd.WaitDelay = time.Second
	dieWithParent(cmd)
	c := &child{cmd: cmd, done: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		// Linux sends the parent death signal when the thread that started the
		// child exits, so this thread must live as long as the child does.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		started <- nil
		c.err = cmd.Wait()
		close(c.done)
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return c, nil
}

// stop kills the child, if it still runs, and waits until it is reaped.
func (c *child) stop() {
	select {
	case <-c.done:
		return
	default:
	}
	killTree(c.cmd.Process)
	<-c.done
}
