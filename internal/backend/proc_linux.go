package backend

import (
	"os"
	"os/exec"
	"syscall"
)

// dieWithParent makes the kernel kill the child when this program dies, however
// it dies. The process group lets stop reach anything the child started.
func dieWithParent(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
}

func killTree(p *os.Process) {
	_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
}
