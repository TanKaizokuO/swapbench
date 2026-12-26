//go:build !linux

package backend

import (
	"os"
	"os/exec"
)

// Outside Linux there is no parent death signal. The child still ends when its
// stdin closes, but one that stops reading would survive.
func dieWithParent(*exec.Cmd) {}

func killTree(p *os.Process) {
	_ = p.Kill()
}
