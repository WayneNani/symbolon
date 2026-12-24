//go:build !linux && !(darwin && cgo)

package sandbox

import "os/exec"

// Start starts the worker without namespaces (not available on this platform).
func Start(newCmd NewCmd) (*exec.Cmd, bool, error) {
	cmd := newCmd(false)
	if err := cmd.Start(); err != nil {
		return nil, false, err
	}
	return cmd, false, nil
}

// Apply confines nothing on this platform; the level reports reduced isolation (OI-104).
func Apply(Limits, bool) (Level, error) { return Level{}, nil }
