//go:build !windows

package rdp

import (
	"fmt"
	"io"
	"runtime"
)

// openAgentChannel is the non-Windows opener: permanent and actionable, never
// retried and never replaced by a legacy private-run path.
func openAgentChannel(string) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("%w: this binary runs on %s, so it cannot provide a WTS virtual channel; start the agent on the Windows RDP host",
		errAgentUnsupportedPlatform, runtime.GOOS)
}
