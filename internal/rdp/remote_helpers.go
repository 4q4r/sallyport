package rdp

import (
	"errors"
	"fmt"
	"os"

	"github.com/4q4r/sallyport/internal/grdp/core"
)

// desktopTools are the capabilities the controller drives directly over RDP;
// everything else is proxied to the in-session agent.
var desktopTools = map[string]bool{
	"Click": true, "Type": true, "Move": true, "Scroll": true,
	"Shortcut": true, "Wait": true, "Snapshot": true, "ReconnectSession": true,
}

// resolveServerTrust maps configured trust material onto grdp trust. There is
// deliberately no skip-verify path: a per-call TLS bypass is forbidden.
func resolveServerTrust(pin string, skipVerify bool) (core.ServerTrust, error) {
	switch {
	case pin != "" && skipVerify:
		return core.ServerTrust{}, errors.New("tls_cert_sha256 pins the RDP server certificate and tls_skip_verify disables checking it; set one, not both")
	case pin != "":
		sum, err := core.ParseCertificateSHA256(pin)
		if err != nil {
			return core.ServerTrust{}, fmt.Errorf("tls_cert_sha256: %w", err)
		}
		return core.TrustPinnedCertificate(sum), nil
	case skipVerify:
		return core.ServerTrust{}, errors.New("accepting any RDP server certificate is not supported")
	}
	return core.TrustSystemRoots(), nil
}

// logf is the package's single stderr diagnostic sink. It never logs
// credentials or remote frame contents.
func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[sallyport-rdp] "+format+"\n", args...)
}
