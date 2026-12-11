package rdp

import (
	"context"
	"net/netip"
	"testing"
)

// The SSRF guard is what stops a Scrape or PlaySound call becoming a probe of
// the Windows host's own network.
func TestValidateFetchURLBlocksNonPublicTargets(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{
		"file:///etc/passwd",
		"ftp://example.com/x",
		"http://user:pass@example.com/",
		"http://127.0.0.1:8090/mcp",
		"http://localhost/admin",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/",
		"http://0.0.0.0/",
		"not a url at all",
	} {
		if err := validateFetchURL(ctx, raw); err == nil {
			t.Errorf("validateFetchURL(%q) allowed a target it should block", raw)
		}
	}
}

func TestIsPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "2606:4700:4700::1111": true,
		"10.0.0.1": false, "172.16.0.1": false, "192.168.0.1": false,
		"127.0.0.1": false, "169.254.169.254": false, "0.0.0.0": false,
		"224.0.0.1": false, "100.64.0.1": false, "::1": false,
	} {
		if got := isPublicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isPublicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}
