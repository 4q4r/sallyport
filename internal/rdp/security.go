package rdp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// ── SSRF guard for server-side fetches ───────────────────────────────────────

// resolver is the one DNS lookup used for a fetch. The concrete production
// value is net.DefaultResolver; tests inject a counting/failing resolver.
type resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// dialer is the one TCP dial used for a fetch. The concrete production value
// is net.Dialer; tests inject a recorder.
type dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// blockedPrefixes are network ranges that are never a legitimate destination
// for a server-side web fetch, beyond the stdlib's IsPrivate/IsLoopback/
// IsLinkLocal/Multicast predicates. Transition and tunnelling prefixes are
// blocked wholesale: they are not needed for ordinary web fetches and their
// embedded IPv4 addresses have repeatedly been used for SSRF filter bypasses.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved (includes broadcast)
	netip.MustParsePrefix("::/96"),           // IPv4-compatible (deprecated)
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2001:2::/48"),     // benchmarking
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("3fff::/20"),       // documentation (RFC 9637)
	netip.MustParsePrefix("fc00::/7"),        // unique local
	netip.MustParsePrefix("fe80::/10"),       // link-local
	netip.MustParsePrefix("ff00::/8"),        // multicast
}

// parseFetchURL validates the URL shape without touching DNS.
func parseFetchURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("only http and https URL schemes are allowed")
	}
	if u.Hostname() == "" {
		return nil, errors.New("URL must include a hostname")
	}
	if u.User != nil {
		return nil, errors.New("credentials in URLs are not allowed")
	}
	return u, nil
}

// resolveFetchTarget performs the single DNS resolution for a fetch and
// validates the complete resolved set. A literal IP is used as-is. If even one
// address in a mixed set is non-public the whole URL is rejected: dialing any
// member of a mixed set would be a DNS-rebinding race.
func resolveFetchTarget(ctx context.Context, raw string, r resolver) (*url.URL, []netip.Addr, error) {
	u, err := parseFetchURL(raw)
	if err != nil {
		return nil, nil, err
	}
	host := u.Hostname()
	if literal, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddr(literal) {
			return nil, nil, fmt.Errorf("private, loopback, link-local, multicast and reserved addresses are blocked: %s", literal)
		}
		return u, []netip.Addr{literal}, nil
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, nil, fmt.Errorf("could not resolve hostname: %w", err)
	}
	if len(addrs) == 0 {
		return nil, nil, fmt.Errorf("hostname %q resolved to no addresses", host)
	}
	for _, addr := range addrs {
		if !isPublicAddr(addr) {
			return nil, nil, fmt.Errorf("private, loopback, link-local, multicast and reserved addresses are blocked: %s", addr)
		}
	}
	// Keep the validated set independent of the resolver's backing storage.
	out := make([]netip.Addr, len(addrs))
	copy(out, addrs)
	return u, out, nil
}

// validateFetchURL vets a user-supplied URL before the server fetches it.
func validateFetchURL(ctx context.Context, raw string) error {
	_, _, err := resolveFetchTarget(ctx, raw, net.DefaultResolver)
	return err
}

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	switch {
	case a.IsPrivate(), a.IsLoopback(), a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(),
		a.IsMulticast(), a.IsInterfaceLocalMulticast(), a.IsUnspecified():
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}

// vettedTransport builds the HTTP transport used by a fetch. Proxy is nil so
// HTTP(S)_PROXY cannot route the request around the validated dial; DialContext
// only ever connects to an address from the validated set, so a second DNS
// lookup cannot swap in a private address. The URL host is deliberately not
// rewritten, which preserves the Host header and the TLS server name.
func vettedTransport(host string, addrs []netip.Addr, d dialer, tlsConfig *tls.Config) *http.Transport {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			h, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("fetch dial address %q: %w", address, err)
			}
			if !strings.EqualFold(h, host) {
				return nil, fmt.Errorf("fetch dial address %q does not match validated host %q", address, host)
			}
			var errs []error
			for _, addr := range addrs {
				conn, err := d.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
				if err == nil {
					return conn, nil
				}
				errs = append(errs, err)
			}
			return nil, fmt.Errorf("dialing %s: %w", host, errors.Join(errs...))
		},
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: true,
	}
}

// fetchWith is the testable fetch path. fetchValidated supplies the production
// resolver and dialer.
func fetchWith(ctx context.Context, rawURL string, header http.Header, maxBytes int64, r resolver, d dialer, tlsConfig *tls.Config) ([]byte, error) {
	u, addrs, err := resolveFetchTarget(ctx, rawURL, r)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	// NewRequest already derives Host from the URL, but setting it explicitly
	// documents that the dialed IP never becomes the HTTP authority.
	req.Host = u.Host
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}

	transport := vettedTransport(u.Hostname(), addrs, d, tlsConfig)
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logf("closing HTTP response: %v", err)
		}
	}()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("redirects are not allowed (HTTP %d to %q)", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	// Read one byte past the cap so an oversized body is detected rather than
	// silently truncated.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response exceeds %d byte limit", maxBytes)
	}
	return body, nil
}

// fetchValidated GETs a validated URL using the production resolver and dialer.
// Redirects are refused rather than followed: a public URL that 302s to
// 169.254.169.254 would otherwise walk straight past the resolution check.
// The body is capped at maxBytes.
func fetchValidated(ctx context.Context, rawURL string, header http.Header, maxBytes int64) ([]byte, error) {
	return fetchWith(ctx, rawURL, header, maxBytes, net.DefaultResolver, &net.Dialer{}, nil)
}
