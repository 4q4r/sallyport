package rdp

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// testResolver is a DNS seam that counts lookups and can return a different
// (private) answer after the first call, which is exactly the DNS-rebinding
// race the fetched transport must refuse to re-resolve.
type testResolver struct {
	calls atomic.Int32
	first []netip.Addr
	later []netip.Addr
	err   error
}

func (r *testResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	if r.err != nil {
		return nil, r.err
	}
	if r.calls.Add(1) == 1 {
		return r.first, nil
	}
	return r.later, nil
}

// testDialer records every address it is asked to dial and connects to the
// loopback httptest listener instead. That makes the dialed address observable
// without any real network access.
type testDialer struct {
	mu     sync.Mutex
	calls  []string
	target string
}

func (d *testDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.calls = append(d.calls, address)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func (d *testDialer) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

func publicTestAddr() netip.Addr { return netip.MustParseAddr("93.184.216.34") }

func TestIsPublicAddrReservedRanges(t *testing.T) {
	tests := map[string]bool{
		"8.8.8.8":                true,
		"93.184.216.34":          true,
		"2606:4700:4700::1111":   true,
		"::ffff:8.8.8.8":         true,
		"10.0.0.1":               false,
		"172.16.0.1":             false,
		"192.168.0.1":            false,
		"127.0.0.1":              false,
		"127.0.0.53":             false,
		"169.254.169.254":        false,
		"0.0.0.0":                false,
		"0.1.2.3":                false,
		"100.64.0.1":             false,
		"100.127.255.255":        false,
		"192.0.0.8":              false,
		"192.0.2.1":              false,
		"198.18.0.1":             false,
		"198.51.100.1":           false,
		"203.0.113.1":            false,
		"224.0.0.1":              false,
		"240.0.0.1":              false,
		"255.255.255.255":        false,
		"::1":                    false,
		"::":                     false,
		"fc00::1":                false,
		"fd12:3456::1":           false,
		"fe80::1":                false,
		"ff02::1":                false,
		"2001:db8::1":            false,
		"2002:0a00:0001::1":      false, // 6to4 carrying 10.0.0.1
		"::ffff:127.0.0.1":       false, // IPv4-mapped loopback
		"::ffff:169.254.169.254": false, // IPv4-mapped link-local metadata
		"::ffff:10.0.0.1":        false, // IPv4-mapped RFC1918
		"64:ff9b::a00:1":         false, // NAT64 carrying 10.0.0.1
	}
	for addr, want := range tests {
		t.Run(addr, func(t *testing.T) {
			if got := isPublicAddr(netip.MustParseAddr(addr)); got != want {
				t.Fatalf("isPublicAddr(%s) = %v, want %v", addr, got, want)
			}
		})
	}
}

func TestResolveFetchTargetRejectsMixedSet(t *testing.T) {
	r := &testResolver{first: []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("10.0.0.1"),
	}}
	_, _, err := resolveFetchTarget(context.Background(), "http://example.test/", r)
	if err == nil {
		t.Fatal("mixed public/private DNS answer was accepted")
	}
	if !strings.Contains(err.Error(), "10.0.0.1") {
		t.Fatalf("error does not name the offending address: %v", err)
	}
}

func TestResolveFetchTargetLiteralIPSkipsResolver(t *testing.T) {
	r := &testResolver{err: context.Canceled}
	_, _, err := resolveFetchTarget(context.Background(), "http://127.0.0.1/", r)
	if err == nil {
		t.Fatal("literal loopback URL was accepted")
	}
	if r.calls.Load() != 0 {
		t.Fatalf("literal IP caused %d DNS lookups, want 0", r.calls.Load())
	}

	u, addrs, err := resolveFetchTarget(context.Background(), "http://93.184.216.34/", r)
	if err != nil {
		t.Fatalf("literal public URL rejected: %v", err)
	}
	if u.Hostname() != "93.184.216.34" || len(addrs) != 1 || addrs[0] != publicTestAddr() {
		t.Fatalf("unexpected resolution: host=%q addrs=%v", u.Hostname(), addrs)
	}
}

// TestFetchWithSingleLookupAndVettedDial proves the HTTP request dials an
// address from the single validated DNS answer and never re-resolves: the
// resolver's second answer is private and would have to be ignored.
func TestFetchWithSingleLookupAndVettedDial(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	srvAddr := srv.Listener.Addr().String()
	d := &testDialer{target: srvAddr}
	r := &testResolver{
		first: []netip.Addr{publicTestAddr()},
		later: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
	}

	url := "http://example.test:" + portOf(t, srvAddr) + "/page"
	body, err := fetchWith(context.Background(), url, nil, 1<<20, r, d, nil)
	if err != nil {
		t.Fatalf("fetchWith: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}
	if got := r.calls.Load(); got != 1 {
		t.Fatalf("DNS lookups = %d, want exactly 1", got)
	}
	calls := d.dialed()
	if len(calls) != 1 {
		t.Fatalf("dial calls = %v, want exactly 1", calls)
	}
	if host, _, err := net.SplitHostPort(calls[0]); err != nil || host != publicTestAddr().String() {
		t.Fatalf("dialed %q, want the validated address %s", calls[0], publicTestAddr())
	}
	if gotHost != "example.test:"+portOf(t, srvAddr) {
		t.Fatalf("Host header = %q, want the original hostname", gotHost)
	}
}

func TestFetchWithPreservesTLSServerName(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	srvAddr := srv.Listener.Addr().String()
	var seenName string
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			seenName = cs.ServerName
			return nil
		},
	}
	d := &testDialer{target: srvAddr}
	r := &testResolver{first: []netip.Addr{publicTestAddr()}}

	url := "https://example.test:" + portOf(t, srvAddr) + "/"
	if _, err := fetchWith(context.Background(), url, nil, 1<<20, r, d, tlsConfig); err != nil {
		t.Fatalf("fetchWith: %v", err)
	}
	if seenName != "example.test" {
		t.Fatalf("TLS SNI = %q, want example.test", seenName)
	}
}

// TestFetchWithIgnoresProxyEnv proves the fetch transport has no proxy
// discovery: an HTTP_PROXY that cannot be dialed must not be used.
func TestFetchWithIgnoresProxyEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	d := &testDialer{target: srv.Listener.Addr().String()}
	r := &testResolver{first: []netip.Addr{publicTestAddr()}}
	url := "http://example.test:" + portOf(t, srv.Listener.Addr().String()) + "/proxy"
	if _, err := fetchWith(context.Background(), url, nil, 1<<20, r, d, nil); err != nil {
		t.Fatalf("fetch through proxy environment failed: %v", err)
	}
	if host, _, _ := net.SplitHostPort(d.dialed()[0]); host != publicTestAddr().String() {
		t.Fatalf("dialed %q, want direct validated address", d.dialed()[0])
	}
}

func TestFetchWithRefusesRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	d := &testDialer{target: srv.Listener.Addr().String()}
	r := &testResolver{first: []netip.Addr{publicTestAddr()}}
	url := "http://example.test:" + portOf(t, srv.Listener.Addr().String()) + "/"
	_, err := fetchWith(context.Background(), url, nil, 1<<20, r, d, nil)
	if err == nil || !strings.Contains(err.Error(), "redirects are not allowed") {
		t.Fatalf("redirect error = %v, want refusal", err)
	}
	if got := len(d.dialed()); got != 1 {
		t.Fatalf("dial calls = %d, redirect target was dialed", got)
	}
}

func TestFetchWithRejectsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 32))
	}))
	defer srv.Close()

	d := &testDialer{target: srv.Listener.Addr().String()}
	r := &testResolver{first: []netip.Addr{publicTestAddr()}}
	url := "http://example.test:" + portOf(t, srv.Listener.Addr().String()) + "/"
	if _, err := fetchWith(context.Background(), url, nil, 16, r, d, nil); err == nil {
		t.Fatal("oversized body was accepted")
	}
}

func portOf(t *testing.T, hostPort string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatalf("split %q: %v", hostPort, err)
	}
	return port
}
