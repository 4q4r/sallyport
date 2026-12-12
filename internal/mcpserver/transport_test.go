package mcpserver

import (
	"context"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParsePeerAddressReadsOnlyTheActualPeer(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
		ok   bool
	}{
		{"ipv4 with port", "203.0.113.9:41234", "203.0.113.9", true},
		{"bare ipv4 fixture", "203.0.113.9", "203.0.113.9", true},
		{"ipv6 with port", "[2001:db8::1]:443", "2001:db8::1", true},
		{"bare ipv6 fixture", "2001:db8::1", "2001:db8::1", true},
		{"bracketed bare ipv6 fixture", "[2001:db8::1]", "2001:db8::1", true},
		{"mapped ipv4 unmaps", "[::ffff:203.0.113.9]:80", "203.0.113.9", true},
		{"zone is rejected", "[fe80::1%eth0]:80", "", false},
		{"bare zone is rejected", "fe80::1%eth0", "", false},
		{"missing address", ":80", "", false},
		{"empty", "", "", false},
		{"hostname is rejected", "localhost:80", "", false},
		{"control characters", "203.0.113.9:80\n", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, ok := parsePeerAddress(tc.raw)
			if ok != tc.ok {
				t.Fatalf("parsePeerAddress(%q) ok = %v, want %v", tc.raw, ok, tc.ok)
			}
			if ok && addr.String() != tc.want {
				t.Fatalf("parsePeerAddress(%q) = %s, want %s", tc.raw, addr, tc.want)
			}
		})
	}
}

func TestCanonicalHostPort(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		host string
		port string
		ok   bool
	}{
		{"example.test", "example.test", "", true},
		{"Example.Test.", "example.test", "", true},
		{"example.test:8080", "example.test", "8080", true},
		{"example.test:080", "example.test", "80", true},
		{"127.0.0.1:8080", "127.0.0.1", "8080", true},
		{"[::1]:8080", "::1", "8080", true},
		{"[::1]", "::1", "", true},
		{"::1", "::1", "", true},
		{"example.test:0", "", "", false},
		{"example.test:70000", "", "", false},
		{"example.test:", "", "", false},
		{"exa mple.test", "", "", false},
		{"http://example.test", "", "", false},
		{"example.test/path", "", "", false},
		{"-bad.example.test", "", "", false},
		{"", "", "", false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			host, port, ok := canonicalHostPort(tc.raw)
			if ok != tc.ok {
				t.Fatalf("canonicalHostPort(%q) ok = %v, want %v", tc.raw, ok, tc.ok)
			}
			if ok && (host != tc.host || port != tc.port) {
				t.Fatalf("canonicalHostPort(%q) = (%q,%q), want (%q,%q)", tc.raw, host, port, tc.host, tc.port)
			}
		})
	}
}

func TestCanonicalOriginNormalizesCaseAndValidates(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{"https://app.example.test", "https://app.example.test", true},
		{"https://app.example.test:443", "https://app.example.test:443", true},
		{"HTTPS://APP.EXAMPLE.TEST", "https://app.example.test", true},
		{"https://app.example.test:0443", "https://app.example.test:443", true},
		{"http://app.example.test:80", "http://app.example.test:80", true},
		{"http://app.example.test:8080", "http://app.example.test:8080", true},
		{"https://app.example.test/", "https://app.example.test", true},
		{"https://app.example.test/path", "", false},
		{"https://app.example.test?x=1", "", false},
		{"https://user@app.example.test", "", false},
		{"null", "", false},
		{"*", "", false},
		{"", "", false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			origin, ok := canonicalOrigin(tc.raw)
			if ok != tc.ok {
				t.Fatalf("canonicalOrigin(%q) ok = %v, want %v", tc.raw, ok, tc.ok)
			}
			if ok && origin != tc.want {
				t.Fatalf("canonicalOrigin(%q) = %q, want %q", tc.raw, origin, tc.want)
			}
		})
	}
}

func TestClientIPPrefixesAreCopiedAndValidated(t *testing.T) {
	input := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	copied, err := copyClientIPPrefixes(input)
	if err != nil {
		t.Fatalf("copy prefixes: %v", err)
	}
	input[0] = netip.MustParsePrefix("198.51.100.0/24")
	if !copied[0].Contains(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("mutating the caller slice changed the copied policy")
	}
	if copied[0].Contains(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("copied policy followed the caller mutation")
	}
	if _, err := copyClientIPPrefixes([]netip.Prefix{netip.MustParsePrefix("203.0.113.9/24")}); err == nil {
		t.Fatal("unmasked prefix was accepted")
	}
	converted, err := copyClientIPPrefixes([]netip.Prefix{netip.MustParsePrefix("::ffff:0:0/96")})
	if err != nil {
		t.Fatalf("mapped /96 prefix: %v", err)
	}
	if got := converted[0].String(); got != "0.0.0.0/0" {
		t.Fatalf("mapped /96 converted to %s, want 0.0.0.0/0", got)
	}
	converted, err = copyClientIPPrefixes([]netip.Prefix{netip.MustParsePrefix("::ffff:203.0.113.0/120")})
	if err != nil {
		t.Fatalf("mapped /120 prefix: %v", err)
	}
	if got := converted[0].String(); got != "203.0.113.0/24" {
		t.Fatalf("mapped /120 converted to %s, want 203.0.113.0/24", got)
	}
	if !converted[0].Contains(netip.MustParseAddr("203.0.113.9")) {
		t.Fatalf("mapped /120 did not contain the equivalent IPv4 peer: %s", converted[0])
	}
	if _, err := copyClientIPPrefixes([]netip.Prefix{netip.MustParsePrefix("::ffff:203.0.113.0/96")}); err == nil {
		t.Fatal("unmasked mapped prefix was accepted")
	}
	if _, err := copyClientIPPrefixes([]netip.Prefix{netip.MustParsePrefix("::ffff:0:0/64")}); err == nil {
		t.Fatal("mapped prefix shorter than /96 was accepted")
	}
}

func TestBearerTokenAcceptsOnlyOneBearerCredential(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		token  string
		ok     bool
	}{
		{"bearer", []string{"Bearer abc.def.ghi"}, "abc.def.ghi", true},
		{"case insensitive scheme", []string{"bearer abc"}, "abc", true},
		{"surrounding whitespace", []string{"  Bearer   abc  "}, "abc", true},
		{"missing", nil, "", false},
		{"empty", []string{""}, "", false},
		{"basic", []string{"Basic abc"}, "", false},
		{"two headers", []string{"Bearer a", "Bearer b"}, "", false},
		{"no credential", []string{"Bearer"}, "", false},
		{"control characters", []string{"Bearer a\x00b"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			for _, value := range tc.values {
				header.Add("Authorization", value)
			}
			token, ok := bearerToken(header)
			if ok != tc.ok || token != tc.token {
				t.Fatalf("bearerToken = (%q,%v), want (%q,%v)", token, ok, tc.token, tc.ok)
			}
		})
	}
}

func TestCloneForPrincipalKeepsRegistryAndChangesOwner(t *testing.T) {
	backend := &fakeBackend{t: t}
	server := stdioServer(t, backend, nil)
	inputs, err := toolInputSchemas(server)
	if err != nil {
		t.Fatalf("tool inputs: %v", err)
	}
	clone := server.cloneForPrincipal("alice", inputs)
	if len(clone.registry) != 75 {
		t.Fatalf("clone registry = %d tools, want 75", len(clone.registry))
	}
	if clone.owner.Principal != "alice" {
		t.Fatalf("clone owner = %q, want alice", clone.owner.Principal)
	}
	if server.owner.Principal != testPrincipal {
		t.Fatalf("base owner mutated to %q", server.owner.Principal)
	}
	if clone.mcp == server.mcp {
		t.Fatal("clone reuses the base SDK server and its owner binding")
	}
	if !reflect.DeepEqual(clone.schemas, server.schemas) {
		t.Fatal("clone did not share the frozen output schema set")
	}
	ctx := withPrincipal(context.Background(), Principal{ID: "alice"})
	principal, ok := principalFromContext(ctx)
	if !ok || principal.ID != "alice" {
		t.Fatalf("principal context round trip = %+v, %v", principal, ok)
	}
	if _, ok := principalFromContext(context.Background()); ok {
		t.Fatal("principal leaked out of an unscoped context")
	}
}

func TestSystemClockTimerImplementsTheContract(t *testing.T) {
	timer := systemClock{}.NewTimer(time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C():
	case <-time.After(time.Second):
		t.Fatal("system timer never fired")
	}
}

func TestOriginsRejectMultipleHeaderValues(t *testing.T) {
	handler := &httpHandler{origins: map[string]bool{"https://app.example.test": true}}
	if !handler.originAllowed(nil) {
		t.Fatal("absent Origin must be allowed for non-browser clients")
	}
	if !handler.originAllowed([]string{"https://app.example.test"}) {
		t.Fatal("configured Origin was rejected")
	}
	if handler.originAllowed([]string{"https://evil.example.test"}) {
		t.Fatal("unknown Origin was allowed")
	}
	if handler.originAllowed([]string{"https://app.example.test", "https://app.example.test"}) {
		t.Fatal("duplicate Origin headers were allowed")
	}
	if handler.originAllowed([]string{"not a url"}) {
		t.Fatal("malformed Origin was allowed")
	}
}

func TestHostPolicyMatchesHostAndExactPort(t *testing.T) {
	anyPort, withPort, err := buildHostPolicy([]string{"example.test", "secure.test:8443"})
	if err != nil {
		t.Fatalf("build host policy: %v", err)
	}
	handler := &httpHandler{hostsAnyPort: anyPort, hostsWithPort: withPort}
	if !handler.hostAllowed("example.test:1234") {
		t.Fatal("host-only entry did not match a request port")
	}
	if !handler.hostAllowed("example.test") {
		t.Fatal("host-only entry did not match a bare host")
	}
	if !handler.hostAllowed("secure.test:8443") {
		t.Fatal("exact host:port entry did not match")
	}
	if handler.hostAllowed("secure.test:9443") {
		t.Fatal("exact host:port entry matched another port")
	}
	if handler.hostAllowed("secure.test") {
		t.Fatal("exact host:port entry matched a bare host")
	}
	if handler.hostAllowed("evil.example.test:8443") {
		t.Fatal("suffix host was allowed")
	}
	if _, _, err := buildHostPolicy([]string{"http://example.test"}); err == nil {
		t.Fatal("scheme-bearing host entry was accepted")
	}
	if !strings.Contains("example.test", "example.test") {
		t.Fatal("unreachable")
	}
}
