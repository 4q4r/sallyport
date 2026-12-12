package mcpserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// principalContextKey is private so only this package can attach a verified
// principal to a request context.
type principalContextKey struct{}

func withPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principal)
}

func principalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}

// parseLiteralAddress parses one literal IP without a port or zone.
func parseLiteralAddress(raw string) (netip.Addr, error) {
	if raw == "" || strings.ContainsRune(raw, '%') || hasControlRunes(raw) {
		return netip.Addr{}, errors.New("invalid literal address")
	}
	if stripped, ok := stripBrackets(raw); ok {
		raw = stripped
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, errors.New("invalid literal address")
	}
	return addr.Unmap(), nil
}

// parsePeerAddress reads the actual transport peer from RemoteAddr. It accepts
// a literal address:port or a bare literal IP for direct-handler fixtures and
// rejects malformed or zone-bearing values. Forwarded headers are never read.
func parsePeerAddress(raw string) (netip.Addr, bool) {
	if raw == "" || strings.ContainsRune(raw, '%') || hasControlRunes(raw) {
		return netip.Addr{}, false
	}
	if addrPort, err := netip.ParseAddrPort(raw); err == nil {
		return addrPort.Addr().Unmap(), true
	}
	if stripped, ok := stripBrackets(raw); ok {
		raw = stripped
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func stripBrackets(raw string) (string, bool) {
	if len(raw) >= 2 && raw[0] == '[' && raw[len(raw)-1] == ']' {
		return raw[1 : len(raw)-1], true
	}
	return raw, false
}

// canonicalHost lowers a DNS name or canonicalizes an IP literal. Wildcards,
// zones, userinfo, scheme syntax and ports are rejected.
func canonicalHost(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || hasControlRunes(raw) {
		return "", errors.New("host must be nonempty without whitespace or control characters")
	}
	if strings.ContainsAny(raw, "/\\@[]%?#*{}") {
		return "", errors.New("host must not contain wildcards, ports or scheme syntax")
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", errors.New("IPv6 zones are not supported")
		}
		return addr.Unmap().String(), nil
	}
	name := strings.TrimSuffix(strings.ToLower(raw), ".")
	if name == "" || len(name) > 253 {
		return "", errors.New("host must be a valid DNS name or IP literal")
	}
	for _, label := range strings.Split(name, ".") {
		if !validDNSLabel(label) {
			return "", errors.New("host must be a valid DNS name or IP literal")
		}
	}
	return name, nil
}

func validDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

// canonicalHostPort parses a configured host or host:port entry, or a request
// Host value. A port is returned only when present and valid.
func canonicalHostPort(raw string) (host, port string, ok bool) {
	if raw == "" || raw != strings.TrimSpace(raw) || hasControlRunes(raw) {
		return "", "", false
	}
	if strings.ContainsAny(raw, "/\\@?#*{}") || strings.ContainsRune(raw, '%') {
		return "", "", false
	}
	if strings.HasPrefix(raw, "[") {
		inner, hasPort := "", false
		if hostPart, portPart, err := net.SplitHostPort(raw); err == nil {
			inner, hasPort = hostPart, true
			port = portPart
		} else if stripped, bracketed := stripBrackets(raw); bracketed {
			inner = stripped
		} else {
			return "", "", false
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || addr.Zone() != "" {
			return "", "", false
		}
		host = addr.Unmap().String()
		if hasPort {
			canonical, ok := canonicalPort(port)
			if !ok {
				return "", "", false
			}
			port = canonical
		}
		return host, port, true
	}
	if strings.Count(raw, ":") == 0 {
		host, err := canonicalHost(raw)
		if err != nil {
			return "", "", false
		}
		return host, "", true
	}
	if strings.Count(raw, ":") == 1 {
		hostPart, portPart, err := net.SplitHostPort(raw)
		if err != nil {
			return "", "", false
		}
		canonical, ok := canonicalPort(portPart)
		if !ok {
			return "", "", false
		}
		host, err := canonicalHost(hostPart)
		if err != nil {
			return "", "", false
		}
		return host, canonical, true
	}
	// A bare IPv6 literal without brackets is valid in a fixture Host.
	host, err := canonicalHost(raw)
	if err != nil {
		return "", "", false
	}
	return host, "", true
}

func canonicalPort(text string) (string, bool) {
	if text == "" || text != strings.TrimSpace(text) {
		return "", false
	}
	port, err := strconv.Atoi(text)
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	// Numeric canonical spelling: "080" and "80" are the same port, so both
	// configured entries and request headers normalize to the decimal form.
	return strconv.Itoa(port), true
}

func isLoopbackCanonicalHost(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// canonicalOrigin normalizes a request or configured Origin: lowercase
// scheme and host, numeric port, and no default-port rewriting. A configured
// origin and the matching request therefore compare on one canonical form.
func canonicalOrigin(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || hasControlRunes(value) {
		return "", false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Host == "" {
		return "", false
	}
	scheme := parsed.Scheme
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", false
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	host, port, ok := canonicalHostPort(parsed.Host)
	if !ok {
		return "", false
	}
	if port == "" {
		return scheme + "://" + host, true
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// copyClientIPPrefixes defensively copies and validates the normalized C1
// policy. The returned slice is independent of the caller's input.
func copyClientIPPrefixes(input []netip.Prefix) ([]netip.Prefix, error) {
	if len(input) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(input))
	for _, prefix := range input {
		if !prefix.IsValid() {
			return nil, errors.New("mcpserver: client IP prefix is invalid")
		}
		if prefix.Addr().Zone() != "" {
			return nil, errors.New("mcpserver: client IP prefixes must not carry an IPv6 zone")
		}
		candidate := prefix
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, errors.New("mcpserver: an IPv4-mapped client IP prefix shorter than /96 is not supported; use the equivalent IPv4 prefix")
			}
			if prefix != prefix.Masked() {
				return nil, errors.New("mcpserver: client IP prefixes must be normalized and masked")
			}
			candidate = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		} else if prefix != prefix.Masked() {
			return nil, errors.New("mcpserver: client IP prefixes must be normalized and masked")
		}
		out = append(out, candidate)
	}
	return out, nil
}

func prefixContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// toolInputSchemas builds the frozen input schema set once so per-principal
// clones never repeat schema construction in a request path.
func toolInputSchemas(server *Server) (map[contract.ToolName]any, error) {
	inputs := make(map[contract.ToolName]any, len(server.registry))
	for name := range server.registry {
		schema, err := toolargs.Schema(name, server.opts.Limits)
		if err != nil {
			return nil, err
		}
		inputs[name] = schema
	}
	return inputs, nil
}

// cloneForPrincipal builds an mcp.Server whose registered handlers carry one
// verified product principal. The registry, schemas and backend ports are
// immutable and shared; only the owner differs.
func (s *Server) cloneForPrincipal(principal contract.PrincipalID, inputs map[contract.ToolName]any) *Server {
	clone := *s
	clone.owner = contract.Owner{Principal: principal, ServerGeneration: s.opts.Generation}
	clone.mcp = mcp.NewServer(&mcp.Implementation{Name: "sallyport", Version: string(s.opts.Generation)}, &mcp.ServerOptions{})
	for name, entry := range s.registry {
		annotations := entry.annotations
		clone.mcp.AddTool(&mcp.Tool{
			Name:         string(name),
			Title:        entry.title,
			Description:  entry.description,
			InputSchema:  inputs[name],
			OutputSchema: s.schemas[entry.output],
			Annotations:  &annotations,
		}, clone.handle)
	}
	return &clone
}

// bearerToken extracts exactly one Bearer credential from an Authorization
// header. Multiple headers or a non-Bearer scheme are rejected.
func bearerToken(header map[string][]string) (string, bool) {
	values := header["Authorization"]
	if len(values) != 1 {
		return "", false
	}
	value := strings.TrimSpace(values[0])
	scheme, token, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t") || hasControlRunes(token) {
		return "", false
	}
	return token, true
}
