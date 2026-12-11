package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/4q4r/sallyport/internal/contract"
)

func buildHTTP(raw *rawHTTP, dir string) (HTTPOptions, error) {
	if raw.MaxRequestBodyBytes <= 0 {
		return HTTPOptions{}, errors.New("server.http.max_request_body_bytes: must be positive")
	}
	host, port, err := splitAddress(raw.Address)
	if err != nil {
		return HTTPOptions{}, fmt.Errorf("server.http.address: %w", err)
	}
	loopback := isLoopbackHost(host)
	if !raw.NetworkEnabled && !loopback {
		return HTTPOptions{}, fmt.Errorf("server.http.address: %q is not loopback; set server.http.network_enabled = true with TLS and OAuth", raw.Address)
	}
	if raw.NetworkEnabled && !raw.OAuth.Enabled {
		return HTTPOptions{}, errors.New("server.http.network_enabled requires verified OAuth in server.http.oauth")
	}
	if (raw.CertificateFile == "") != (raw.KeyFile == "") {
		return HTTPOptions{}, errors.New("server.http.certificate_file and server.http.key_file must be configured together")
	}
	if raw.NetworkEnabled && raw.CertificateFile == "" {
		return HTTPOptions{}, errors.New("server.http.network_enabled requires server.http.certificate_file and server.http.key_file")
	}
	certFile, err := resolveOperatorPath(dir, raw.CertificateFile)
	if err != nil {
		return HTTPOptions{}, fmt.Errorf("server.http.certificate_file: %w", err)
	}
	keyFile, err := resolveOperatorPath(dir, raw.KeyFile)
	if err != nil {
		return HTTPOptions{}, fmt.Errorf("server.http.key_file: %w", err)
	}
	hosts, err := normalizeAllowedHosts(raw.AllowedHosts)
	if err != nil {
		return HTTPOptions{}, err
	}
	origins, err := normalizeAllowedOrigins(raw.AllowedOrigins)
	if err != nil {
		return HTTPOptions{}, err
	}
	prefixes, err := normalizeClientIPPrefixes(raw.ClientIPAllowlist)
	if err != nil {
		return HTTPOptions{}, err
	}
	oauth, err := buildOAuth(&raw.OAuth, raw.NetworkEnabled)
	if err != nil {
		return HTTPOptions{}, err
	}
	address := net.JoinHostPort(host, strconv.Itoa(int(port)))
	return HTTPOptions{
		Address:             address,
		NetworkEnabled:      raw.NetworkEnabled,
		AllowedHosts:        hosts,
		AllowedOrigins:      origins,
		ClientIPPrefixes:    prefixes,
		MaxRequestBodyBytes: raw.MaxRequestBodyBytes,
		CertificateFile:     certFile,
		KeyFile:             keyFile,
		OAuth:               oauth,
	}, nil
}

func splitAddress(address string) (string, uint16, error) {
	if address == "" || hasControl(address) {
		return "", 0, errors.New("must be a literal host:port address")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, errors.New("must be a literal host:port address")
	}
	if host == "" {
		return "", 0, errors.New("host must be explicit")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("port must be an integer from 1 to 65535")
	}
	canonical, err := canonicalHost(host)
	if err != nil {
		return "", 0, fmt.Errorf("host: %w", err)
	}
	return canonical, uint16(port), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func normalizeAllowedHosts(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for i, entry := range entries {
		value := strings.TrimSpace(entry)
		if value == "" || hasControl(value) || strings.ContainsAny(value, "/\\@?#") {
			return nil, fmt.Errorf("server.http.allowed_hosts[%d]: must be a host or host:port without a scheme", i)
		}
		host := value
		portText := ""
		if strings.HasPrefix(value, "[") {
			parsedHost, parsedPort, err := net.SplitHostPort(value)
			if err != nil {
				return nil, fmt.Errorf("server.http.allowed_hosts[%d]: malformed bracketed address", i)
			}
			if parsedPort != "" {
				if port, err := strconv.Atoi(parsedPort); err != nil || port < 1 || port > 65535 {
					return nil, fmt.Errorf("server.http.allowed_hosts[%d]: malformed port", i)
				}
			}
			host = parsedHost
			portText = parsedPort
		} else if strings.Count(value, ":") == 1 {
			parsedHost, parsedPort, err := net.SplitHostPort(value)
			if err != nil {
				return nil, fmt.Errorf("server.http.allowed_hosts[%d]: malformed host:port", i)
			}
			if port, err := strconv.Atoi(parsedPort); err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("server.http.allowed_hosts[%d]: malformed port", i)
			}
			host = parsedHost
			portText = parsedPort
		}
		canonical, err := canonicalHost(host)
		if err != nil {
			return nil, fmt.Errorf("server.http.allowed_hosts[%d]: %w", i, err)
		}
		normalized := canonical
		if portText != "" {
			normalized = net.JoinHostPort(canonical, portText)
		}
		if !seen[normalized] {
			seen[normalized] = true
			out = append(out, normalized)
		}
	}
	return out, nil
}

func normalizeAllowedOrigins(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for i, entry := range entries {
		value := strings.TrimSpace(entry)
		if value == "" || hasControl(value) {
			return nil, fmt.Errorf("server.http.allowed_origins[%d]: must be a nonempty origin", i)
		}
		parsed, err := url.Parse(value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
			return nil, fmt.Errorf("server.http.allowed_origins[%d]: must be an absolute http(s) origin", i)
		}
		if parsed.Path != "" && parsed.Path != "/" {
			return nil, fmt.Errorf("server.http.allowed_origins[%d]: must not contain a path", i)
		}
		if parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("server.http.allowed_origins[%d]: must not contain a query or fragment", i)
		}
		if parsed.Port() != "" {
			if port, err := strconv.Atoi(parsed.Port()); err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("server.http.allowed_origins[%d]: malformed port", i)
			}
		}
		normalized := parsed.Scheme + "://" + parsed.Host
		if !seen[normalized] {
			seen[normalized] = true
			out = append(out, normalized)
		}
	}
	return out, nil
}

// normalizeClientIPPrefixes accepts literal addresses or CIDRs only. It never
// resolves names, never trusts proxy headers and deterministically masks host
// bits. IPv4-mapped IPv6 input is converted to IPv4 under IF-1's C1 rule.
func normalizeClientIPPrefixes(entries []string) ([]netip.Prefix, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(entries))
	seen := map[string]bool{}
	for i, entry := range entries {
		if entry == "" || entry != strings.TrimSpace(entry) || hasControl(entry) || strings.ContainsRune(entry, '%') {
			return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: must be a literal IP or CIDR without blanks or zones", i)
		}
		var prefix netip.Prefix
		if strings.ContainsRune(entry, '/') {
			parsed, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: invalid CIDR prefix", i)
			}
			addr := parsed.Addr()
			if addr.Zone() != "" {
				return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: IPv6 zones are not supported", i)
			}
			if addr.Is4In6() {
				if parsed.Bits() < 96 {
					return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: IPv4-mapped prefix shorter than /96 is not supported; use the equivalent IPv4 prefix", i)
				}
				prefix = netip.PrefixFrom(addr.Unmap(), parsed.Bits()-96)
			} else {
				prefix = parsed
			}
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: invalid literal IP", i)
			}
			if addr.Zone() != "" {
				return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: IPv6 zones are not supported", i)
			}
			if addr.Is4In6() {
				addr = addr.Unmap()
				prefix = netip.PrefixFrom(addr, 32)
			} else {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if !prefix.IsValid() || !prefix.Addr().IsValid() {
			return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: invalid prefix", i)
		}
		prefix = prefix.Masked()
		key := prefix.String()
		if seen[key] {
			return nil, fmt.Errorf("server.http.client_ip_allowlist[%d]: duplicate normalized prefix %s", i, key)
		}
		seen[key] = true
		out = append(out, prefix)
	}
	return out, nil
}

func buildOAuth(raw *rawOAuth, networkEnabled bool) (OAuthOptions, error) {
	if !raw.Enabled {
		if raw.Issuer != "" || raw.Audience != "" || len(raw.RequiredScopes) > 0 || raw.MetadataPath != "" || raw.JWKSURL != "" || len(raw.PrincipalMappings) > 0 {
			return OAuthOptions{}, errors.New("server.http.oauth: fields are set but OAuth is disabled; remove them or set enabled = true")
		}
		return OAuthOptions{}, nil
	}
	if !networkEnabled {
		return OAuthOptions{}, errors.New("server.http.oauth.enabled requires server.http.network_enabled = true")
	}
	if raw.Issuer == "" || raw.Audience == "" || raw.JWKSURL == "" {
		return OAuthOptions{}, errors.New("server.http.oauth requires issuer, audience and jwks_url")
	}
	if raw.Audience != strings.TrimSpace(raw.Audience) || hasControl(raw.Audience) {
		return OAuthOptions{}, errors.New("server.http.oauth.audience: must be nonempty and free of surrounding whitespace or control characters")
	}
	if err := validateSecureURL("server.http.oauth.issuer", raw.Issuer); err != nil {
		return OAuthOptions{}, err
	}
	if err := validateSecureURL("server.http.oauth.jwks_url", raw.JWKSURL); err != nil {
		return OAuthOptions{}, err
	}
	metadataPath := raw.MetadataPath
	if metadataPath == "" {
		metadataPath = defaultOAuthMetadataPath
	}
	if !strings.HasPrefix(metadataPath, "/") || strings.ContainsAny(metadataPath, "?#") || hasControl(metadataPath) {
		return OAuthOptions{}, errors.New("server.http.oauth.metadata_path: must be an absolute path without a query or fragment")
	}
	scopes := make([]string, 0, len(raw.RequiredScopes))
	seenScopes := map[string]bool{}
	for i, scope := range raw.RequiredScopes {
		if scope == "" || hasControl(scope) || strings.ContainsAny(scope, " \t") {
			return OAuthOptions{}, fmt.Errorf("server.http.oauth.required_scopes[%d]: must be a nonempty scope token", i)
		}
		if !seenScopes[scope] {
			seenScopes[scope] = true
			scopes = append(scopes, scope)
		}
	}
	mappings := make([]PrincipalMapping, 0, len(raw.PrincipalMappings))
	seenMappings := map[string]bool{}
	for i, mapping := range raw.PrincipalMappings {
		if err := validateSecureURL(fmt.Sprintf("server.http.oauth.principal_mappings[%d].issuer", i), mapping.Issuer); err != nil {
			return OAuthOptions{}, err
		}
		if mapping.Subject == "" || hasControl(mapping.Subject) {
			return OAuthOptions{}, fmt.Errorf("server.http.oauth.principal_mappings[%d].subject: must be nonempty", i)
		}
		if !validIdentifier(mapping.Principal) || mapping.Principal == string(localPrincipal) {
			return OAuthOptions{}, fmt.Errorf("server.http.oauth.principal_mappings[%d].principal: must be a non-reserved principal identifier", i)
		}
		issuer := strings.TrimSuffix(mapping.Issuer, "/")
		identity := issuer + "\x00" + mapping.Subject
		if seenMappings[identity] {
			return OAuthOptions{}, fmt.Errorf("server.http.oauth.principal_mappings[%d]: duplicate mapping for %s / %s", i, issuer, mapping.Subject)
		}
		seenMappings[identity] = true
		mappings = append(mappings, PrincipalMapping{
			Issuer:    issuer,
			Subject:   mapping.Subject,
			Principal: contract.PrincipalID(mapping.Principal),
		})
	}
	return OAuthOptions{
		Enabled:           true,
		Issuer:            strings.TrimSuffix(raw.Issuer, "/"),
		Audience:          raw.Audience,
		RequiredScopes:    scopes,
		MetadataPath:      metadataPath,
		JWKSURL:           raw.JWKSURL,
		PrincipalMappings: mappings,
	}, nil
}

func validateSecureURL(name, value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return fmt.Errorf("%s: must be an absolute http(s) URL without userinfo", name)
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return fmt.Errorf("%s: plaintext http is allowed only for loopback hosts", name)
	}
	return nil
}
