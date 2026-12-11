package access

import (
	"errors"
	"net/netip"
	"strings"
)

func canonicalHost(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || hasControl(raw) {
		return "", errors.New("host must be nonempty and free of whitespace or control characters")
	}
	if strings.ContainsAny(raw, "/\\@[]%?#*{}:") {
		if addr, err := netip.ParseAddr(raw); err == nil {
			if addr.Zone() != "" {
				return "", errors.New("IPv6 zones are not supported")
			}
			return addr.Unmap().String(), nil
		}
		return "", errors.New("host must be a DNS name or IP literal")
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", errors.New("IPv6 zones are not supported")
		}
		return addr.Unmap().String(), nil
	}
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	if name == "" || len(name) > 253 {
		return "", errors.New("host must be a valid DNS name or IP literal")
	}
	for _, label := range strings.Split(name, ".") {
		if !validLabel(label) {
			return "", errors.New("host must be a valid DNS name or IP literal")
		}
	}
	return name, nil
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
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

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func matchesAnyPattern(patterns []string, host string) bool {
	for _, pattern := range patterns {
		if matchPattern(pattern, host) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, host string) bool {
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == host
	}
	p := []rune(pattern)
	h := []rune(host)
	pi, hi := 0, 0
	star := -1
	mark := 0
	for hi < len(h) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == h[hi]) {
			pi++
			hi++
			continue
		}
		if pi < len(p) && p[pi] == '*' {
			star = pi
			mark = hi
			pi++
			continue
		}
		if star >= 0 {
			pi = star + 1
			mark++
			hi = mark
			continue
		}
		return false
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
