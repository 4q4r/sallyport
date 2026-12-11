package ssh

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	xssh "golang.org/x/crypto/ssh"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	// maxTrustFileBytes bounds every operator trust file this package reads.
	maxTrustFileBytes = 4 << 20
	// maxPendingEntries bounds one pending-trust file.
	maxPendingEntries = 256
)

// trustStore is one resolved operator trust pair for a destination.
type trustStore struct {
	knownHosts string
	pending    string

	// mu serializes verification and approval for this operator trust pair so
	// concurrent handshakes cannot interleave pending-file updates.
	mu sync.Mutex
}

func newTrustStore(target contract.Target) (*trustStore, error) {
	known := strings.TrimSpace(target.Trust.KnownHostsFile)
	if known == "" {
		// Without an operator known-hosts destination the key can neither be
		// verified nor approved, so the connection must fail closed.
		return nil, fault("trust_required")
	}
	return &trustStore{knownHosts: known, pending: strings.TrimSpace(target.Trust.PendingTrustFile)}, nil
}

// pendingEntry is one persisted first-seen host key awaiting local approval.
type pendingEntry struct {
	ID          string `json:"id"`
	Host        string `json:"host"`
	Port        uint16 `json:"port"`
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
	Key         string `json:"key"`
	KnownHosts  string `json:"known_hosts"`
}

func (p pendingEntry) public() PendingTrust {
	return PendingTrust{ID: p.ID, Host: p.Host, Port: p.Port, Algorithm: p.Algorithm, Fingerprint: p.Fingerprint}
}

func (p pendingEntry) keyBytes() ([]byte, error) {
	return base64.StdEncoding.DecodeString(p.Key)
}

// verify checks a presented host key against the operator known_hosts file.
// A matching revoked entry or a different key of the same algorithm fails
// closed; a first-seen key is persisted as a pending entry and fails closed
// until a local operator approves it. The callback runs during key exchange,
// before user authentication, so a rejected key never receives credentials.
func (t *trustStore) verify(key xssh.PublicKey, host string, port uint16) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	hostKey := canonicalHostKey(host, port)
	entries, err := readKnownHosts(t.knownHosts)
	if err != nil {
		return fault("invalid_argument")
	}
	matched := false
	algorithmSeen := false
	presented := key.Marshal()
	for _, entry := range entries {
		if !knownHostMatches(entry.pattern, hostKey) {
			continue
		}
		if entry.revoked {
			return fault("host_key_changed")
		}
		matched = true
		if entry.keyType != key.Type() {
			continue
		}
		algorithmSeen = true
		if equalBytes(entry.keyBytes, presented) {
			return nil
		}
	}
	if matched && algorithmSeen {
		// The host is known for this algorithm but presents different bytes.
		return fault("host_key_changed")
	}
	if t.pending == "" {
		return fault("trust_required")
	}
	entry := pendingEntry{
		ID:          pendingID(hostKey, key.Type(), fingerprint(key), t.knownHosts),
		Host:        host,
		Port:        port,
		Algorithm:   key.Type(),
		Fingerprint: fingerprint(key),
		Key:         base64.StdEncoding.EncodeToString(presented),
		KnownHosts:  t.knownHosts,
	}
	if err := appendPending(t.pending, entry); err != nil {
		return asFault(err, "request_too_large")
	}
	return faultReference("trust_required", entry.ID)
}

// approve persists one operator-approved pending fingerprint and removes the
// pending record. It appends the exact approved key and never replaces a
// different known key for the same host.
func (t *trustStore) approve(pendingIDValue, approvedFingerprint string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries, err := readPending(t.pending)
	if err != nil {
		return fault("invalid_argument")
	}
	var found *pendingEntry
	for i := range entries {
		if entries[i].ID == pendingIDValue {
			found = &entries[i]
			break
		}
	}
	if found == nil {
		return fault("not_found")
	}
	if found.Fingerprint != approvedFingerprint {
		return fault("invalid_argument")
	}
	keyBytes, err := found.keyBytes()
	if err != nil || len(keyBytes) == 0 {
		return fault("integrity_failed")
	}
	known, err := readKnownHosts(found.KnownHosts)
	if err != nil {
		return fault("invalid_argument")
	}
	hostKey := canonicalHostKey(found.Host, found.Port)
	for _, entry := range known {
		if !knownHostMatches(entry.pattern, hostKey) {
			continue
		}
		if entry.revoked {
			return fault("host_key_changed")
		}
		if entry.keyType != found.Algorithm {
			continue
		}
		if equalBytes(entry.keyBytes, keyBytes) {
			// The key is already trusted; only the stale pending row remains.
			return removePending(t.pending, pendingIDValue)
		}
		return fault("host_key_changed")
	}
	line := hostKeyPattern(found.Host, found.Port) + " " + found.Algorithm + " " + base64.StdEncoding.EncodeToString(keyBytes) + "\n"
	if err := appendFileAtomic(found.KnownHosts, []byte(line), 0o644); err != nil {
		return asFault(err, "cleanup_failed")
	}
	return removePending(t.pending, pendingIDValue)
}

// knownHostEntry is one parsed known_hosts line.
type knownHostEntry struct {
	pattern  string
	marker   string
	keyType  string
	keyBytes []byte
	revoked  bool
}

func readKnownHosts(path string) ([]knownHostEntry, error) {
	data, err := readBoundedFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	out := make([]knownHostEntry, 0, len(lines))
	for _, line := range lines {
		entry, ok := parseKnownHostsLine(line)
		if ok {
			out = append(out, entry)
		}
	}
	return out, nil
}

func parseKnownHostsLine(line string) (knownHostEntry, bool) {
	line = strings.TrimRight(line, "\r")
	if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
		return knownHostEntry{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return knownHostEntry{}, false
	}
	var entry knownHostEntry
	if strings.HasPrefix(fields[0], "@") {
		entry.marker = fields[0]
		if len(fields) < 4 {
			return knownHostEntry{}, false
		}
		fields = fields[1:]
	}
	entry.pattern = fields[0]
	entry.keyType = fields[1]
	entry.revoked = entry.marker == "@revoked"
	raw, err := base64.StdEncoding.DecodeString(fields[2])
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(fields[2])
		if err != nil {
			return knownHostEntry{}, false
		}
	}
	entry.keyBytes = raw
	return entry, true
}

// knownHostMatches supports comma-separated positive patterns, negation with
// '!', '*'/'?' wildcards and OpenSSH hashed host entries (|1|salt|hash, the
// HMAC-SHA1 form OpenSSH HashKnownHosts writes).
func knownHostMatches(pattern, host string) bool {
	matched := false
	for _, candidate := range strings.Split(pattern, ",") {
		if candidate == "" {
			continue
		}
		negated := strings.HasPrefix(candidate, "!")
		if negated {
			candidate = candidate[1:]
		}
		ok := false
		if strings.HasPrefix(candidate, "|1|") {
			parts := strings.Split(candidate, "|")
			if len(parts) == 4 {
				salt, saltErr := base64.StdEncoding.DecodeString(parts[2])
				want, wantErr := base64.StdEncoding.DecodeString(parts[3])
				if saltErr == nil && wantErr == nil {
					mac := hmac.New(sha1.New, salt)
					mac.Write([]byte(host))
					ok = hmac.Equal(mac.Sum(nil), want)
				}
			}
		} else {
			ok = wildcardMatch(candidate, host)
		}
		if ok && negated {
			return false
		}
		if ok {
			matched = true
		}
	}
	return matched
}

// wildcardMatch matches a known_hosts host pattern with '*' and '?' only.
// Matching is ASCII case-insensitive because host names are case-insensitive.
func wildcardMatch(pattern, value string) bool {
	p := []rune(strings.ToLower(pattern))
	v := []rune(strings.ToLower(value))
	pi, vi := 0, 0
	star, mark := -1, 0
	for vi < len(v) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			pi++
			vi++
		case pi < len(p) && p[pi] == '*':
			star = pi
			mark = vi
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			vi = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func canonicalHostKey(host string, port uint16) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if port == 22 || port == 0 {
		return host
	}
	return fmt.Sprintf("[%s]:%d", host, port)
}

func hostKeyPattern(host string, port uint16) string {
	if port == 22 || port == 0 {
		return host
	}
	return fmt.Sprintf("[%s]:%d", host, port)
}

func fingerprint(key xssh.PublicKey) string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sha256Sum(key.Marshal()))
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func pendingID(hostKey, algorithm, fingerprintValue, knownHosts string) string {
	h := sha256.New()
	for _, part := range []string{hostKey, algorithm, fingerprintValue, knownHosts} {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(part)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(part))
	}
	return fmt.Sprintf("%x", h.Sum(nil)[:16])
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func readPending(path string) ([]pendingEntry, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readBoundedFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []pendingEntry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry pendingEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if !opaque(entry.ID) || entry.Host == "" || entry.Port == 0 || entry.Algorithm == "" || entry.Fingerprint == "" || entry.Key == "" {
			continue
		}
		out = append(out, entry)
		if len(out) >= maxPendingEntries {
			break
		}
	}
	return out, nil
}

func appendPending(path string, entry pendingEntry) error {
	entries, err := readPending(path)
	if err != nil {
		return err
	}
	for _, existing := range entries {
		if existing.ID == entry.ID {
			return nil
		}
	}
	if len(entries) >= maxPendingEntries {
		return fault("request_too_large")
	}
	if err := validatePendingField(entry.Host); err != nil {
		return err
	}
	if err := validatePendingField(entry.Algorithm); err != nil {
		return err
	}
	if err := validatePendingField(entry.Fingerprint); err != nil {
		return err
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return fault("invalid_argument")
	}
	return appendFileAtomic(path, append(encoded, '\n'), 0o600)
}

func validatePendingField(value string) error {
	if value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return fault("invalid_argument")
	}
	return nil
}

func removePending(path, id string) error {
	entries, err := readPending(path)
	if err != nil {
		return err
	}
	var buf strings.Builder
	removed := false
	for _, entry := range entries {
		if entry.ID == id {
			removed = true
			continue
		}
		encoded, marshalErr := json.Marshal(entry)
		if marshalErr != nil {
			return fault("integrity_failed")
		}
		buf.Write(encoded)
		buf.WriteByte('\n')
	}
	if !removed {
		return fault("not_found")
	}
	return writeFileAtomic(path, []byte(buf.String()), 0o600)
}

func readBoundedFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fault("invalid_argument")
	}
	if info.Size() > maxTrustFileBytes {
		return nil, fault("request_too_large")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTrustFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxTrustFileBytes {
		return nil, fault("request_too_large")
	}
	return data, nil
}

// appendFileAtomic appends in the destination directory and renames into
// place, so a crash never leaves a partially written trust file.
func appendFileAtomic(path string, data []byte, mode os.FileMode) error {
	existing, err := readBoundedFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if int64(len(existing))+int64(len(data)) > maxTrustFileBytes {
		return fault("request_too_large")
	}
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		existing = append(existing, '\n')
	}
	return writeFileAtomic(path, append(existing, data...), mode)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".sallyport-trust-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(name)
	}
	if err := temp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}
