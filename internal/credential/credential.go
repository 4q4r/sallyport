// Package credential acquires one explicitly selected credential source with
// private-source validation and bounded, redacted lease material.
package credential

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/4q4r/sallyport/internal/contract"
)

// MaxSourceBytes is the initial finite ceiling for one credential source.
const MaxSourceBytes int64 = 1 << 20

var (
	errInvalidOptions = errors.New("invalid credential store options")
	errInvalidKind    = errors.New("unsupported or incomplete credential kind")
	errInvalidSource  = errors.New("credential source does not satisfy private file policy")
	errSourceTooLarge = errors.New("credential source exceeds the configured size ceiling")
	errStoreClosed    = errors.New("credential store is closed")
	errAgentEndpoint  = errors.New("invalid native agent endpoint")
	errIdentity       = errors.New("credential source identity changed")
)

type credentialError struct {
	op  string
	err error
}

func (e *credentialError) Error() string {
	return "credential: " + e.op + ": " + errorText(e.err)
}

func (e *credentialError) Unwrap() error { return e.err }

func fail(op string, err error) error {
	if err == nil {
		err = errors.New("operation failed")
	}
	return &credentialError{op: op, err: err}
}

func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fail(op, err)
}

func errorText(err error) string {
	for err != nil {
		switch e := err.(type) {
		case *os.PathError:
			err = e.Err
		case *os.LinkError:
			err = e.Err
		case *os.SyscallError:
			err = e.Err
		default:
			return err.Error()
		}
	}
	return "unknown error"
}

// Options bounds credential material read from one source.
type Options struct {
	MaxSourceBytes int64
}

// Store owns no credential material between leases; it only enforces the
// configured source-size policy.
type Store struct {
	maxSourceBytes int64
	mu             sync.Mutex
	closed         bool
}

// NewStore validates the initial 1 MiB source ceiling.
func NewStore(opts Options) (*Store, error) {
	if opts.MaxSourceBytes < 0 || opts.MaxSourceBytes > MaxSourceBytes {
		return nil, fail("new_store", errInvalidOptions)
	}
	limit := opts.MaxSourceBytes
	if limit == 0 {
		limit = MaxSourceBytes
	}
	return &Store{maxSourceBytes: limit}, nil
}

// Close marks the store closed; outstanding leases remain owned by callers.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

// Acquire reads exactly one explicit credential source. There is no discovery
// or alternate-source fallback on any failure.
func (s *Store) Acquire(ctx context.Context, source contract.CredentialSource) (*Lease, error) {
	if s == nil {
		return nil, fail("acquire", errStoreClosed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fail("acquire", err)
	}
	s.mu.Lock()
	closed := s.closed
	limit := s.maxSourceBytes
	s.mu.Unlock()
	if closed {
		return nil, fail("acquire", errStoreClosed)
	}

	switch source.Kind {
	case "ssh_password", "rdp_password":
		if source.PasswordFile == "" || source.KeyFile != "" || source.PassphraseFile != "" || source.AgentEndpoint != "" {
			return nil, fail("acquire", errInvalidKind)
		}
		password, err := readSourceFile(ctx, source.PasswordFile, limit)
		if err != nil {
			return nil, err
		}
		return &Lease{material: contract.SecretMaterial{Kind: source.Kind, Password: password}}, nil
	case "ssh_key":
		if source.KeyFile == "" || source.PasswordFile != "" || source.AgentEndpoint != "" {
			return nil, fail("acquire", errInvalidKind)
		}
		privateKey, err := readSourceFile(ctx, source.KeyFile, limit)
		if err != nil {
			return nil, err
		}
		var passphrase []byte
		if source.PassphraseFile != "" {
			passphrase, err = readSourceFile(ctx, source.PassphraseFile, limit)
			if err != nil {
				zero(privateKey)
				return nil, err
			}
		}
		return &Lease{material: contract.SecretMaterial{
			Kind:       source.Kind,
			PrivateKey: privateKey,
			Passphrase: passphrase,
		}}, nil
	case "ssh_agent":
		if source.AgentEndpoint == "" || source.PasswordFile != "" || source.KeyFile != "" || source.PassphraseFile != "" {
			return nil, fail("acquire", errInvalidKind)
		}
		if err := validateAgentEndpoint(source.AgentEndpoint); err != nil {
			return nil, err
		}
		return &Lease{material: contract.SecretMaterial{Kind: source.Kind, AgentEndpoint: source.AgentEndpoint}}, nil
	default:
		return nil, fail("acquire", errInvalidKind)
	}
}

func readSourceFile(ctx context.Context, path string, limit int64) (data []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, fail("read_source", err)
	}
	if path == "" || strings.ContainsRune(path, 0) || !filepath.IsAbs(path) {
		return nil, fail("read_source", errInvalidSource)
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, wrap("read_source", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fail("read_source", errInvalidSource)
	}
	if info.Size() > limit {
		return nil, fail("read_source", errSourceTooLarge)
	}
	if err := checkPrivateSource(path, info); err != nil {
		return nil, err
	}
	file, err := openPrivateSource(path)
	if err != nil {
		return nil, wrap("read_source", err)
	}
	defer func() {
		data, err = closeReadSource(file.Close, data, err)
	}()

	opened, err := file.Stat()
	if err != nil {
		return nil, wrap("read_source", err)
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fail("read_source", errIdentity)
	}
	if opened.Size() > limit {
		return nil, fail("read_source", errSourceTooLarge)
	}
	if err := checkPrivateSourceHandle(file); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fail("read_source", err)
	}
	data, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		zero(data)
		return nil, wrap("read_source", err)
	}
	if int64(len(data)) > limit {
		zero(data)
		return nil, fail("read_source", errSourceTooLarge)
	}
	return data, nil
}

// closeReadSource finishes one credential read. A close failure is surfaced
// only when no earlier error exists, and the read data is zeroed either way.
func closeReadSource(closeFile func() error, data []byte, err error) ([]byte, error) {
	if closeErr := closeFile(); closeErr != nil {
		zero(data)
		data = nil
		if err == nil {
			err = wrap("read_source", closeErr)
		}
	}
	return data, err
}

// Lease holds one source's material until Close.
type Lease struct {
	material contract.SecretMaterial
	mu       sync.Mutex
	closed   bool
}

// Material returns the lease-owned material; it is only valid until Close.
func (l *Lease) Material() contract.SecretMaterial {
	if l == nil {
		return contract.SecretMaterial{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return contract.SecretMaterial{}
	}
	return l.material
}

// Close zeroes the leased material and is idempotent.
func (l *Lease) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	zero(l.material.Password)
	zero(l.material.PrivateKey)
	zero(l.material.Passphrase)
	l.material = contract.SecretMaterial{}
	l.closed = true
	return nil
}

func zero(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
