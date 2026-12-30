package ssh

import (
	"context"
	"crypto/subtle"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/4q4r/sallyport/internal/contract"
)

// transportFailure marks a retryable establishment error. Semantic faults and
// trust failures are returned as *contract.Fault and never retried.
type transportFailure struct{ err error }

func (e *transportFailure) Error() string {
	if e.err == nil {
		return "ssh transport failure"
	}
	return e.err.Error()
}

func (e *transportFailure) Unwrap() error { return e.err }

func transport(err error) error {
	if err == nil {
		return &transportFailure{err: nil}
	}
	return &transportFailure{err: err}
}

// vettedAddress selects the single address this attempt may dial. Unless the
// wildcard policy is active, every resolved answer must be permitted; a mixed
// answer fails closed so a forbidden record can never be silently skipped.
func vettedAddress(resolved []netip.Addr, allowed []netip.Addr, allowAny bool) (netip.Addr, error) {
	if !allowAny && len(allowed) == 0 {
		return netip.Addr{}, fault("not_found")
	}
	var chosen netip.Addr
	for _, candidate := range resolved {
		// A zone names a local interface, not an identity, and must never
		// reach the unspecified check or the returned dial target: "::%0"
		// carries 16 zero bytes like "::" but is not reported unspecified
		// until its zone is removed.
		candidate = candidate.WithZone("")
		if !candidate.IsValid() || candidate.IsUnspecified() {
			continue
		}
		candidate = candidate.Unmap()
		if candidate.IsUnspecified() {
			// Unmap turns an IPv4-mapped unspecified address such as
			// "::ffff:0.0.0.0" into 0.0.0.0; it is still unspecified and
			// must be skipped instead of becoming a dial target.
			continue
		}
		permitted := allowAny
		if !permitted {
			for _, allowedAddr := range allowed {
				allowedAddr = allowedAddr.WithZone("")
				if !allowedAddr.IsValid() {
					continue
				}
				if subtle.ConstantTimeCompare(candidate.AsSlice(), allowedAddr.Unmap().AsSlice()) == 1 {
					permitted = true
					break
				}
			}
		}
		if !permitted {
			return netip.Addr{}, fault("not_found")
		}
		if !chosen.IsValid() {
			chosen = candidate
		}
	}
	if !chosen.IsValid() {
		return netip.Addr{}, fault("not_found")
	}
	return chosen, nil
}

// attempt performs exactly one dial to the already-vetted address and then
// completes the SSH handshake. Host-key identity always uses the requested
// canonical host and port, never the dialed IP.
func (m *Manager) attempt(ctx context.Context, addr netip.Addr, target contract.Target, store *trustStore, auth []xssh.AuthMethod, connectTimeout time.Duration) (*xssh.Client, error) {
	port := target.Port
	if port == 0 {
		port = 22
	}
	conn, err := m.deps.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(int(port))))
	if err != nil {
		return nil, transport(err)
	}
	timeout := connectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	config := &xssh.ClientConfig{
		User: target.Username,
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, key xssh.PublicKey) error {
			return store.verify(key, target.Host, port)
		},
		Timeout: timeout,
	}
	clientConn, channels, requests, err := xssh.NewClientConn(conn, net.JoinHostPort(target.Host, strconv.Itoa(int(port))), config)
	if err != nil {
		_ = conn.Close()
		var f *contract.Fault
		if asFaultError(err, &f) {
			return nil, &contract.Fault{Code: f.Code, Field: f.Field, Reference: f.Reference}
		}
		return nil, transport(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return xssh.NewClient(clientConn, channels, requests), nil
}

func asFaultError(err error, target **contract.Fault) bool {
	for err != nil {
		if f, ok := err.(*contract.Fault); ok {
			*target = f
			return true
		}
		type unwrapper interface{ Unwrap() error }
		next, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = next.Unwrap()
	}
	return false
}

// establish resolves the destination once, vets every resolved answer before
// any secret is opened, acquires the explicitly authorized credential, then
// retries only dial/handshake against that one vetted address with capped
// exponential backoff and full jitter. A DNS answer that is mixed or not
// permitted never reaches the credential store or the dialer.
func (m *Manager) establish(ctx context.Context, target contract.Target, store *trustStore, source contract.CredentialSource, lim sshLimits) (*xssh.Client, SecretLease, io.Closer, error) {
	resolved, err := m.deps.Resolver.LookupNetIP(ctx, "ip", target.Host)
	if err != nil {
		return nil, nil, nil, err
	}
	addr, err := vettedAddress(resolved, target.AllowedResolvedIPs, target.AllowAnyResolvedIP)
	if err != nil {
		return nil, nil, nil, err
	}
	lease, err := m.acquireSecret(ctx, source)
	if err != nil {
		return nil, nil, nil, err
	}
	method, closer, err := authMethods(lease.Material())
	if err != nil {
		_ = lease.Close()
		return nil, nil, nil, err
	}
	retries := lim.retry.Retries
	initial := lim.retry.InitialDelay
	maxDelay := lim.retry.MaxDelay
	if initial <= 0 {
		initial = 250 * time.Millisecond
	}
	if maxDelay < initial {
		maxDelay = 4 * time.Second
	}
	var last error
	for attempt := uint32(0); attempt <= retries; attempt++ {
		if attempt > 0 {
			delay := initial
			for i := uint32(1); i < attempt; i++ {
				if delay >= maxDelay/2 {
					delay = maxDelay
					break
				}
				delay *= 2
			}
			if delay > maxDelay {
				delay = maxDelay
			}
			if m.deps.Jitter != nil {
				delay = m.deps.Jitter(delay)
			}
			timer := m.deps.Clock.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				if closer != nil {
					_ = closer.Close()
				}
				_ = lease.Close()
				return nil, nil, nil, contextFault(ctx)
			case <-timer.C():
			}
		}
		client, attemptErr := m.attempt(ctx, addr, target, store, method, lim.connectTimeout)
		if attemptErr == nil {
			return client, lease, closer, nil
		}
		var f *contract.Fault
		if asFaultError(attemptErr, &f) {
			if closer != nil {
				_ = closer.Close()
			}
			_ = lease.Close()
			return nil, nil, nil, &contract.Fault{Code: f.Code, Field: f.Field, Reference: f.Reference}
		}
		last = attemptErr
	}
	if closer != nil {
		_ = closer.Close()
	}
	_ = lease.Close()
	if last == nil {
		last = transport(nil)
	}
	return nil, nil, nil, last
}
