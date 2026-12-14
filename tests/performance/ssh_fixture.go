//go:build performance

package performance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	xssh "golang.org/x/crypto/ssh"
)

// fixtureSSH is an isolated loopback SSH server used as the performance
// target. It performs a real x/crypto handshake, authenticates exactly one
// generated client key and, for every "exec" request, runs the requested
// command through /bin/sh with the session channel wired to the process's
// stdin/stdout/stderr. Nothing is emulated: the persistent shell, the marker
// protocol, pipes and process scheduling are real. The fixture therefore
// measures this host executing the command locally; it is not a measurement of
// a remote network path, which is stated in the report.
type fixtureSSH struct {
	ln     net.Listener
	addr   string
	cfg    *xssh.ServerConfig
	dir    string
	closed bool
	mu     sync.Mutex
	conns  []*xssh.ServerConn
	wg     sync.WaitGroup

	sessions atomic.Int64
	execs    atomic.Int64
	bytesOut atomic.Int64
}

// fixtureUser is the only account the fixture server accepts.
const fixtureUser = "fixture"

// startFixtureSSHWithSigner is startFixtureSSH with the host signer supplied
// directly, which is what x/crypto requires to add a host key.
func startFixtureSSHWithSigner(tb testing.TB, dir string, hostKey xssh.Signer, clientKey xssh.PublicKey) *fixtureSSH {
	tb.Helper()
	cfg := &xssh.ServerConfig{
		PublicKeyCallback: func(meta xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			if meta.User() != fixtureUser || !bytes.Equal(key.Marshal(), clientKey.Marshal()) {
				return nil, errors.New("performance fixture: authentication denied")
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("performance fixture: listening on loopback: %v", err)
	}
	f := &fixtureSSH{ln: ln, cfg: cfg, dir: dir, addr: ln.Addr().String()}
	go f.serve(ln)
	tb.Cleanup(f.Close)
	return f
}

func (f *fixtureSSH) port() int {
	return f.ln.Addr().(*net.TCPAddr).Port
}

func (f *fixtureSSH) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.handle(conn)
		}()
	}
}

func (f *fixtureSSH) handle(conn net.Conn) {
	serverConn, channels, requests, err := xssh.NewServerConn(conn, f.cfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	f.mu.Lock()
	f.conns = append(f.conns, serverConn)
	f.mu.Unlock()
	go xssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			_ = incoming.Reject(xssh.UnknownChannelType, "unsupported channel")
			continue
		}
		channel, requestStream, err := incoming.Accept()
		if err != nil {
			continue
		}
		f.sessions.Add(1)
		go f.session(channel, requestStream)
	}
}

// session serves one SSH session. The first "exec" or "shell" request starts a
// real child process; the channel is closed when the process exits.
func (f *fixtureSSH) session(channel xssh.Channel, requests <-chan *xssh.Request) {
	defer func() { _ = channel.Close() }()
	env := []string{
		"SHELL=/bin/sh",
		"HOME=" + f.dir,
		"TMPDIR=" + f.dir,
		"PATH=" + os.Getenv("PATH"),
	}
	for request := range requests {
		switch request.Type {
		case "env":
			var payload struct{ Name, Value string }
			if err := xssh.Unmarshal(request.Payload, &payload); err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			env = append(env, payload.Name+"="+payload.Value)
			_ = request.Reply(true, nil)
		case "pty-req", "window-change":
			// The fixture accepts a PTY request so the client's PTY code path
			// runs, but the process still gets plain pipes. Flows that use the
			// PTY write only to stdout, which is byte-identical on this path.
			_ = request.Reply(true, nil)
		case "exec":
			var payload struct{ Command string }
			if err := xssh.Unmarshal(request.Payload, &payload); err != nil || payload.Command == "" {
				_ = request.Reply(false, nil)
				continue
			}
			_ = request.Reply(true, nil)
			f.execs.Add(1)
			f.runCommand(channel, env, payload.Command)
			return
		case "shell":
			_ = request.Reply(true, nil)
			f.runCommand(channel, env, "/bin/sh")
			return
		default:
			_ = request.Reply(false, nil)
		}
	}
}

func (f *fixtureSSH) runCommand(channel xssh.Channel, env []string, command string) {
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Env = env
	cmd.Dir = f.dir
	cmd.Stdin = channel
	cmd.Stdout = countingWriter{writer: channel, counter: &f.bytesOut}
	cmd.Stderr = countingWriter{writer: channel.Stderr(), counter: &f.bytesOut}
	err := cmd.Run()
	status := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		status = exitErr.ExitCode()
	} else if err != nil {
		status = 255
	}
	_, _ = channel.SendRequest("exit-status", false, xssh.Marshal(struct{ Status uint32 }{uint32(status)}))
}

// countingWriter records stream bytes without changing write behaviour.
type countingWriter struct {
	writer  io.Writer
	counter *atomic.Int64
}

func (w countingWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if n > 0 {
		w.counter.Add(int64(n))
	}
	return n, err
}

// Close stops the listener and every accepted connection. It is idempotent
// and safe to call from a cleanup after an explicit Restart cycle.
func (f *fixtureSSH) Close() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	ln := f.ln
	conns := append([]*xssh.ServerConn(nil), f.conns...)
	f.mu.Unlock()
	_ = ln.Close()
	for _, conn := range conns {
		_ = conn.Close()
	}
	f.wg.Wait()
}

// Restart stops nothing by itself: the caller closes the endpoint first. It
// then binds the same loopback address again, which is the endpoint-restart
// control the profiling plan asks for: the client's existing connection dies
// and a fresh one is established against the same port.
func (f *fixtureSSH) Restart(tb testing.TB) {
	tb.Helper()
	f.mu.Lock()
	if !f.closed {
		f.mu.Unlock()
		tb.Fatalf("performance fixture: Restart requires a closed endpoint first")
	}
	addr := f.addr
	f.mu.Unlock()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		tb.Fatalf("performance fixture: restarting the endpoint on %s: %v", addr, err)
	}
	f.mu.Lock()
	f.ln = ln
	f.closed = false
	f.mu.Unlock()
	go f.serve(ln)
}

// newSigner derives one ephemeral ed25519 signer.
func newSigner(tb testing.TB) xssh.Signer {
	tb.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("performance fixture: generating a key: %v", err)
	}
	signer, err := xssh.NewSignerFromKey(private)
	if err != nil {
		tb.Fatalf("performance fixture: building a signer: %v", err)
	}
	return signer
}

// writePrivateKeyFile marshals the raw ed25519 key; signers built from an
// ed25519.PrivateKey hand it back through xssh.MarshalPrivateKey.
func writePrivateKeyFile(tb testing.TB, path string, private ed25519.PrivateKey) {
	tb.Helper()
	block, err := xssh.MarshalPrivateKey(private, "sallyport W13 performance client")
	if err != nil {
		tb.Fatalf("performance fixture: marshalling the client key: %v", err)
	}
	raw := pem.EncodeToMemory(block)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		tb.Fatalf("performance fixture: writing the client key: %v", err)
	}
}

// knownHostsLine renders the OpenSSH known_hosts entry for the fixture port.
func knownHostsLine(port int, key xssh.PublicKey) string {
	return fmt.Sprintf("[127.0.0.1]:%d %s %s\n", port, key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()))
}

// sha256Hex is the digest form the staged-upload tools accept.
func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// mustReadFile reads a file the harness created and fails the run otherwise.
func mustReadFile(tb testing.TB, path string) []byte {
	tb.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("performance fixture: reading %s: %v", path, err)
	}
	return raw
}

// ensureDir creates one private directory below the fixture root.
func ensureDir(tb testing.TB, path string) string {
	tb.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		tb.Fatalf("performance fixture: creating %s: %v", path, err)
	}
	return path
}

// filepathAbs is a tiny wrapper that keeps call sites readable.
func filepathAbs(tb testing.TB, path string) string {
	tb.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		tb.Fatalf("performance fixture: resolving %s: %v", path, err)
	}
	return abs
}
