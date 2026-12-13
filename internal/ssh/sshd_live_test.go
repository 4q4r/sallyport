//go:build sshlive && unix

package ssh

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// localSSHD is a real unprivileged OpenSSH server and the product manager
// wired to it. It exists to prove stream and shell properties that the
// in-process fixture server cannot reproduce, because only a real PTY merges
// file descriptor 2 into the single channel stream.
type localSSHD struct {
	t       *testing.T
	home    string
	addr    string
	logPath string
	cmd     *exec.Cmd
	mgr     *Manager
	outs    *fakeOutputs
	owner   contract.Owner
	call    contract.Call
	conn    contract.ConnectionInfo
}

// findLocalSSHD resolves a usable sshd binary or skips the test loudly.
func findLocalSSHD(t *testing.T) string {
	t.Helper()
	if override := os.Getenv("SALLYPORT_TEST_SSHD"); override != "" {
		return override
	}
	for _, candidate := range []string{"/usr/sbin/sshd", "/usr/bin/sshd"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	if path, err := exec.LookPath("sshd"); err == nil {
		return path
	}
	t.Skipf("SKIP (loud): no local sshd binary found; install OpenSSH server or set SALLYPORT_TEST_SSHD to run the real-sshd PTY and history tests")
	return ""
}

// newLocalSSHD starts one unprivileged sshd on a loopback port with its own
// HOME. historyLines pre-populates that HOME's .bash_history; the operator's
// own HOME is never read or written by the harness.
func newLocalSSHD(t *testing.T, historyLines int) *localSSHD {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("SKIP (loud): the local sshd harness runs sshd as the current user and refuses to run as root")
	}
	sshdPath := findLocalSSHD(t)
	username := os.Getenv("USER")
	if username == "" {
		t.Skip("SKIP (loud): USER is empty, so the local sshd harness cannot choose an account")
	}

	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("creating the harness HOME: %v", err)
	}
	if historyLines > 0 {
		var history strings.Builder
		for line := 1; line <= historyLines; line++ {
			fmt.Fprintf(&history, "history-line-%05d\n", line)
		}
		if err := os.WriteFile(filepath.Join(home, ".bash_history"), []byte(history.String()), 0o600); err != nil {
			t.Fatalf("pre-populating .bash_history: %v", err)
		}
	}

	hostKeyBytes, err := os.ReadFile(fixtureKeyPath("host_ed25519"))
	if err != nil {
		t.Fatalf("reading the fixture host key: %v", err)
	}
	hostKeyPath := filepath.Join(base, "host_ed25519")
	if err := os.WriteFile(hostKeyPath, hostKeyBytes, 0o600); err != nil {
		t.Fatalf("writing the harness host key: %v", err)
	}
	hostSigner := loadFixtureSigner(t, "host_ed25519", nil)

	clientKeyBytes, err := os.ReadFile(fixtureKeyPath("client_ed25519"))
	if err != nil {
		t.Fatalf("reading the fixture client key: %v", err)
	}
	clientKeyPath := filepath.Join(base, "client_ed25519")
	if err := os.WriteFile(clientKeyPath, clientKeyBytes, 0o600); err != nil {
		t.Fatalf("writing the harness client key: %v", err)
	}
	clientSigner := loadFixtureSigner(t, "client_ed25519", nil)
	authorizedKeysPath := filepath.Join(base, "authorized_keys")
	if err := os.WriteFile(authorizedKeysPath, xssh.MarshalAuthorizedKey(clientSigner.PublicKey()), 0o600); err != nil {
		t.Fatalf("writing authorized_keys: %v", err)
	}

	port := reserveLoopbackPort(t)
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port))
	configPath := filepath.Join(base, "sshd_config")
	logPath := filepath.Join(base, "sshd.log")
	config := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
AuthorizedKeysFile %s
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
PermitUserEnvironment no
PrintMotd no
PrintLastLog no
UseDNS no
SetEnv HOME=%s
LogLevel ERROR
`, port, hostKeyPath, filepath.Join(base, "sshd.pid"), authorizedKeysPath, home)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatalf("writing the sshd config: %v", err)
	}

	cmd := exec.Command(sshdPath, "-D", "-f", configPath, "-E", logPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %s: %v", sshdPath, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			// Kill exactly the process this harness started; never by name.
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(logPath)
			t.Fatalf("local sshd never listened on %s: %v\nconfig:\n%s\nlog:\n%s", addr, dialErr, config, log)
		}
		time.Sleep(25 * time.Millisecond)
	}

	managerDir := filepath.Join(base, "manager")
	if err := os.MkdirAll(managerDir, 0o700); err != nil {
		t.Fatalf("creating the manager directory: %v", err)
	}
	knownHosts := filepath.Join(managerDir, "known_hosts")
	knownLine := hostKeyPattern("127.0.0.1", port) + " " +
		strings.TrimSpace(string(xssh.MarshalAuthorizedKey(hostSigner.PublicKey()))) + "\n"
	if err := os.WriteFile(knownHosts, []byte(knownLine), 0o600); err != nil {
		t.Fatalf("writing known_hosts: %v", err)
	}
	pendingTrust := filepath.Join(managerDir, "pending_trust")

	owner := contract.Owner{Principal: "local-sshd", ServerGeneration: "local-sshd-generation"}
	target := contract.Target{
		ID:                 "local-sshd",
		Ref:                "local-sshd",
		Protocol:           "ssh",
		Host:               "127.0.0.1",
		Port:               port,
		Username:           username,
		CredentialRef:      "local-sshd-key",
		AllowedResolvedIPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Trust: contract.TrustPolicy{
			KnownHostsFile:   knownHosts,
			PendingTrustFile: pendingTrust,
		},
	}
	source := contract.CredentialSource{Ref: "local-sshd-key", Kind: "ssh_key", KeyFile: clientKeyPath}
	events := &eventLog{}
	outs := &fakeOutputs{}
	ids := &seqID{}
	life, lifeCancel := context.WithCancel(context.Background())
	mgr, err := NewManager(life, Options{Limits: defaultFixtureLimits(), Generation: owner.ServerGeneration}, Dependencies{
		Authorizer:   &fakeAuthorizer{target: &target, source: &source, events: events},
		Credentials:  &fakeCredentials{material: contract.SecretMaterial{Kind: "ssh_key", PrivateKey: clientKeyBytes}, events: events},
		Outputs:      outs,
		Inputs:       newFakeInputs(events),
		Resolver:     &fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, events: events},
		Dialer:       &net.Dialer{Timeout: 10 * time.Second},
		Clock:        realClock{},
		NewID:        ids.New,
		Jitter:       func(time.Duration) time.Duration { return 0 },
		TrustTargets: []contract.Target{target},
	})
	if err != nil {
		lifeCancel()
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() {
		closeCtx, cancelClose := context.WithTimeout(context.Background(), 5*time.Second)
		_ = mgr.Close(closeCtx)
		cancelClose()
		lifeCancel()
	})

	h := &localSSHD{
		t:       t,
		home:    home,
		addr:    addr,
		logPath: logPath,
		cmd:     cmd,
		mgr:     mgr,
		outs:    outs,
		owner:   owner,
		call:    contract.Call{Owner: owner, BeforeEffect: allowGate},
	}
	connectCtx, cancelConnect := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelConnect()
	h.conn, err = mgr.Connect(connectCtx, h.call, contract.TargetSelection{TargetID: target.ID})
	if err != nil {
		t.Fatalf("connecting to the local sshd: %v\nsshd log:\n%s", err, readLog(logPath))
	}
	return h
}

// reserveLoopbackPort asks the kernel for one free loopback port. The small
// bind race with sshd is acceptable for a local test harness.
func reserveLoopbackPort(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving a loopback port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("releasing the reserved loopback port: %v", err)
	}
	return uint16(port)
}

func readLog(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("(reading %s: %v)", path, err)
	}
	return string(data)
}

// execute runs one command through the product and waits for its terminal
// state, returning the job and the writer that captured its streams.
func (h *localSSHD) execute(command string, options toolargs.ExecuteOptions) (contract.JobInfo, *fakeOutputWriter) {
	h.t.Helper()
	value := command
	info, err := h.mgr.Execute(context.Background(), h.call, toolargs.SSHExecute{
		ConnectionID: h.conn.ID,
		Command:      &value,
		Options:      options,
	})
	if err != nil {
		h.t.Fatalf("Execute(%q): %v", command, err)
	}
	return h.waitJob(info.ID), h.outs.lastWriter()
}

// waitJob polls one job until it reaches a terminal state.
func (h *localSSHD) waitJob(id contract.JobID) contract.JobInfo {
	h.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		info, err := h.mgr.JobStatus(context.Background(), h.owner, id)
		if err != nil {
			h.t.Fatalf("JobStatus(%s): %v", id, err)
		}
		if terminalState(info.State) {
			return info
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("job %s never reached a terminal state: %s\nsshd log:\n%s", id, info.State, readLog(h.logPath))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestLocalSSHDPTYJobCompletesWithExitCodeAndRetainsShell proves that a job
// over a real PTY ends completed with its real exit status and keeps the
// shell: the PTY channel carries both completion prints on one merged stream,
// so requiring an unobservable stderr marker must not turn a finished job into
// an interrupted one.
func TestLocalSSHDPTYJobCompletesWithExitCodeAndRetainsShell(t *testing.T) {
	h := newLocalSSHD(t, 0)
	pty := toolargs.ExecuteOptions{EnablePTY: true, PTYCols: 100, PTYRows: 40}

	done, _ := h.execute("cd /var/tmp", pty)
	if done.State != "completed" {
		t.Fatalf("PTY cd state = %q fault=%+v, want completed", done.State, done.Fault)
	}
	if done.ExitCode == nil || *done.ExitCode != 0 {
		t.Fatalf("PTY cd exit code = %v, want 0", done.ExitCode)
	}

	done, writer := h.execute("pwd", pty)
	if done.State != "completed" {
		t.Fatalf("PTY pwd state = %q fault=%+v, want completed", done.State, done.Fault)
	}
	// An interactive PTY also carries prompt, bracketed-paste and shell
	// integration bytes around the command output; the product must never
	// filter them, so the assertion looks for the pwd output line itself.
	stdout := strings.ReplaceAll(string(writer.block(0)), "\r\n", "\n")
	if !strings.Contains(stdout, "/var/tmp\n") {
		t.Fatalf("PTY shell lost its working directory: pwd stream = %q, want a /var/tmp line", stdout)
	}
	if got := writer.block(1); len(got) != 0 {
		t.Fatalf("PTY stderr block = %q, want empty because the PTY merges both streams", got)
	}

	done, _ = h.execute("(exit 7)", pty)
	if done.State != "failed" {
		t.Fatalf("PTY nonzero job state = %q fault=%+v, want failed", done.State, done.Fault)
	}
	if done.ExitCode == nil || *done.ExitCode != 7 {
		t.Fatalf("PTY nonzero exit code = %v, want 7", done.ExitCode)
	}
}

// TestLocalSSHDHistoryFileIsNeverOpened proves that starting the persistent
// shell cannot rewrite the operator's history file: bash applies its history
// limits while reading that file at startup, before any input line runs, so
// the protection must be in the exec environment.
func TestLocalSSHDHistoryFileIsNeverOpened(t *testing.T) {
	h := newLocalSSHD(t, 4000)
	path := filepath.Join(h.home, ".bash_history")
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the pre-populated history: %v", err)
	}
	if len(beforeBytes) == 0 {
		t.Fatal("the pre-populated history is empty")
	}
	beforeInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("statting the pre-populated history: %v", err)
	}
	beforeInode := beforeInfo.Sys().(*syscall.Stat_t).Ino

	pty := toolargs.ExecuteOptions{EnablePTY: true, PTYCols: 100, PTYRows: 40}
	done, _ := h.execute("printf ok", pty)

	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-reading the history after shell startup: %v", err)
	}
	afterInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("statting the history after shell startup: %v", err)
	}
	afterInode := afterInfo.Sys().(*syscall.Stat_t).Ino
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("shell startup rewrote the operator history file: %d bytes before, %d bytes after", len(beforeBytes), len(afterBytes))
	}
	if beforeInode != afterInode {
		t.Fatalf("shell startup replaced the operator history file: inode %d before, %d after", beforeInode, afterInode)
	}
	if done.State != "completed" {
		t.Fatalf("history probe job state = %q fault=%+v, want completed", done.State, done.Fault)
	}
}
