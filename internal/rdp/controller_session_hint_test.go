package rdp

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/grdp/core"
)

// testCertificatePin is a syntactically valid 64-hex fingerprint; no network or
// certificate is involved.
const testCertificatePin = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

func TestUntrustedCertificateHintNamesTheAcceptedPinKey(t *testing.T) {
	const wantKey = "targets.win.trust.certificate_sha256"
	if got := certificatePinKeyFor("win"); got != wantKey {
		t.Fatalf("certificatePinKeyFor(%q) = %q, want %q", "win", got, wantKey)
	}
	hint := untrustedCertificateHint("win", testCertificatePin)
	if !strings.Contains(hint, wantKey) {
		t.Fatalf("hint %q does not name the concrete key %q", hint, wantKey)
	}
	if !strings.Contains(hint, testCertificatePin) {
		t.Fatalf("hint %q does not carry the presented certificate SHA-256", hint)
	}
	for _, removed := range []string{"tls_cert_sha256", "tls_skip_verify", "--tls-cert-sha256", "[target]"} {
		if strings.Contains(hint, removed) {
			t.Fatalf("hint %q still names the removed form %q", hint, removed)
		}
	}
}

func TestUntrustedCertificateHintKeyIsAcceptedByTheLoader(t *testing.T) {
	key := certificatePinKeyFor("win")
	if key != "targets.win.trust.certificate_sha256" {
		t.Fatalf("certificatePinKeyFor(%q) = %q", "win", key)
	}
	body := "targets.win.protocol = \"rdp\"\n" +
		"targets.win.mode = \"remote\"\n" +
		"targets.win.host = \"192.0.2.20\"\n" +
		"targets.win.username = \"administrator\"\n" +
		"targets.win.credential_ref = \"win-password\"\n" +
		key + ` = "` + testCertificatePin + `"` + "\n" +
		"credentials.win-password.kind = \"rdp_password\"\n" +
		"credentials.win-password.password_file = \"secrets/win.pass\"\n"
	path := filepath.Join(t.TempDir(), "sallyport.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load rejected the key %q named by the hint: %v", key, err)
	}
	var pin string
	for _, target := range snap.Policy().Targets {
		if target.ID == "win" {
			pin = target.Trust.CertificateSHA256
		}
	}
	if pin != testCertificatePin {
		t.Fatalf("loaded pin = %q, want %q", pin, testCertificatePin)
	}
}

func TestLegacyCertificateKeyStillNamesTheAcceptedPinKey(t *testing.T) {
	placeholder := certificatePinKeyFor("<id>")
	body := "[target]\ntls_cert_sha256 = \"" + testCertificatePin + "\"\n"
	path := filepath.Join(t.TempDir(), "sallyport.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err == nil {
		t.Fatal("config.Load accepted the removed [target].tls_cert_sha256 key")
	} else if !strings.Contains(err.Error(), placeholder) {
		t.Fatalf("legacy rejection %q does not name the accepted key %q", err, placeholder)
	}
}

// captureStderr runs fn while os.Stderr is redirected to a pipe and returns
// what was written.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestUntrustedCertificateRefusalLogsConcretePinKeyToStderr(t *testing.T) {
	sum, err := core.ParseCertificateSHA256(testCertificatePin)
	if err != nil {
		t.Fatal(err)
	}
	const wantKey = "targets.win.trust.certificate_sha256"
	sess := &rdpSession{
		host:     "192.0.2.20:3389",
		user:     "administrator",
		pass:     "never-log-this-password",
		targetID: "win",
	}
	untrusted := &core.UntrustedCertificateError{
		ServerName: "192.0.2.20:3389",
		SHA256:     sum,
		Err:        errors.New("it does not match the expected certificate"),
	}
	stderr := captureStderr(t, func() {
		err = sess.connectFailure(untrusted, 0)
	})
	if err == nil {
		t.Fatal("connectFailure returned a nil error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "RDP connection to 192.0.2.20:3389 as administrator failed") {
		t.Fatalf("refusal %q lost the connection summary", msg)
	}
	if !strings.Contains(msg, wantKey) {
		t.Fatalf("refusal %q does not name the concrete key %q", msg, wantKey)
	}
	if !strings.Contains(msg, testCertificatePin) {
		t.Fatalf("refusal %q does not carry the presented certificate SHA-256", msg)
	}
	for _, removed := range []string{"tls_cert_sha256", "tls_skip_verify", "--tls-cert-sha256", "[target]"} {
		if strings.Contains(msg, removed) {
			t.Fatalf("refusal %q still names the removed form %q", msg, removed)
		}
	}
	if !strings.Contains(stderr, msg) {
		t.Fatalf("stderr %q does not contain the full refusal %q", stderr, msg)
	}
	if strings.Count(stderr, wantKey) != 1 {
		t.Fatalf("stderr %q does not carry the concrete key exactly once", stderr)
	}
	if strings.Contains(stderr, sess.pass) {
		t.Fatalf("stderr %q leaks the session password", stderr)
	}
}

func TestServiceConnectCarriesTargetIDIntoThePinHint(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{remoteTestTarget("remote-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	info, err := svc.Connect(context.Background(), callFor(ownerOf("alice")), "remote-1")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	svc.mu.Lock()
	sess := svc.byConnection[info.ID].session
	svc.mu.Unlock()
	if sess == nil {
		t.Fatal("the remote endpoint has no rdpSession")
	}
	if sess.targetID != "remote-1" {
		t.Fatalf("session targetID = %q, want %q", sess.targetID, "remote-1")
	}
	sum, err := core.ParseCertificateSHA256(testCertificatePin)
	if err != nil {
		t.Fatal(err)
	}
	var refusal error
	_ = captureStderr(t, func() {
		refusal = sess.connectFailure(&core.UntrustedCertificateError{
			ServerName: sess.host,
			SHA256:     sum,
			Err:        errors.New("it does not match the expected certificate"),
		}, 0)
	})
	if refusal == nil {
		t.Fatal("connectFailure returned a nil error")
	}
	if !strings.Contains(refusal.Error(), "targets.remote-1.trust.certificate_sha256") {
		t.Fatalf("refusal %q does not name the concrete key for remote-1", refusal)
	}
}

func TestConnectFailureNamesTheDisconnectReason(t *testing.T) {
	sess := &rdpSession{host: "192.0.2.20:3389", user: "administrator", targetID: "win"}
	var failure error
	_ = captureStderr(t, func() {
		failure = sess.connectFailure(errors.New("login rejected"), 0x05)
	})
	if failure == nil {
		t.Fatal("connectFailure returned a nil error")
	}
	const want = "login rejected (another connection took the session)"
	if !strings.Contains(failure.Error(), want) {
		t.Fatalf("refusal %q does not carry the disconnect reason %q", failure, want)
	}
}
