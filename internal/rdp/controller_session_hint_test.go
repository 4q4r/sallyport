package rdp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/config"
)

// testCertificatePin is a syntactically valid 64-hex fingerprint; no network or
// certificate is involved.
const testCertificatePin = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

func TestUntrustedCertificateHintNamesTheAcceptedPinKey(t *testing.T) {
	hint := untrustedCertificateHint(testCertificatePin)
	if !strings.Contains(hint, certificatePinKey) {
		t.Fatalf("hint %q does not name the accepted key %q", hint, certificatePinKey)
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
	key := strings.ReplaceAll(certificatePinKey, "<id>", "win")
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
	body := "[target]\ntls_cert_sha256 = \"" + testCertificatePin + "\"\n"
	path := filepath.Join(t.TempDir(), "sallyport.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err == nil {
		t.Fatal("config.Load accepted the removed [target].tls_cert_sha256 key")
	} else if !strings.Contains(err.Error(), certificatePinKey) {
		t.Fatalf("legacy rejection %q does not name the accepted key %q", err, certificatePinKey)
	}
}
