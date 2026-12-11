//go:build linux

package credential

import (
	"context"
	"os/exec"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

func TestAcquireRejectsExtendedPOSIXACL(t *testing.T) {
	setfacl, err := exec.LookPath("setfacl")
	if err != nil {
		t.Skip("setfacl unavailable; native POSIX ACL execution not available on this host")
	}
	path := privateFixture(t, "acl-password", []byte("pw"))
	if out, err := exec.Command(setfacl, "-m", "u:nobody:r", path).CombinedOutput(); err != nil {
		t.Skipf("setfacl failed: %v (%s)", err, out)
	}
	if _, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: path}); err == nil {
		t.Fatal("source with a named-user POSIX ACL entry accepted")
	}
}
