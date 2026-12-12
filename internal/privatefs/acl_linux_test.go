//go:build linux

package privatefs

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRootOpenRejectsExtendedPOSIXACL(t *testing.T) {
	setfacl, err := exec.LookPath("setfacl")
	if err != nil {
		t.Skip("setfacl unavailable; native POSIX ACL execution not available on this host")
	}
	root, _ := openTestRoot(t)
	f, err := root.Open("acl-file")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close() // best-effort: the test asserts that Open refuses the ACL below
	target := filepath.Join(root.dir, "acl-file")
	if out, err := exec.Command(setfacl, "-m", "u:nobody:r", target).CombinedOutput(); err != nil {
		t.Skipf("setfacl failed: %v (%s)", err, out)
	}
	if _, err := root.Open("acl-file"); err == nil {
		t.Fatal("Open accepted a file with a named-user POSIX ACL entry")
	}
	_ = root.Cleanup(context.Background())
	_ = os.Remove(target)
}
