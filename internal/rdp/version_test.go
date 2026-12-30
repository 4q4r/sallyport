package rdp

import "testing"

func TestVersionResolution(t *testing.T) {
	t.Parallel()

	if got := resolveVersion("v0.1.0"); got != "v0.1.0" {
		t.Fatalf("resolveVersion(stamped) = %q, want the link-time value", got)
	}
	embedded := versionFromPackage()
	if embedded != "0.3.1" {
		t.Fatalf("versionFromPackage() = %q, want embedded upstream metadata 0.3.1", embedded)
	}
	if got := resolveVersion(""); got != embedded {
		t.Fatalf("resolveVersion(empty) = %q, want %q", got, embedded)
	}
	if Version != embedded {
		t.Fatalf("Version = %q, want plain-build fallback %q", Version, embedded)
	}
}
