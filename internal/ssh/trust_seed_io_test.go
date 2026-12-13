//go:build unix

package ssh

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// constructionProbeTimeout bounds manager construction when a configured
// pending path is a FIFO: opening it for read without a writer never returns.
const constructionProbeTimeout = 3 * time.Second

// trustFileState is the filesystem identity one probed path must keep.
type trustFileState struct {
	Mode    os.FileMode
	Size    int64
	ModTime time.Time
}

// trustDirSnapshot records every entry under one directory without following
// anything, so construction that creates or rewrites a file becomes visible.
func trustDirSnapshot(t *testing.T, root string) map[string]trustFileState {
	t.Helper()
	snapshot := make(map[string]trustFileState)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		snapshot[rel] = trustFileState{Mode: info.Mode(), Size: info.Size(), ModTime: info.ModTime()}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotting %s: %v", root, err)
	}
	return snapshot
}

// constructWithTrustTargets builds one manager from the fixture ports while
// bounding construction, so a configured pending path that blocks on open is a
// test failure instead of a hang.
func constructWithTrustTargets(t *testing.T, f *fixture, targets []contract.Target) (*Manager, error) {
	t.Helper()
	type outcome struct {
		manager *Manager
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		manager, err := NewManager(f.life, Options{Limits: f.limits, Generation: f.owner.ServerGeneration}, Dependencies{
			Authorizer:   f.auth,
			Credentials:  f.creds,
			Outputs:      f.outs,
			Inputs:       f.ins,
			Resolver:     f.resolver,
			Dialer:       f.dialer,
			Clock:        realClock{},
			NewID:        f.ids.New,
			Jitter:       func(time.Duration) time.Duration { return 0 },
			TrustTargets: targets,
		})
		done <- outcome{manager: manager, err: err}
	}()
	select {
	case result := <-done:
		return result.manager, result.err
	case <-time.After(constructionProbeTimeout):
		t.Fatalf("NewManager blocked for %s on a configured pending path", constructionProbeTimeout)
		return nil, nil
	}
}

// closeConstructed releases a manager built by constructWithTrustTargets.
func closeConstructed(t *testing.T, manager *Manager) {
	t.Helper()
	if manager == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := manager.Close(ctx); err != nil {
		t.Fatalf("close the constructed manager: %v", err)
	}
}

// TestConstructionSeedsTrustWithoutIO proves construction records the
// configured pair and never opens it: a FIFO, a directory and an unreadable
// file all leave construction successful, prompt and side-effect free.
func TestConstructionSeedsTrustWithoutIO(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) string
	}{
		{name: "fifo", setup: func(t *testing.T, dir string) string {
			path := filepath.Join(dir, "pending_fifo")
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
			t.Cleanup(func() {
				if file, err := os.OpenFile(path, os.O_RDWR, 0); err == nil {
					_ = file.Close()
				}
			})
			return path
		}},
		{name: "directory", setup: func(t *testing.T, dir string) string {
			path := filepath.Join(dir, "pending_dir")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatalf("mkdir pending: %v", err)
			}
			return path
		}},
		{name: "unreadable", setup: func(t *testing.T, dir string) string {
			path := filepath.Join(dir, "pending_denied")
			if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
				t.Fatalf("write pending: %v", err)
			}
			if err := os.Chmod(path, 0o000); err != nil {
				t.Fatalf("chmod pending: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
			return path
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			dir := t.TempDir()
			knownHosts := filepath.Join(dir, "known_hosts")
			if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
				t.Fatalf("write known_hosts: %v", err)
			}
			pending := tc.setup(t, dir)
			target := f.target
			target.Trust = contract.TrustPolicy{KnownHostsFile: knownHosts, PendingTrustFile: pending}
			before := trustDirSnapshot(t, dir)
			manager, err := constructWithTrustTargets(t, f, []contract.Target{target})
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			if got := len(manager.trust); got != 1 {
				t.Fatalf("trust stores = %d, want the configured pair seeded", got)
			}
			for _, store := range manager.trust {
				if store.knownHosts != knownHosts || store.pending != pending {
					t.Fatalf("seeded pair = %q/%q, want %q/%q", store.knownHosts, store.pending, knownHosts, pending)
				}
			}
			after := trustDirSnapshot(t, dir)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("construction changed the filesystem: before %+v after %+v", before, after)
			}
			closeConstructed(t, manager)
		})
	}
}
