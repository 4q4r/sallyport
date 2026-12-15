package rdp

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/input"
	"github.com/4q4r/sallyport/internal/privatefs"
)

// localStageReceiver links the input store and the atomic bridge exactly as the
// application does, so a local begin exercises the real destination receiver
// instead of a double. The root is a child path OpenRoot creates itself with
// owner-only permissions; a test temp directory is group-readable already.
func localStageReceiver(t *testing.T, generation contract.Generation, rootDir string, authorizer input.Authorizer, clock contract.Clock) (*input.Store, string) {
	t.Helper()
	root, err := privatefs.OpenRoot(privatefs.Options{Directory: rootDir, Generation: generation, Purpose: "input"})
	if err != nil {
		t.Fatalf("opening the private input root: %v", err)
	}
	store, err := input.NewStore(
		input.Options{
			Limits: contract.InputLimits{
				ChunkBytes:      65536,
				MaxUploadBytes:  8 << 20,
				MaxStagingBytes: 16 << 20,
				MaxUploads:      4,
				UploadIdleTTL:   time.Minute,
			},
			Generation: generation,
		},
		input.Dependencies{
			OpenFile:   root.Open,
			RemoveFile: root.Remove,
			PrepareAtomic: func(ctx context.Context, destination string, allowedRoots []string, size int64) (input.AtomicFile, error) {
				return privatefs.PrepareAtomic(ctx, root, destination, allowedRoots, size)
			},
			Authorizer: authorizer,
			Clock:      clock,
			NewID:      newTaskID,
		},
	)
	if err != nil {
		t.Fatalf("building the input store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(context.Background()); err != nil {
			t.Errorf("closing the input store: %v", err)
		}
		if err := root.Cleanup(context.Background()); err != nil {
			t.Errorf("cleaning the private input root: %v", err)
		}
	})
	return store, rootDir
}

// localUploadFacade builds the one service shape the standalone local receiver
// has: a local target whose declared path admits the destination, plus the
// consumer-owned store this process actually receives into.
func localUploadFacade(t *testing.T) (*Service, *input.Store, string, string) {
	t.Helper()
	return localUploadFacadeClock(t, wallClock{})
}

// localUploadFacadeClock is localUploadFacade with an explicit store clock, so
// a conformance observer can drive the idle expiry without waiting on wall time.
func localUploadFacadeClock(t *testing.T, clock contract.Clock) (*Service, *input.Store, string, string) {
	t.Helper()
	destination := t.TempDir()
	target := localTestTarget("local-1", "rdp_wait", "rdp_upload_begin", "rdp_upload_status", "rdp_upload_chunk", "rdp_upload_commit", "rdp_upload_abort")
	target.AllowedPaths = []string{destination}
	svc, authorizer, _ := newFacade(t,
		[]contract.Target{target},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {
				"rdp_wait": true, "rdp_upload_begin": true, "rdp_upload_status": true,
				"rdp_upload_chunk": true, "rdp_upload_commit": true, "rdp_upload_abort": true,
			},
		})
	store, rootDir := localStageReceiver(t, svc.opts.Generation, filepath.Join(t.TempDir(), "input"), authorizer, clock)
	svc.deps.Uploads = store
	return svc, store, destination, rootDir
}

// A standalone local begin is the destination stage of this process: IF-1
// makes the local store the actual receiver, gives the destination role the
// atomic replacement, and gives the standalone binding its one generation.
func TestLocalStagedUploadBeginsAsThisProcessDestination(t *testing.T) {
	svc, _, destination, _ := localUploadFacade(t)
	ctx := context.Background()
	call := callFor(ownerOf("alice"))
	open, err := svc.OpenLocalTarget(ctx, call, "local-1")
	if err != nil {
		t.Fatalf("opening the local target: %v", err)
	}
	payload := []byte("staged payload")
	digest := sha256.Sum256(payload)
	path := filepath.Join(destination, "payload.bin")

	info, err := svc.BeginUpload(ctx, call, contract.Endpoint{LocalTargetRef: open.Ref}, path, int64(len(payload)), digest)
	if err != nil {
		t.Fatalf("a local destination begin failed: %v", err)
	}
	if info.State != contract.State("receiving") {
		t.Fatalf("begin state = %q, want receiving", info.State)
	}
	if info.Purpose != contract.UploadPurpose("rdp_file") || info.SizeBytes != int64(len(payload)) || info.AcceptedBytes != 0 {
		t.Fatalf("begin info = %+v", info)
	}
	if info.Binding.AgentGeneration != svc.opts.Generation {
		t.Fatalf("begin agent generation = %q, want %q", info.Binding.AgentGeneration, svc.opts.Generation)
	}
	// Reservation precedes destination access: begin never creates the file.
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("begin touched the destination: %v", err)
	}
	retained, err := svc.UploadStatus(ctx, call.Owner, info.ID)
	if err != nil {
		t.Fatalf("status after begin: %v", err)
	}
	if retained.State != contract.State("receiving") || retained.SizeBytes != int64(len(payload)) || retained.AcceptedBytes != 0 {
		t.Fatalf("retained info = %+v", retained)
	}
}

// Begin must fail closed on the combinations IF-1 forbids, and a refused begin
// must reserve no stage at this receiver.
func TestLocalStagedUploadRefusesASpecForbiddenBegin(t *testing.T) {
	svc, store, destination, rootDir := localUploadFacade(t)
	ctx := context.Background()
	call := callFor(ownerOf("alice"))
	open, err := svc.OpenLocalTarget(ctx, call, "local-1")
	if err != nil {
		t.Fatalf("opening the local target: %v", err)
	}
	endpoint := contract.Endpoint{LocalTargetRef: open.Ref}
	ep, err := svc.endpointFor(call.Owner, endpoint)
	if err != nil {
		t.Fatalf("resolving the local endpoint: %v", err)
	}
	payload := []byte("staged payload")
	digest := sha256.Sum256(payload)
	path := filepath.Join(destination, "payload.bin")

	// The relay role seals the controller's private transit stage and never
	// names a destination path; the destination role belongs to the receiver's
	// own generation alone.
	begin := func(role contract.StageRole, generation contract.Generation) contract.UploadBegin {
		binding := ep.binding
		binding.AgentGeneration = generation
		return contract.UploadBegin{
			Binding:   binding,
			Purpose:   contract.UploadPurpose("rdp_file"),
			Role:      role,
			Path:      path,
			SizeBytes: int64(len(payload)),
			SHA256:    digest,
		}
	}
	cases := []struct {
		name  string
		begin func() (contract.UploadInfo, error)
	}{
		{"empty destination path", func() (contract.UploadInfo, error) {
			return svc.BeginUpload(ctx, call, endpoint, "", int64(len(payload)), digest)
		}},
		{"relay role with a destination path", func() (contract.UploadInfo, error) {
			return store.Begin(ctx, call, begin("relay", svc.opts.Generation))
		}},
		{"destination role with a foreign generation", func() (contract.UploadInfo, error) {
			return store.Begin(ctx, call, begin("destination", contract.Generation("gen-other")))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := tc.begin()
			if err == nil {
				t.Fatalf("begin succeeded: %+v", info)
			}
			if code := faultCodeOf(t, err); code != contract.ErrorCode("invalid_argument") {
				t.Fatalf("begin fault = %q, want invalid_argument", code)
			}
			entries, readErr := os.ReadDir(rootDir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("a refused begin reserved %d stage file(s)", len(entries))
			}
			if _, statErr := os.Stat(path); !errors.Is(statErr, fs.ErrNotExist) {
				t.Fatalf("a refused begin touched the destination: %v", statErr)
			}
		})
	}
}
