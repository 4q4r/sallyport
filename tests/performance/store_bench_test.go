//go:build performance

package performance

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/output"
)

// The benchmarks here exercise exported product seams only, so no product file
// is edited. Unexported hot paths (SSH marker parser, RDP fuzzy matching and
// screen diff, RDP frame reader) can only be benchmarked from inside their own
// packages; the report requests those leases instead of reaching into them.

const benchGeneration = contract.Generation("0123456789abcdef0123456789abcdef")

var benchOwner = contract.Owner{
	Principal:        contract.PrincipalID("benchmark-principal"),
	ServerGeneration: benchGeneration,
}

type benchClock struct{}

func (benchClock) Now() time.Time                        { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) }
func (benchClock) NewTimer(time.Duration) contract.Timer { return benchTimer{} }

type benchTimer struct{}

func (benchTimer) C() <-chan time.Time { return nil }
func (benchTimer) Stop() bool          { return true }

type benchIDs struct{ next atomic.Uint64 }

func (i *benchIDs) NewID() (string, error) {
	return fmt.Sprintf("%032x", i.next.Add(1)), nil
}

type benchAuth struct{}

func (benchAuth) Check(context.Context, contract.Owner, contract.Binding, contract.ToolName) error {
	return nil
}

func benchBinding() contract.Binding {
	return contract.Binding{
		Owner:        benchOwner,
		TargetID:     "perf",
		TargetRef:    contract.TargetRef("11111111111111111111111111111111"),
		ConnectionID: contract.ConnectionID("22222222222222222222222222222222"),
		Target: contract.Target{
			ID:       "perf",
			Ref:      contract.TargetRef("11111111111111111111111111111111"),
			Protocol: "ssh",
			Mode:     "remote",
			Tools:    []contract.ToolName{"ssh_output_read"},
		},
	}
}

func benchLimits(pageBytes int64) contract.OutputLimits {
	// The benchmark clock never advances, so every drained result stays resident
	// with its final page charged until the store closes. One default-benchtime
	// run leaves hundreds to thousands of results, so the aggregate byte quota
	// and the result slot cap must both sit above that total or admission, not
	// the measured code, ends the loop.
	return contract.OutputLimits{
		MaxResponseBytes:        8 << 20,
		PageBytesDefault:        pageBytes,
		PageBytesMax:            pageBytes,
		MaxUnreadBytes:          8 << 30,
		MaxUnreadBytesPerResult: 64 << 20,
		InitialBytesPerStream:   64 << 10,
		MaxResults:              1 << 16,
		MaxBlocks:               8,
		ResultIdleTTL:           time.Hour,
	}
}

// newBenchStore opens an output store over a private temp directory. The store
// owns its files; the directory is not removed by the benchmark because the
// store was handed a flat OpenFile port rather than a private root.
func newBenchStore(b *testing.B, pageBytes int64) *output.Store {
	b.Helper()
	dir := b.TempDir()
	store, err := output.NewStore(
		output.Options{Limits: benchLimits(pageBytes), Generation: benchGeneration},
		output.Dependencies{
			OpenFile: func(name string) (*os.File, error) {
				return os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o600)
			},
			RemoveFile: func(name string) error { return os.Remove(filepath.Join(dir, name)) },
			Authorizer: benchAuth{},
			Clock:      benchClock{},
			NewID:      (&benchIDs{}).NewID,
		},
	)
	if err != nil {
		b.Fatalf("benchmark store: %v", err)
	}
	b.Cleanup(func() { _ = store.Close(context.Background()) })
	return store
}

// benchCompletion rebuilds the completion manifest the store verifies, using the
// same byte layout as the product's integrity contract.
func benchCompletion(data []byte, spec contract.BlockSpec) contract.Completion {
	digest := sha256.Sum256(data)
	hash := sha256.New()
	var index [4]byte
	binary.BigEndian.PutUint32(index[:], spec.Index)
	hash.Write(index[:])
	hash.Write([]byte{benchKindByte(spec.Kind)})
	var mimeLen [2]byte
	binary.BigEndian.PutUint16(mimeLen[:], uint16(len(spec.MIME)))
	hash.Write(mimeLen[:])
	hash.Write([]byte(spec.MIME))
	hash.Write([]byte{benchStreamByte(spec.Stream)})
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(data)))
	hash.Write(size[:])
	hash.Write(digest[:])
	var manifest [32]byte
	copy(manifest[:], hash.Sum(nil))
	return contract.Completion{
		State:          contract.State("completed"),
		Integrity:      contract.Integrity("verified"),
		Blocks:         []contract.BlockSeal{{Index: spec.Index, SizeBytes: int64(len(data)), SHA256: digest}},
		ManifestSHA256: manifest,
	}
}

func benchKindByte(kind contract.BlockKind) byte {
	switch kind {
	case "text":
		return 1
	case "image":
		return 2
	case "binary":
		return 3
	}
	return 0
}

func benchStreamByte(stream contract.Stream) byte {
	switch stream {
	case "stdout":
		return 1
	case "stderr":
		return 2
	case "result":
		return 3
	}
	return 0
}

// BenchmarkStoreResultDrain is one complete spool unit: prepare, write one
// 1 MiB block, finish with the manifest, then drain every page at the configured
// page size. The page-size sub-benchmarks are the A/B pair: same code, same host
// state around each batch, only the configured page size differs.
func BenchmarkStoreResultDrain(b *testing.B) {
	for _, pageBytes := range []int64{64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("page=%dKiB", pageBytes>>10), func(b *testing.B) {
			store := newBenchStore(b, pageBytes)
			payload := make([]byte, 1<<20)
			for index := range payload {
				payload[index] = byte('a' + index%26)
			}
			spec := contract.BlockSpec{Index: 0, Kind: "text", Stream: "stdout", MIME: "text/plain; charset=utf-8"}
			call := contract.Call{Owner: benchOwner, BeforeEffect: func(contract.ReceiptKind, any) error { return nil }}
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			for b.Loop() {
				writer, err := store.Prepare(context.Background(), benchBinding(), nil)
				if err != nil {
					b.Fatalf("prepare: %v", err)
				}
				if err := writer.Publish(); err != nil {
					b.Fatalf("publish: %v", err)
				}
				info := writer.Info()
				if err := writer.BeginBlock(context.Background(), spec); err != nil {
					b.Fatalf("begin block: %v", err)
				}
				info = writer.Info()
				if len(info.Streams) == 0 {
					b.Fatal("no stream metadata after BeginBlock")
				}
				if err := writer.Write(context.Background(), spec.Index, payload); err != nil {
					b.Fatalf("write: %v", err)
				}
				if err := writer.Finish(context.Background(), benchCompletion(payload, spec)); err != nil {
					b.Fatalf("finish: %v", err)
				}
				cursor := string(info.Streams[0].InitialCursor)
				limit := pageBytes
				for pages := 0; ; pages++ {
					page, err := store.Read(context.Background(), call, contract.PageRequest{
						Ref: info.Ref, Cursor: contract.Cursor(cursor), PageBytes: &limit,
					})
					if err != nil {
						b.Fatalf("read at page %d: %v", pages, err)
					}
					if page.EOF {
						break
					}
					cursor = string(page.NextCursor)
					if pages > 4096 {
						b.Fatalf("drain did not terminate")
					}
				}
			}
		})
	}
}

// BenchmarkContractPageMarshal measures the exact unit the CPU profile blamed:
// serializing one page, including its base64 data field. This is not an
// optimization claim; it is the reproducible baseline for the hotspot and the
// before number any leased fix must be compared against.
func BenchmarkContractPageMarshal(b *testing.B) {
	for _, dataBytes := range []int64{64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("data=%dKiB", dataBytes>>10), func(b *testing.B) {
			data := make([]byte, dataBytes)
			for index := range data {
				data[index] = byte('a' + index%26)
			}
			page := contract.Page{
				Ref:        contract.ResultRef("0123456789abcdef0123456789abcdef"),
				Cursor:     contract.Cursor("initial-cursor"),
				PageBytes:  dataBytes,
				Data:       data,
				Block:      contract.BlockSpec{Index: 0, Kind: "text", Stream: "stdout", MIME: "text/plain; charset=utf-8", SizeKnown: true, SizeBytes: dataBytes},
				NextCursor: contract.Cursor("next-cursor"),
				Integrity:  contract.Integrity("ok"),
			}
			b.ReportAllocs()
			b.SetBytes(dataBytes)
			for b.Loop() {
				raw, err := page.MarshalJSON()
				if err != nil {
					b.Fatalf("marshal: %v", err)
				}
				if len(raw) == 0 {
					b.Fatal("marshal produced no bytes")
				}
			}
		})
	}
}
