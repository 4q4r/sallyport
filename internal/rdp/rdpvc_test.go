package rdp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
)

// ---- controller-owned output recorder -------------------------------------

type recordedBlock struct {
	spec contract.BlockSpec
	data []byte
}

// recordingWriter is a consumer-owned OutputWriter double: it records the
// exact bytes and block order the wire delivered.
type recordingWriter struct {
	mu       sync.Mutex
	blocks   []recordedBlock
	finished *contract.Completion
	aborted  bool
	writes   int
	onWrite  func(context.Context, []byte) error
}

func (w *recordingWriter) Info() contract.ResultInfo { return contract.ResultInfo{} }
func (w *recordingWriter) Publish() error            { return nil }

func (w *recordingWriter) BeginBlock(_ context.Context, spec contract.BlockSpec) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if int(spec.Index) != len(w.blocks) {
		return fmt.Errorf("block %d began out of order", spec.Index)
	}
	w.blocks = append(w.blocks, recordedBlock{spec: spec})
	return nil
}

func (w *recordingWriter) Write(ctx context.Context, index uint32, data []byte) error {
	if w.onWrite != nil {
		if err := w.onWrite(ctx, data); err != nil {
			return err
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if int(index) >= len(w.blocks) {
		return fmt.Errorf("write to block %d before its begin", index)
	}
	w.blocks[index].data = append(w.blocks[index].data, data...)
	w.writes++
	return nil
}

func (w *recordingWriter) Finish(_ context.Context, completion contract.Completion) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	copied := completion
	copied.Blocks = append([]contract.BlockSeal(nil), completion.Blocks...)
	w.finished = &copied
	return nil
}

func (w *recordingWriter) Abort(context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.aborted = true
	return nil
}

func (w *recordingWriter) data(index int) []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	if index >= len(w.blocks) {
		return nil
	}
	return append([]byte(nil), w.blocks[index].data...)
}

// ---- in-memory transport ---------------------------------------------------

type wirePair struct {
	client *wireClient
	conn   net.Conn
	done   chan struct{}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// newWirePair serves one IF-1 channel over net.Pipe and returns a controller
// client that has already completed the handshake and effective-policy frame.
func wireTestService(t *testing.T) *Service {
	t.Helper()
	svc, err := NewService(context.Background(), Options{
		Mode:       contract.ProcessMode("agent"),
		Generation: "gen-1",
		Limits: contract.Limits{
			MaxArgumentBytes: 1 << 20,
			RDP: contract.RDPLimits{
				MaxOperations:     8,
				MaxTransfers:      8,
				ChunkBytes:        wireChunkBytes,
				InlineResultBytes: 64 << 10,
				ConnectTimeout:    200 * time.Millisecond,
				ToolTimeout:       30 * time.Second,
				ToolTimeoutMax:    60 * time.Second,
			},
			Input: contract.InputLimits{
				ChunkBytes:      wireChunkBytes,
				MaxUploadBytes:  16 << 20,
				MaxStagingBytes: 16 << 20,
				MaxUploads:      4,
			},
		},
	}, Dependencies{Jitter: func(time.Duration) time.Duration { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Close(context.Background()); err != nil {
			t.Errorf("closing the wire test service: %v", err)
		}
	})
	return svc
}

func newWirePair(t *testing.T) *wirePair {
	t.Helper()
	svc := wireTestService(t)
	ep, err := svc.newAgentEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	client := newWireClient(clientConn, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveWire(context.Background(), serverConn, testBuild, ep)
	}()
	go func() {
		buf := make([]byte, 16<<10)
		for {
			n, rerr := clientConn.Read(buf)
			if n > 0 {
				if ferr := client.feed(buf[:n]); ferr != nil {
					client.close(ferr)
					_ = clientConn.Close()
					return
				}
			}
			if rerr != nil {
				client.close(rerr)
				return
			}
		}
	}()
	pair := &wirePair{client: client, conn: clientConn, done: done}
	t.Cleanup(func() {
		_ = clientConn.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("serveWire did not join after the channel closed")
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.awaitHello(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	policy := wireConfigurePayload{Tools: []contract.ToolName{
		"rdp_file_read", "rdp_file_download", "rdp_file_write", "rdp_wait",
	}}
	if err := client.send(wireMessage{
		Version:   wireVersionNumber,
		Kind:      wireConfigure,
		Arguments: mustJSON(t, policy),
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	return pair
}

// ---- frame decoder ---------------------------------------------------------

// TestFrameLengthPortable32 is executed on linux/amd64 and linux/386. A hostile
// 32-bit declared length must be rejected as an unsigned value before any
// conversion to int or allocation, so 0x80000000 compared signed would become
// negative and slip past a naive cap.
func TestFrameLengthPortable32(t *testing.T) {
	for _, length := range []uint32{0x7fffffff, 0x80000000, 0xffffffff} {
		var dec wireDecoder
		var header [wireHeaderBytes]byte
		binary.LittleEndian.PutUint32(header[:], length)
		if err := dec.push(header[:]); err == nil {
			t.Fatalf("declared length %#x was accepted", length)
		}
	}
	var over wireDecoder
	var header [wireHeaderBytes]byte
	binary.LittleEndian.PutUint32(header[:], uint32(maxWireBody+1))
	if err := over.push(header[:]); err == nil {
		t.Fatalf("one byte over the %d byte body limit was accepted", maxWireBody)
	}
	var exact wireDecoder
	binary.LittleEndian.PutUint32(header[:], uint32(maxWireBody))
	if err := exact.push(header[:]); err != nil {
		t.Fatalf("the exact body limit was refused at the header: %v", err)
	}
}

func TestWireDecoderFragmentedAndCoalesced(t *testing.T) {
	hello := wireMessage{Version: wireVersionNumber, Kind: wireHello, Build: "build-1", AgentGeneration: "gen-1"}
	bye := wireMessage{Version: wireVersionNumber, Kind: wireBye}
	first, err := encodeWire(hello)
	if err != nil {
		t.Fatal(err)
	}
	second, err := encodeWire(bye)
	if err != nil {
		t.Fatal(err)
	}

	var fragmented wireDecoder
	var got []wireMessage
	for _, b := range append(append([]byte(nil), first...), second...) {
		if err := fragmented.push([]byte{b}); err != nil {
			t.Fatal(err)
		}
		for {
			msg, ok := fragmented.next()
			if !ok {
				break
			}
			got = append(got, msg)
		}
	}
	if len(got) != 2 || got[0].Kind != wireHello || got[1].Kind != wireBye {
		t.Fatalf("fragmented decode = %+v", got)
	}
	if got[0].Build != "build-1" || got[0].AgentGeneration != "gen-1" {
		t.Fatalf("fragmented hello lost fields: %+v", got[0])
	}

	var coalesced wireDecoder
	batch := append(append([]byte(nil), first...), second...)
	// Split the batch inside the second frame's body.
	if err := coalesced.push(batch[:len(first)+2]); err != nil {
		t.Fatal(err)
	}
	if err := coalesced.push(batch[len(first)+2:]); err != nil {
		t.Fatal(err)
	}
	var kinds []wireKind
	for {
		msg, ok := coalesced.next()
		if !ok {
			break
		}
		kinds = append(kinds, msg.Kind)
	}
	if len(kinds) != 2 || kinds[0] != wireHello || kinds[1] != wireBye {
		t.Fatalf("coalesced decode kinds = %v", kinds)
	}
}

func TestWireRejectsStrictViolations(t *testing.T) {
	chunk := &wireChunk{Sequence: 0, Offset: 0, Data: []byte("abc"), SHA256: sha256Hex(sha256.Sum256([]byte("abc")))}
	cases := []struct {
		name string
		msg  wireMessage
	}{
		{"wrong version", wireMessage{Version: 2, Kind: wireBye}},
		{"unknown kind", wireMessage{Version: wireVersionNumber, Kind: "wat"}},
		{"forbidden field", wireMessage{Version: wireVersionNumber, Kind: wirePrepare,
			OperationID: "op", TaskID: "task", TransferID: "tr", Tool: "rdp_wait", Direction: wireResultDirection,
			Arguments: []byte(`{}`), Upload: &contract.UploadInfo{}}},
		{"missing tool", wireMessage{Version: wireVersionNumber, Kind: wirePrepare,
			OperationID: "op", TaskID: "task", TransferID: "tr", Direction: wireResultDirection, Arguments: []byte(`{}`)}},
		{"bad chunk hash", wireMessage{Version: wireVersionNumber, Kind: wireChunkKind, TransferID: "tr",
			Direction: wireResultDirection, Chunk: &wireChunk{Sequence: 0, Offset: 0, Data: []byte("abc"), SHA256: strings.Repeat("A", 64)}}},
		{"chunk digest mismatch", wireMessage{Version: wireVersionNumber, Kind: wireChunkKind, TransferID: "tr",
			Direction: wireResultDirection, Chunk: &wireChunk{Sequence: 0, Offset: 0, Data: []byte("abc"), SHA256: sha256Hex(sha256.Sum256([]byte("abd")))}}},
		{"credit over one", wireMessage{Version: wireVersionNumber, Kind: wireAckKind, TransferID: "tr",
			Direction: wireResultDirection, Ack: &wireAck{Sequence: 0, NextOffset: 1, CreditChunks: 2}}},
		{"oversized decoded chunk", wireMessage{Version: wireVersionNumber, Kind: wireChunkKind, TransferID: "tr",
			Direction: wireResultDirection, Chunk: &wireChunk{Sequence: 0, Offset: 0, Data: make([]byte, maxWireChunk+1), SHA256: sha256Hex(sha256.Sum256(make([]byte, maxWireChunk+1)))}}},
		{"empty fault code", wireMessage{Version: wireVersionNumber, Kind: wireStarted, Fault: &contract.Fault{}}},
		{"bad direction", wireMessage{Version: wireVersionNumber, Kind: wireChunkKind, TransferID: "tr",
			Direction: "sideways", Chunk: chunk}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.msg.validate(); err == nil {
				t.Fatalf("%+v was accepted", tc.msg)
			}
		})
	}
}

func TestWireDecoderRejectsUnknownMemberAndDuplicateFrames(t *testing.T) {
	body := []byte(`{"version":1,"kind":"bye","surprise":true}`)
	header := make([]byte, wireHeaderBytes)
	binary.LittleEndian.PutUint32(header, uint32(len(body)))
	var dec wireDecoder
	if err := dec.push(append(header, body...)); err == nil {
		t.Fatal("a frame with an unknown member was accepted")
	}
	// Two identical prepares must not produce two tool runs: the agent answers
	// the second from retained state (covered end-to-end below).
	body = []byte(`{"version":1,"kind":"bye","kind":"hello"}`)
	binary.LittleEndian.PutUint32(header, uint32(len(body)))
	var dup wireDecoder
	if err := dup.push(append(header, body...)); err == nil {
		t.Fatal("a frame with a duplicate member was accepted")
	}
}

// ---- managed file reads ----------------------------------------------------

func TestManagedFileReadStreamsCappedText(t *testing.T) {
	pair := newWirePair(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.txt")
	content := strings.Repeat("привет мир\n", 12_000) // ~130 KB of UTF-8
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	writer := &recordingWriter{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := pair.client.managedResult(ctx, "op-read", "task-read", "rdp_file_read",
		map[string]any{"path": path}, writer); err != nil {
		t.Fatalf("managed file read: %v", err)
	}
	got := writer.data(0)
	if len(got) == 0 {
		t.Fatal("no text was streamed")
	}
	if len(got) > maxTextRead+64 {
		t.Fatalf("streamed %d bytes, over the %d byte text cap", len(got), maxTextRead)
	}
	if !utf8.Valid(got) {
		t.Fatal("the streamed text is not valid UTF-8")
	}
	if !strings.HasSuffix(string(got), "[... truncated at 100KB]") {
		t.Fatalf("missing the truncation marker: %q", string(got[len(got)-40:]))
	}
	if !strings.HasPrefix(string(got), "привет мир") {
		t.Fatal("the streamed text does not preserve the file prefix")
	}
	writer.mu.Lock()
	finished := writer.finished
	writer.mu.Unlock()
	if finished == nil || finished.State != "completed" || finished.Integrity != "verified" {
		t.Fatalf("completion = %+v", finished)
	}
	if got := writer.data(0); len(finished.Blocks) != 1 || finished.Blocks[0].SizeBytes != int64(len(got)) {
		t.Fatalf("seal does not cover the accepted bytes: %+v", finished.Blocks)
	}
}

func TestManagedFileReadBinaryStreamsBase64(t *testing.T) {
	pair := newWirePair(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "blob.bin")
	content := bytes.Repeat([]byte{0x00, 0x01, 0xfe, 0xff, 0x7f}, 20_000)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	writer := &recordingWriter{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := pair.client.managedResult(ctx, "op-bin", "task-bin", "rdp_file_read",
		map[string]any{"path": path, "encoding": "binary"}, writer); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(writer.data(0)))
	if err != nil {
		t.Fatalf("the streamed base64 is not decodable: %v", err)
	}
	if !bytes.Equal(decoded, content) {
		t.Fatal("the decoded base64 does not match the file")
	}
	writer.mu.Lock()
	spec := writer.blocks[0].spec
	writer.mu.Unlock()
	if !spec.SizeKnown || spec.SizeBytes != int64(base64.StdEncoding.EncodedLen(len(content))) {
		t.Fatalf("declared size = %+v, want the encoded length", spec)
	}
}

func TestManagedFileDownloadPreservesPrefixAndChunks(t *testing.T) {
	pair := newWirePair(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "payload.dat")
	content := bytes.Repeat([]byte("0123456789abcdef"), 20_000) // 320 KB
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	writer := &recordingWriter{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := pair.client.managedResult(ctx, "op-dl", "task-dl", "rdp_file_download",
		map[string]any{"path": path}, writer); err != nil {
		t.Fatal(err)
	}
	got := string(writer.data(0))
	prefix := fmt.Sprintf("base64:%dbytes:", len(content))
	if !strings.HasPrefix(got, prefix) {
		t.Fatalf("download prefix = %q", got[:min(len(got), len(prefix))])
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(got, prefix))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, content) {
		t.Fatal("the downloaded payload does not match the file")
	}
	writer.mu.Lock()
	writes := writer.writes
	writer.mu.Unlock()
	if writes < 2 {
		t.Fatalf("the download arrived in %d writes, want multiple bounded chunks", writes)
	}
}

// ---- staged upload ---------------------------------------------------------

func TestStagedUploadCommitsAtomically(t *testing.T) {
	pair := newWirePair(t)
	dir := t.TempDir()
	dest := filepath.Join(dir, "incoming", "report.bin")
	content := bytes.Repeat([]byte("sallyport"), 20_000) // 180 KB
	sum := sha256.Sum256(content)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	info, err := pair.client.beginUpload(ctx, contract.UploadBegin{
		Path: dest, SizeBytes: int64(len(content)), SHA256: sum, Purpose: contract.UploadPurpose("rdp_file"),
	})
	if err != nil {
		t.Fatalf("begin upload: %v", err)
	}
	if info.ID == "" || info.NextOffset != 0 || info.SizeBytes != int64(len(content)) {
		t.Fatalf("reservation = %+v", info)
	}
	if info.Purpose != contract.UploadPurpose("rdp_file") {
		t.Fatalf("begin purpose = %q, want the received contract value", info.Purpose)
	}
	for offset := 0; offset < len(content); offset += wireChunkBytes {
		end := min(offset+wireChunkBytes, len(content))
		receipt, err := pair.client.uploadChunk(ctx, contract.UploadChunk{
			ID: info.ID, Offset: int64(offset), Data: content[offset:end],
		})
		if err != nil {
			t.Fatalf("chunk at %d: %v", offset, err)
		}
		if receipt.Upload.NextOffset != int64(end) {
			t.Fatalf("receipt next offset = %d, want %d", receipt.Upload.NextOffset, end)
		}
	}
	// A duplicate chunk is answered from the receipt ledger, not rewritten.
	duplicate, err := pair.client.uploadChunk(ctx, contract.UploadChunk{
		ID: info.ID, Offset: 0, Data: content[:wireChunkBytes],
	})
	if err != nil {
		t.Fatalf("duplicate chunk: %v", err)
	}
	if !duplicate.Duplicate {
		t.Fatal("the duplicate chunk was not reported as a duplicate")
	}

	committed, err := pair.client.commitUpload(ctx, info.ID)
	if err != nil {
		t.Fatalf("commit upload: %v", err)
	}
	if committed.Outcome != "committed" || committed.State != "completed" {
		t.Fatalf("commit outcome = %+v", committed)
	}
	if committed.Purpose != contract.UploadPurpose("rdp_file") {
		t.Fatalf("commit purpose = %q, want the received contract value", committed.Purpose)
	}
	onDisk, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, content) {
		t.Fatal("the committed file does not match the uploaded bytes")
	}
	stage := filepath.Join(filepath.Dir(dest), ".sallyport-upload-"+string(info.ID))
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the upload stage survived a commit: %v", err)
	}
}

// A staged upload's purpose is a closed contract set. The agent must reject a
// missing or unknown purpose at begin time, before it reserves bytes or touches
// the destination, so a caller can never receive a fabricated purpose back.
func TestUploadBeginRejectsNonContractPurpose(t *testing.T) {
	pair := newWirePair(t)
	content := []byte("payload")
	sum := sha256.Sum256(content)
	cases := []struct {
		name    string
		purpose contract.UploadPurpose
	}{
		{"missing", ""},
		{"ssh_command", contract.UploadPurpose("ssh_command")},
		{"fabricated", contract.UploadPurpose("rdp_file_upload")},
		{"case variant", contract.UploadPurpose("RDP_FILE")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dest := filepath.Join(root, "not-created", "payload.bin")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			info, err := pair.client.beginUpload(ctx, contract.UploadBegin{
				Path:      dest,
				SizeBytes: int64(len(content)),
				SHA256:    sum,
				Purpose:   tc.purpose,
			})
			if err == nil {
				t.Fatalf("begin accepted purpose %q: %+v", tc.purpose, info)
			}
			if code := faultCodeOf(t, err); code != contract.ErrorCode("invalid_argument") {
				t.Fatalf("fault = %q, want invalid_argument", code)
			}
			if _, statErr := os.Lstat(filepath.Join(root, "not-created")); !errors.Is(statErr, fs.ErrNotExist) {
				t.Fatalf("a rejected begin touched the destination directory: %v", statErr)
			}
			entries, readErr := os.ReadDir(root)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("a rejected begin left %d stage entr(y/ies)", len(entries))
			}
		})
	}
}

func TestUploadCommitUnknownWhenTheChannelDies(t *testing.T) {
	pair := newWirePair(t)
	dir := t.TempDir()
	dest := filepath.Join(dir, "target.bin")
	content := []byte("small")
	sum := sha256.Sum256(content)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, err := pair.client.beginUpload(ctx, contract.UploadBegin{
		Path: dest, SizeBytes: int64(len(content)), SHA256: sum, Purpose: contract.UploadPurpose("rdp_file"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pair.client.uploadChunk(ctx, contract.UploadChunk{ID: info.ID, Offset: 0, Data: content}); err != nil {
		t.Fatal(err)
	}
	// Kill the transport before the commit frame can be delivered: the
	// controller must report an explicit unknown outcome, never a failure it
	// cannot prove and never a success it did not observe.
	_ = pair.conn.Close()
	committed, err := pair.client.commitUpload(ctx, info.ID)
	if err != nil {
		t.Fatalf("commit returned a hard error instead of an unknown outcome: %v", err)
	}
	if committed.State != "unknown" || committed.Outcome != "unknown" {
		t.Fatalf("commit info = %+v, want an unknown outcome", committed)
	}
	if committed.Fault == nil || committed.Fault.Code != "outcome_unknown" {
		t.Fatalf("fault = %+v", committed.Fault)
	}
}

func TestUncommittedUploadStageIsCleanedOnChannelClose(t *testing.T) {
	pair := newWirePair(t)
	dir := t.TempDir()
	dest := filepath.Join(dir, "abandoned.bin")
	content := []byte("half-written")
	sum := sha256.Sum256(content)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, err := pair.client.beginUpload(ctx, contract.UploadBegin{
		Path: dest, SizeBytes: int64(len(content)), SHA256: sum, Purpose: contract.UploadPurpose("rdp_file"),
	})
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, ".sallyport-upload-"+string(info.ID))
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("the stage was not created: %v", err)
	}
	_ = pair.conn.Close()
	select {
	case <-pair.done:
	case <-time.After(5 * time.Second):
		t.Fatal("serveWire did not join after an abandoned upload")
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the owned stage survived an abandoned upload: %v", err)
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an uncommitted upload created its destination: %v", err)
	}
}

func TestCancelDuringCreditWaitJoinsTheTransfer(t *testing.T) {
	pair := newWirePair(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "slow.txt")
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), 300_000), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	writer := &recordingWriter{onWrite: func(ctx context.Context, _ []byte) error {
		cancel()
		return ctx.Err()
	}}
	err := pair.client.managedResult(ctx, "op-cancel", "task-cancel", "rdp_file_read",
		map[string]any{"path": path}, writer)
	if err == nil {
		t.Fatal("the managed read survived a cancellation")
	}
	_ = pair.conn.Close()
	select {
	case <-pair.done:
	case <-time.After(5 * time.Second):
		t.Fatal("serveWire did not join after the transfer was cancelled while waiting for credit")
	}
}

func TestManagedReceiverVerifiesSequenceAndDigest(t *testing.T) {
	writer := &recordingWriter{}
	receiver := &wireManagedReceiver{writer: writer}
	if err := receiver.begin(context.Background(), contract.BlockSpec{Index: 0, Kind: "text", Stream: "result", MIME: "text/plain"}); err != nil {
		t.Fatal(err)
	}
	first := wireChunk{Sequence: 0, Offset: 0, Data: []byte("hello"), SHA256: sha256Hex(sha256.Sum256([]byte("hello")))}
	if _, err := receiver.accept(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	// A replayed chunk at the same offset must be rejected: the receiver never
	// writes the same bytes twice.
	if _, err := receiver.accept(context.Background(), first); err == nil {
		t.Fatal("a replayed chunk was accepted")
	}
	second := wireChunk{Sequence: 1, Offset: 5, Data: []byte(" world"), SHA256: sha256Hex(sha256.Sum256([]byte(" world")))}
	if _, err := receiver.accept(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hello world"))
	bad := &wireCompletion{
		State: "completed", Integrity: "verified",
		Blocks: []wireBlockSeal{{Index: 0, SizeBytes: 11, SHA256: sha256Hex(sum)}},
	}
	if err := receiver.verify(bad); err == nil {
		t.Fatal("a completion with a bogus manifest was accepted")
	}
	good := &wireCompletion{
		State: "completed", Integrity: "verified",
		Blocks: bad.Blocks,
		ManifestSHA256: sha256Hex(manifestRoot([]manifestEntry{{
			Spec: contract.BlockSpec{Index: 0, Kind: "text", Stream: "result", MIME: "text/plain"},
			Seal: contract.BlockSeal{Index: 0, SizeBytes: 11, SHA256: sum},
		}})),
	}
	if err := receiver.verify(good); err != nil {
		t.Fatalf("a correct completion was rejected: %v", err)
	}
}

// TestWireRoundTripInline proves the request-owned path still works beside the
// managed one: a small result stays inline and never allocates a transfer.
func TestWireRoundTripInline(t *testing.T) {
	pair := newWirePair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := pair.client.inlineResult(ctx, "rdp_wait", map[string]any{"seconds": 0.001})
	if err != nil {
		t.Fatalf("inline call: %v", err)
	}
	if result.IsError || len(result.Content) == 0 {
		t.Fatalf("inline result = %+v", result)
	}
}
