package output_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

func TestPageBudgetFrozen(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	e.write(w, 0, make([]byte, 40))
	cursor := info.Streams[0].InitialCursor

	first := e.mustRead(info.Ref, cursor, nil)
	if first.PageBytes != 32 || len(first.Data) != 32 {
		t.Fatalf("default page = budget %d data %d", first.PageBytes, len(first.Data))
	}
	retry := e.mustRead(info.Ref, cursor, nil)
	if string(retry.Data) != string(first.Data) || retry.PageBytes != first.PageBytes || retry.Ack.Advanced {
		t.Fatalf("same-cursor retry changed the page or acknowledged: %+v", retry)
	}
	if retry.NextCursor != first.NextCursor {
		t.Fatalf("same-cursor retry changed the successor: %q != %q", retry.NextCursor, first.NextCursor)
	}

	if _, err := e.read(info.Ref, cursor, int64Ptr(64), nil); err == nil {
		t.Fatal("different budget on a retained cursor succeeded")
	} else {
		_ = wantFault(t, err, "page_size_conflict")
	}
	// The conflict changed nothing.
	again := e.mustRead(info.Ref, cursor, nil)
	if string(again.Data) != string(first.Data) || again.Ack.Advanced {
		t.Fatal("size conflict mutated the retained page")
	}

	second := e.mustRead(info.Ref, first.NextCursor, int64Ptr(8))
	if len(second.Data) != 8 || second.PageBytes != 8 {
		t.Fatalf("successor page = %d bytes budget %d", len(second.Data), second.PageBytes)
	}
	if !second.Ack.Advanced || second.Ack.Cursor != cursor || second.Ack.ReclaimedBytes != 32 {
		t.Fatalf("successor ack = %+v", second.Ack)
	}
	if retry := e.mustRead(info.Ref, first.NextCursor, nil); string(retry.Data) != string(second.Data) || retry.Ack.Advanced {
		t.Fatalf("successor retry = %+v", retry)
	}
	if _, err := e.read(info.Ref, first.NextCursor, int64Ptr(32), nil); err == nil {
		t.Fatal("different budget on retained successor succeeded")
	} else {
		_ = wantFault(t, err, "page_size_conflict")
	}

	for _, bad := range []int64{0, -1, 129} {
		if _, err := e.read(info.Ref, cursor, &bad, nil); err == nil {
			t.Fatalf("budget %d was accepted", bad)
		} else {
			_ = wantFault(t, err, "invalid_argument")
		}
	}
}

func TestConcurrentFirstReadsSerialize(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	e.write(w, 0, make([]byte, 40))
	cursor := info.Streams[0].InitialCursor

	type result struct {
		page contract.Page
		err  error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for _, budget := range []int64{16, 32} {
		budget := budget
		wg.Add(1)
		go func() {
			defer wg.Done()
			page, err := e.read(info.Ref, cursor, &budget, nil)
			results <- result{page: page, err: err}
		}()
	}
	wg.Wait()
	close(results)

	var winner contract.Page
	conflicts := 0
	for r := range results {
		if r.err != nil {
			_ = wantFault(t, r.err, "page_size_conflict")
			conflicts++
			continue
		}
		if winner.Data != nil {
			t.Fatal("both concurrent first reads materialized a page")
		}
		winner = r.page
	}
	if conflicts != 1 {
		t.Fatalf("size-conflict count = %d, want 1", conflicts)
	}
	if winner.PageBytes != 16 && winner.PageBytes != 32 {
		t.Fatalf("winner budget = %d", winner.PageBytes)
	}
	replay := e.mustRead(info.Ref, cursor, nil)
	if string(replay.Data) != string(winner.Data) || replay.PageBytes != winner.PageBytes {
		t.Fatal("winner page is not the retained page")
	}
	loser := int64(16)
	if winner.PageBytes == 16 {
		loser = 32
	}
	if _, err := e.read(info.Ref, cursor, &loser, nil); err == nil {
		t.Fatal("loser budget later materialized")
	} else {
		_ = wantFault(t, err, "page_size_conflict")
	}
}

func TestShortPageImmutableAndLivePending(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	cursor := info.Streams[0].InitialCursor

	e.write(w, 0, []byte("abcde"))
	first := e.mustRead(info.Ref, cursor, nil)
	if string(first.Data) != "abcde" || first.EOF || first.Ack.Advanced {
		t.Fatalf("live short page = %q eof=%v ack=%+v", first.Data, first.EOF, first.Ack)
	}
	e.write(w, 0, []byte("fghij"))
	replay := e.mustRead(info.Ref, cursor, nil)
	if string(replay.Data) != "abcde" || replay.EOF {
		t.Fatalf("later write extended the retained page: %q eof=%v", replay.Data, replay.EOF)
	}
	if replay.NextCursor != first.NextCursor {
		t.Fatal("retained page successor changed")
	}

	second := e.mustRead(info.Ref, first.NextCursor, nil)
	if string(second.Data) != "fghij" || second.EOF {
		t.Fatalf("successor page = %q eof=%v", second.Data, second.EOF)
	}
	if !second.Ack.Advanced || second.Ack.ReclaimedBytes != 5 {
		t.Fatalf("successor ack = %+v", second.Ack)
	}

	// Zero bytes while the producer still runs is an explicit pending error.
	empty := e.prepare(sshBinding(), spec)
	emptyInfo := empty.Info()
	e.publish(empty)
	if _, err := e.read(emptyInfo.Ref, emptyInfo.Streams[0].InitialCursor, nil, nil); err == nil {
		t.Fatal("empty live cursor materialized a page")
	} else {
		f := wantFault(t, err, "page_not_ready")
		if f.Ack != nil {
			t.Fatalf("initial pending read acknowledged something: %+v", f.Ack)
		}
	}
	// The pending read froze the default budget.
	if _, err := e.read(emptyInfo.Ref, emptyInfo.Streams[0].InitialCursor, int64Ptr(16), nil); err == nil {
		t.Fatal("different budget on a pending cursor succeeded")
	} else {
		_ = wantFault(t, err, "page_size_conflict")
	}
	e.write(empty, 0, []byte("xyz"))
	pendingPage := e.mustRead(emptyInfo.Ref, emptyInfo.Streams[0].InitialCursor, nil)
	if string(pendingPage.Data) != "xyz" || pendingPage.Ack.Advanced {
		t.Fatalf("pending cursor materialization = %q ack=%+v", pendingPage.Data, pendingPage.Ack)
	}

	// A successor with no new bytes acknowledges its predecessor and reports it.
	live := e.prepare(sshBinding(), spec)
	liveInfo := live.Info()
	e.publish(live)
	e.write(live, 0, make([]byte, 10))
	page := e.mustRead(liveInfo.Ref, liveInfo.Streams[0].InitialCursor, int64Ptr(10))
	if _, err := e.read(liveInfo.Ref, page.NextCursor, nil, nil); err == nil {
		t.Fatal("successor without bytes materialized a page")
	} else {
		f := wantFault(t, err, "page_not_ready")
		if f.Ack == nil || !f.Ack.Advanced || f.Ack.Cursor != liveInfo.Streams[0].InitialCursor || f.Ack.ReclaimedBytes != 10 {
			t.Fatalf("pending acknowledgement receipt = %+v", f.Ack)
		}
	}
	if _, err := e.read(liveInfo.Ref, page.NextCursor, nil, nil); err == nil {
		t.Fatal("repeated pending read materialized a page")
	} else {
		f := wantFault(t, err, "page_not_ready")
		if f.Ack != nil {
			t.Fatalf("repeated pending read acknowledged again: %+v", f.Ack)
		}
	}
}

func TestSuccessorACKBeforePendingFreesCapacity(t *testing.T) {
	limits := baseLimits()
	limits.MaxUnreadBytes = 16
	limits.MaxUnreadBytesPerResult = 16
	limits.InitialBytesPerStream = 16
	limits.PageBytesDefault = 16
	limits.PageBytesMax = 16
	e := newTestEnv(t, limits)
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	e.write(w, 0, make([]byte, 16)) // charge == quota; reservation fully consumed

	blocked := make(chan error, 1)
	go func() { blocked <- w.Write(context.Background(), 0, []byte("x")) }()
	select {
	case err := <-blocked:
		t.Fatalf("full spool did not block the producer: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	first := e.mustRead(info.Ref, info.Streams[0].InitialCursor, nil)
	if len(first.Data) != 16 || first.Ack.Advanced {
		t.Fatalf("first page = %d bytes ack=%+v", len(first.Data), first.Ack)
	}
	// The ACK must happen before the pending result, freeing capacity.
	if _, err := e.read(info.Ref, first.NextCursor, nil, nil); err == nil {
		t.Fatal("successor with no bytes materialized")
	} else {
		f := wantFault(t, err, "page_not_ready")
		if f.Ack == nil || !f.Ack.Advanced || f.Ack.ReclaimedBytes != 16 {
			t.Fatalf("pending ACK = %+v", f.Ack)
		}
	}
	select {
	case err := <-blocked:
		if err != nil {
			t.Fatalf("producer stayed blocked after ACK: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("successor pending ACK did not free spool capacity")
	}
}

func TestFIFOReaderOwnership(t *testing.T) {
	e := newTestEnv(t, largeLimits())
	fixture := fixtureBytes(t)
	specs := []contract.BlockSpec{
		textSpec(0, "stdout", "text/plain"),
		textSpec(1, "stderr", "text/plain"),
	}
	w := e.prepare(sshBinding(), specs...)
	info := w.Info()
	e.publish(w)
	e.write(w, 0, fixture)
	e.write(w, 1, []byte("separate"))

	initial := info.Streams[0].InitialCursor
	first := e.mustRead(info.Ref, initial, nil)
	if _, err := e.read(info.Ref, initial, nil, nil); err != nil {
		t.Fatalf("same-cursor replay failed: %v", err)
	}
	second := e.mustRead(info.Ref, first.NextCursor, nil)
	if len(second.Data) == 0 && !second.EOF {
		t.Fatal("successor produced no data while more was available")
	}
	if _, err := e.read(info.Ref, initial, nil, nil); err == nil {
		t.Fatal("reclaimed initial cursor was served again")
	} else {
		_ = wantFault(t, err, "cursor_reclaimed")
	}

	// A forged opaque token is not found.
	forged := contract.Cursor("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if _, err := e.read(info.Ref, forged, nil, nil); err == nil {
		t.Fatal("forged cursor was accepted")
	} else {
		_ = wantFault(t, err, "not_found")
	}
	// A cursor issued for another result cannot be replayed against this one.
	other := e.prepare(sshBinding(), textSpec(0, "stdout", "text/plain"))
	otherInfo := other.Info()
	e.publish(other)
	e.write(other, 0, []byte("other"))
	otherPage := e.mustRead(otherInfo.Ref, otherInfo.Streams[0].InitialCursor, nil)
	if _, err := e.read(info.Ref, otherPage.Cursor, nil, nil); err == nil {
		t.Fatal("foreign cursor was accepted")
	} else {
		_ = wantFault(t, err, "not_found")
	}
	// The stderr cursor cannot consume stdout data and vice versa.
	if _, err := e.read(info.Ref, info.Streams[1].InitialCursor, nil, nil); err != nil {
		t.Fatalf("stderr cursor: %v", err)
	}
	if status := e.status(info.Ref); status.Streams[0].AvailableBytes == 0 {
		t.Fatal("reading stderr consumed stdout bytes")
	}
	// Empty cursor is not an offset escape hatch.
	if _, err := e.read(info.Ref, "", nil, nil); err == nil {
		t.Fatal("empty cursor was accepted")
	} else {
		_ = wantFault(t, err, "invalid_argument")
	}
}

func TestEmptyTerminalPage(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")

	live := e.prepare(sshBinding(), spec)
	liveInfo := live.Info()
	e.publish(live)
	if _, err := e.read(liveInfo.Ref, liveInfo.Streams[0].InitialCursor, nil, nil); err == nil {
		t.Fatal("live empty stream produced a page")
	} else {
		_ = wantFault(t, err, "page_not_ready")
	}

	done := e.prepare(sshBinding(), spec)
	doneInfo := done.Info()
	e.publish(done)
	completion := buildCompletion([]producedBlock{{spec: spec, data: nil}}, "completed", "verified")
	if err := e.finish(done, completion); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	page := e.mustRead(doneInfo.Ref, doneInfo.Streams[0].InitialCursor, nil)
	if len(page.Data) != 0 || !page.EOF || page.Integrity != "verified" {
		t.Fatalf("empty terminal page = %d bytes eof=%v integrity=%q", len(page.Data), page.EOF, page.Integrity)
	}
	if page.NextCursor != "" || page.Ack.Advanced {
		t.Fatalf("empty terminal page successor/ack = %q/%+v", page.NextCursor, page.Ack)
	}
	replay := e.mustRead(doneInfo.Ref, doneInfo.Streams[0].InitialCursor, nil)
	if len(replay.Data) != 0 || !replay.EOF || replay.PageBytes != page.PageBytes {
		t.Fatal("empty terminal page replay changed")
	}
}

func TestTTLOnlyOnRealTerminalAdvance(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	data := make([]byte, 48)
	for i := range data {
		data[i] = byte(i)
	}
	e.write(w, 0, data)
	if err := e.finish(w, buildCompletion([]producedBlock{{spec: spec, data: data}}, "completed", "verified")); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	start := e.clock.Now()
	expires := *e.status(info.Ref).ExpiresAt
	if !expires.Equal(start.Add(60 * time.Second)) {
		t.Fatalf("terminal TTL = %v, want %v", expires, start.Add(60*time.Second))
	}

	budget := int64(16)
	e.clock.Advance(30 * time.Second)
	first := e.mustRead(info.Ref, info.Streams[0].InitialCursor, &budget)
	if got := *e.status(info.Ref).ExpiresAt; !got.Equal(expires) {
		t.Fatal("Status or initial read refreshed the terminal TTL")
	}
	replay := e.mustRead(info.Ref, info.Streams[0].InitialCursor, nil)
	if string(replay.Data) != string(first.Data) {
		t.Fatal("same-cursor retry changed bytes")
	}
	if got := *e.status(info.Ref).ExpiresAt; !got.Equal(expires) {
		t.Fatal("same-cursor retry refreshed the terminal TTL")
	}

	// The first forward advancement extends once from the new now.
	second := e.mustRead(info.Ref, first.NextCursor, &budget)
	if !second.Ack.Advanced {
		t.Fatal("successor did not acknowledge its predecessor")
	}
	extended := *e.status(info.Ref).ExpiresAt
	if !extended.Equal(start.Add(30*time.Second + 60*time.Second)) {
		t.Fatalf("forward ACK expiry = %v, want %v", extended, start.Add(90*time.Second))
	}

	// Every real forward advancement slides the terminal window again.
	e.clock.Advance(10 * time.Second)
	final := e.mustRead(info.Ref, second.NextCursor, &budget)
	if !final.EOF || !final.Ack.Advanced {
		t.Fatalf("final page = eof %v ack %+v", final.EOF, final.Ack)
	}
	finalExpiry := *e.status(info.Ref).ExpiresAt
	if !finalExpiry.Equal(start.Add(30*time.Second + 10*time.Second + 60*time.Second)) {
		t.Fatalf("final ACK expiry = %v, want %v", finalExpiry, start.Add(100*time.Second))
	}

	// Expiry follows the last real advance, not polling.
	e.clock.Advance(61 * time.Second)
	_ = e.status(info.Ref)
	if err := e.store.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if e.disk.fileCount(t) != 0 {
		t.Fatal("expired result was retained after polling")
	}
}

func TestMutatingReadGate(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	e.write(w, 0, []byte("gated"))

	failing := &testGate{failKind: "output_page", failCode: "response_budget"}
	if _, err := e.read(info.Ref, info.Streams[0].InitialCursor, nil, failing); err == nil {
		t.Fatal("rejected page read succeeded")
	} else {
		_ = wantFault(t, err, "response_budget")
	}
	calls, candidates := failing.recorded()
	if len(calls) != 1 || calls[0] != "output_page" {
		t.Fatalf("gate calls = %v", calls)
	}
	if _, ok := candidates[0].(contract.Page); !ok {
		t.Fatalf("output_page candidate type = %T", candidates[0])
	}
	if e.status(info.Ref).Streams[0].AvailableBytes != 5 {
		t.Fatal("rejected read mutated accounting")
	}
	page := e.mustRead(info.Ref, info.Streams[0].InitialCursor, nil)
	if string(page.Data) != "gated" {
		t.Fatalf("retry after gate rejection = %q", page.Data)
	}

	// A nil gate rejects a mutating read but allows a pure replay.
	nilGate := contract.Call{Owner: testOwner}
	if _, err := e.store.Read(context.Background(), nilGate, contract.PageRequest{Ref: info.Ref, Cursor: page.NextCursor}); err == nil {
		t.Fatal("nil gate authorized a mutating read")
	} else {
		_ = wantFault(t, err, "response_budget")
	}
	if _, err := e.store.Read(context.Background(), nilGate, contract.PageRequest{Ref: info.Ref, Cursor: info.Streams[0].InitialCursor}); err != nil {
		t.Fatalf("nil gate rejected a pure same-cursor replay: %v", err)
	}

	// The pending-ACK receipt is separately gated.
	pending := e.prepare(sshBinding(), spec)
	pendingInfo := pending.Info()
	e.publish(pending)
	e.write(pending, 0, []byte("1234"))
	first := e.mustRead(pendingInfo.Ref, pendingInfo.Streams[0].InitialCursor, nil)
	ackGate := &testGate{failKind: "page_pending_ack", failCode: "response_budget"}
	if _, err := e.read(pendingInfo.Ref, first.NextCursor, nil, ackGate); err == nil {
		t.Fatal("rejected pending ACK succeeded")
	} else {
		_ = wantFault(t, err, "response_budget")
	}
	ackCalls, ackCandidates := ackGate.recorded()
	if len(ackCalls) != 1 || ackCalls[0] != "page_pending_ack" {
		t.Fatalf("pending gate calls = %v", ackCalls)
	}
	if _, ok := ackCandidates[0].(contract.PageAck); !ok {
		t.Fatalf("page_pending_ack candidate type = %T", ackCandidates[0])
	}
	f := wantFault(t, func() error {
		_, err := e.read(pendingInfo.Ref, first.NextCursor, nil, nil)
		return err
	}(), "page_not_ready")
	if f.Ack == nil || !f.Ack.Advanced || f.Ack.ReclaimedBytes != 4 {
		t.Fatalf("pending ACK after rejection = %+v", f.Ack)
	}
}

func TestFinalIntegrityFailureAfterConsumedPages(t *testing.T) {
	e := newTestEnv(t, baseLimits())
	spec := textSpec(0, "stdout", "text/plain")
	w := e.prepare(sshBinding(), spec)
	info := w.Info()
	e.publish(w)
	data := make([]byte, 48)
	for i := range data {
		data[i] = byte(i)
	}
	e.write(w, 0, data)
	first := e.mustRead(info.Ref, info.Streams[0].InitialCursor, nil)
	second := e.mustRead(info.Ref, first.NextCursor, nil)
	if !second.Ack.Advanced {
		t.Fatal("second page did not acknowledge the first")
	}

	completion := buildCompletion([]producedBlock{{spec: spec, data: data}}, "completed", "verified")
	completion.Blocks[0].SHA256[0] ^= 0x01
	_ = wantFault(t, e.finish(w, completion), "integrity_failed")
	status := e.status(info.Ref)
	if status.State != "failed" || status.Integrity != "failed" {
		t.Fatalf("final integrity status = %q/%q", status.State, status.Integrity)
	}

	// The retained second page is immutable even though final integrity failed.
	replay := e.mustRead(info.Ref, first.NextCursor, nil)
	if string(replay.Data) != string(second.Data) || replay.EOF != second.EOF || replay.Integrity != second.Integrity {
		t.Fatal("Finish mutated a retained page")
	}
	// The final page reports failure, and no success is fabricated.
	last := e.mustRead(info.Ref, second.NextCursor, nil)
	if len(last.Data) != 0 {
		t.Fatal("final page repeated consumed bytes")
	}
	if last.Integrity != "failed" || !last.EOF {
		t.Fatalf("final failed page = integrity %q eof %v", last.Integrity, last.EOF)
	}
	if completed := e.status(info.Ref); completed.State == "completed" {
		t.Fatal("failed result reports completed")
	}
}

func int64Ptr(v int64) *int64 { return &v }
