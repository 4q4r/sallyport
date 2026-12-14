package rdp

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// TestWireProbeHandshakeDrivesTheManagedPath proves the IF-1 v1 handshake
// works against a real serveWire agent over net.Pipe: agentConn.ensureWire's
// status probe must pass encodeWire/validate, the agent's hello must be
// accepted, the configure frame must carry the expected tools, and a managed
// call must actually be selected afterwards. Regression: probeWire used to put
// the controller generation into the wireStatus probe, which
// wireSpecs[wireStatus] forbids; encodeWire rejected the frame, ensureWire
// failed, and invokeManaged silently fell back to the legacy inline path.
func TestWireProbeHandshakeDrivesTheManagedPath(t *testing.T) {
	outputs := &fakeOutputs{}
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
				ConnectTimeout:    2 * time.Second,
				ShellTimeout:      30 * time.Second,
				ShellTimeoutMax:   5 * time.Minute,
				ToolTimeout:       30 * time.Second,
				ToolTimeoutMax:    60 * time.Second,
			},
			Input: contract.InputLimits{
				ChunkBytes:      wireChunkBytes,
				MaxUploadBytes:  1 << 20,
				MaxStagingBytes: 1 << 20,
				MaxUploads:      4,
			},
		},
	}, Dependencies{Authorizer: allowAllAuthorizer{}, Outputs: outputs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Close(context.Background()); err != nil {
			t.Errorf("closing the probe test service: %v", err)
		}
	})
	agentEP, err := svc.newAgentEndpoint()
	if err != nil {
		t.Fatal(err)
	}

	clientConn, serverConn := net.Pipe()
	served := make(chan error, 1)
	go func() { served <- serveWire(context.Background(), serverConn, testBuild, agentEP) }()

	enabled := []string{"FileRead", "Shell"}
	conn := &agentConn{
		link:    newAgentLink(testBuild, enabled),
		pending: map[string]chan rpcMessage{},
	}

	var (
		mu       sync.Mutex
		frames   []wireMessage
		sendErrs []error
	)
	conn.SetSendFunc(func(frame []byte) {
		if len(frame) < wireHeaderBytes {
			mu.Lock()
			sendErrs = append(sendErrs, errors.New("short frame"))
			mu.Unlock()
			return
		}
		msg, derr := decodeWireBody(frame[wireHeaderBytes:])
		mu.Lock()
		if derr != nil {
			sendErrs = append(sendErrs, derr)
		} else {
			frames = append(frames, msg)
		}
		mu.Unlock()
		_, _ = clientConn.Write(frame)
	})

	// Start the handshake first so the wire client is installed before any v1
	// frame arrives: serveWire announces its hello proactively, and
	// handleWireBody drops v1 frames that arrive without a probed session.
	handshake := make(chan error, 1)
	var wire *wireClient
	go func() {
		var herr error
		wire, herr = conn.ensureWire(5*time.Second, contract.Generation("gen-1"), 4)
		handshake <- herr
	}()
	waitFor(t, "the wire probe session installation", func() bool {
		conn.wireMu.Lock()
		defer conn.wireMu.Unlock()
		return conn.wireReady != nil
	})
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 16<<10)
		for {
			n, rerr := clientConn.Read(buf)
			if n > 0 {
				conn.Process(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		select {
		// The controller closes the pipe first, so serveWire exits on its own
		// read with EOF; assert the join, not a silent discard.
		case serveErr := <-served:
			if !errors.Is(serveErr, io.EOF) {
				t.Errorf("serveWire exit = %v, want a closed-pipe EOF join", serveErr)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("serveWire did not join after the channel closed")
		}
		<-readDone
	})

	var handshakeErr error
	select {
	case handshakeErr = <-handshake:
	case <-time.After(10 * time.Second):
		t.Fatal("ensureWire did not finish")
	}
	if handshakeErr != nil {
		t.Fatalf("ensureWire: %v", handshakeErr)
	}
	if wire == nil {
		t.Fatal("ensureWire returned no wire client")
	}

	mu.Lock()
	recorded := append([]wireMessage(nil), frames...)
	decodeErrs := append([]error(nil), sendErrs...)
	mu.Unlock()
	if len(decodeErrs) > 0 {
		t.Fatalf("controller sent undecodable frames: %v", decodeErrs)
	}
	var statuses, configures []wireMessage
	for _, msg := range recorded {
		switch msg.Kind {
		case wireStatus:
			statuses = append(statuses, msg)
		case wireConfigure:
			configures = append(configures, msg)
		}
	}
	if len(statuses) != 1 {
		t.Fatalf("status probe frames = %d, want exactly 1", len(statuses))
	}
	if statuses[0].ControllerGeneration != "" {
		t.Fatalf("status probe carries controller_generation %q", statuses[0].ControllerGeneration)
	}
	if statuses[0].OperationID == "" || statuses[0].TransferID == "" {
		t.Fatalf("status probe is missing its ids: %+v", statuses[0])
	}
	if len(configures) != 1 {
		t.Fatalf("configure frames = %d, want exactly 1", len(configures))
	}
	if configures[0].ControllerGeneration != contract.Generation("gen-1") {
		t.Fatalf("configure controller_generation = %q, want gen-1", configures[0].ControllerGeneration)
	}
	var policy wireConfigurePayload
	if err := json.Unmarshal(configures[0].Arguments, &policy); err != nil {
		t.Fatalf("decoding the configure policy: %v", err)
	}
	wantTools := make([]contract.ToolName, 0, len(enabled))
	for _, source := range enabled {
		wantTools = append(wantTools, sourceToContract[source])
	}
	slices.Sort(wantTools)
	if !slices.Equal(policy.Tools, wantTools) {
		t.Fatalf("configure tools = %v, want %v", policy.Tools, wantTools)
	}

	// The handshake-established session must carry a managed operation, not
	// the legacy request-owned path (which returns no operation handle).
	stubShell(t, func(context.Context, string, time.Duration) (string, error) {
		return "managed-ok", nil
	})
	ep := attachManagedEndpoint(t, svc, wire)
	owner := contract.Owner{Principal: "owner-1", ServerGeneration: "gen-1"}
	reply, err := svc.Invoke(context.Background(), callFor(owner), toolargs.RDPRequest{
		Name:      "rdp_shell",
		Endpoint:  contract.Endpoint{ConnectionID: ep.binding.ConnectionID},
		Arguments: toolargs.ShellArgs{Command: "whoami"},
	})
	if err != nil {
		t.Fatalf("managed invoke: %v", err)
	}
	if reply.Operation == nil || reply.Task == nil {
		t.Fatalf("invoke fell back to the legacy path: %+v", reply)
	}
	final := waitOperation(t, svc, owner, reply.Operation.ID)
	if final.State != "completed" {
		t.Fatalf("managed operation state = %q fault = %+v", final.State, final.Fault)
	}
	if outputs.count() != 1 {
		t.Fatalf("managed outputs prepared = %d, want 1", outputs.count())
	}
}
