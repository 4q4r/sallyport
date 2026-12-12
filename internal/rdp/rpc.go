package rdp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/4q4r/sallyport/internal/toolargs"
)

const (
	agentChannelName = "WinRdpMcp"
	maxRPCFrame      = 64 << 20
	rpcFrameHeader   = 4
)

type rpcKind string

const (
	rpcHello     rpcKind = "hello"
	rpcConfigure rpcKind = "configure"
	rpcCall      rpcKind = "call"
	rpcResult    rpcKind = "result"
	rpcBye       rpcKind = "bye"

	rpcRestoreClipboard rpcKind = "restoreClipboard"
	rpcElement          rpcKind = "element"
	rpcCopyFile         rpcKind = "copyFile"
)

type rpcMessage struct {
	Kind      rpcKind        `json:"kind"`
	ID        string         `json:"id,omitzero"`
	Build     string         `json:"build,omitzero"`
	Enabled   []string       `json:"enabled,omitzero"`
	Version   string         `json:"version,omitzero"`
	Name      string         `json:"name,omitzero"`
	Arguments map[string]any `json:"arguments,omitzero"`
	Content   []contentBlock `json:"content,omitzero"`
	IsError   bool           `json:"isError,omitzero"`
	Text      string         `json:"text,omitzero"`
	Index     int            `json:"index,omitzero"`
	Path      string         `json:"path,omitzero"`
	Bytes     int64          `json:"bytes,omitzero"`
	X         int            `json:"x,omitzero"`
	Y         int            `json:"y,omitzero"`
}

var errAgentRetired = errors.New("the controller retired this agent")

const buildIDBytes = 8

func buildIDOf(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", fmt.Errorf("hashing the agent binary: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)[:buildIDBytes]), nil
}

func validBuildID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == buildIDBytes
}

func newCallID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating a call id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func toolNames(enabled map[string]bool) []string {
	return slices.Sorted(maps.Keys(enabled))
}

func toolSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		if _, known := handlers[n]; known {
			set[n] = true
		} else if _, known := envHandlers[n]; known {
			set[n] = true
		}
	}
	return set
}

func encodeFrame(msg rpcMessage) ([]byte, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("encoding %s message: %w", msg.Kind, err)
	}
	if len(body) > maxRPCFrame {
		return nil, fmt.Errorf("%s message is %d bytes, over the %d byte frame limit", msg.Kind, len(body), maxRPCFrame)
	}
	frame := make([]byte, rpcFrameHeader, rpcFrameHeader+len(body))
	binary.LittleEndian.PutUint32(frame, uint32(len(body)))
	return append(frame, body...), nil
}

// frameBodies reads bounded JSON bodies from the private channel before any
// protocol dispatch. The legacy rpcMessage family and the IF-1 v1 family share
// the same uint32 little-endian prefix, so framing is resolved once and the
// body is then classified by its version member.
type frameBodies struct {
	buf []byte
}

func (r *frameBodies) push(data []byte) ([][]byte, error) {
	r.buf = append(r.buf, data...)
	var out [][]byte
	for len(r.buf) >= rpcFrameHeader {
		// Compare in uint64 before converting: a hostile 32-bit frame length
		// (>= 0x80000000) would turn negative in int and slip past the cap.
		length := uint64(binary.LittleEndian.Uint32(r.buf))
		if length > uint64(maxRPCFrame) {
			return out, fmt.Errorf("frame of %d bytes exceeds the %d byte limit", length, maxRPCFrame)
		}
		n := int(length)
		if len(r.buf) < rpcFrameHeader+n {
			break
		}
		body := append([]byte(nil), r.buf[rpcFrameHeader:rpcFrameHeader+n]...)
		out = append(out, body)
		r.buf = r.buf[rpcFrameHeader+n:]
	}
	if len(r.buf) == 0 {
		r.buf = nil
	}
	return out, nil
}

// frameReader is the legacy-only view of the shared body reader.
type frameReader struct {
	bodies frameBodies
}

func (f *frameReader) push(data []byte) ([]rpcMessage, error) {
	bodies, err := f.bodies.push(data)
	out := make([]rpcMessage, 0, len(bodies))
	for _, body := range bodies {
		var msg rpcMessage
		if derr := json.Unmarshal(body, &msg); derr != nil {
			return out, fmt.Errorf("decoding a frame: %w", derr)
		}
		out = append(out, msg)
	}
	return out, err
}

type frameWriter struct {
	// mu is shared with the v1 writer when both protocols ride one channel, so
	// frames from either family never interleave on the wire.
	mu  *sync.Mutex
	own sync.Mutex
	w   io.Writer
}

func (fw *frameWriter) lock() *sync.Mutex {
	if fw.mu != nil {
		return fw.mu
	}
	return &fw.own
}

func (fw *frameWriter) send(msg rpcMessage) error {
	frame, err := encodeFrame(msg)
	if err != nil {
		return err
	}
	mu := fw.lock()
	mu.Lock()
	defer mu.Unlock()
	if _, err := fw.w.Write(frame); err != nil {
		return fmt.Errorf("sending %s message: %w", msg.Kind, err)
	}
	return nil
}

func (fw *frameWriter) answer(result rpcMessage, what string) {
	err := fw.send(result)
	if err == nil {
		return
	}
	logf("answering %s (%s): %v", result.ID, what, err)
	fallback := rpcMessage{Kind: rpcResult, ID: result.ID, IsError: true,
		Content: []contentBlock{{Type: "text", Text: fmt.Sprintf("the agent could not send the %s result: %v", what, err)}}}
	if err := fw.send(fallback); err != nil {
		logf("answering %s (%s) with the failure: %v", result.ID, what, err)
	}
}

// serveRPC runs the agent side of the private channel. Every call is executed
// against the supplied per-channel endpoint, never a package singleton. The
// WaitGroup joins every launched call before returning to the owner.
func serveRPC(ctx context.Context, conn io.ReadWriter, build string, ep *endpoint) error {
	var calls sync.WaitGroup
	defer calls.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var enabled atomic.Pointer[map[string]bool]
	none := map[string]bool{}
	enabled.Store(&none)
	wireMu := &sync.Mutex{}
	out := &frameWriter{mu: wireMu, w: conn}
	wireOut := &wireWriter{mu: wireMu, w: conn}
	wire := newAgentSession(ctx, wireOut, build, ep)
	defer wire.join()
	if err := out.send(rpcMessage{Kind: rpcHello, Build: build, Version: Version}); err != nil {
		return err
	}
	var in frameBodies
	buf := make([]byte, 64<<10)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("reading from the controller: %w", err)
		}
		bodies, frameErr := in.push(buf[:n])
		for _, body := range bodies {
			v1, classErr := wireBodyVersion(body)
			if classErr != nil {
				return classErr
			}
			if v1 {
				msg, decodeErr := decodeWireBody(body)
				if decodeErr != nil {
					return decodeErr
				}
				if handleErr := wire.handle(msg); handleErr != nil {
					return handleErr
				}
				continue
			}
			msg, decodeErr := decodeLegacyBody(body)
			if decodeErr != nil {
				return decodeErr
			}
			switch msg.Kind {
			case rpcBye:
				return errAgentRetired
			case rpcConfigure:
				set := toolSet(msg.Enabled)
				enabled.Store(&set)
			case rpcCall:
				tools := *enabled.Load()
				calls.Go(func() { out.answer(runRPCTool(ctx, ep, msg, tools), msg.Name) })
			case rpcElement:
				result := rpcMessage{Kind: rpcResult, ID: msg.ID}
				if at, err := ep.elements.center(msg.Index); err != nil {
					result.IsError = true
					result.Content = []contentBlock{{Type: "text", Text: err.Error()}}
				} else {
					result.X, result.Y = at.X, at.Y
				}
				out.answer(result, "element lookup")
			case rpcCopyFile:
				tools := *enabled.Load()
				calls.Go(func() { out.answer(copyForController(msg, tools), "file transfer") })
			case rpcRestoreClipboard:
				calls.Go(func() {
					result := rpcMessage{Kind: rpcResult, ID: msg.ID}
					if err := setClipboard(msg.Text); err != nil {
						result.IsError = true
						result.Content = []contentBlock{{Type: "text", Text: "restoring the clipboard: " + err.Error()}}
					}
					out.answer(result, "clipboard restore")
				})
			default:
				logf("ignoring unexpected %q message from the controller", msg.Kind)
			}
		}
		if frameErr != nil {
			return frameErr
		}
		if err != nil {
			return err
		}
	}
}

// decodeLegacyBody decodes one legacy rpcMessage body after classification.
// Unknown members stay tolerated exactly as before, so newer controllers can
// add fields without breaking an older agent.
func decodeLegacyBody(body []byte) (rpcMessage, error) {
	var msg rpcMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		return rpcMessage{}, fmt.Errorf("decoding a frame: %w", err)
	}
	return msg, nil
}

func copyForController(msg rpcMessage, enabled map[string]bool) rpcMessage {
	result := rpcMessage{Kind: rpcResult, ID: msg.ID}
	fail := func(err error) rpcMessage {
		result.IsError = true
		result.Content = []contentBlock{{Type: "text", Text: err.Error()}}
		return result
	}
	if !enabled[msg.Name] {
		return fail(fmt.Errorf("%s is not enabled on this agent", msg.Name))
	}
	n, err := copyFileCreatingDirs(msg.Text, msg.Path)
	if err != nil {
		return fail(fmt.Errorf("copying %s to %s: %w", msg.Text, msg.Path, err))
	}
	result.Bytes = n
	return result
}

func runRPCTool(ctx context.Context, ep *endpoint, req rpcMessage, enabled map[string]bool) rpcMessage {
	fail := func(msg string) rpcMessage {
		return rpcMessage{Kind: rpcResult, ID: req.ID, IsError: true, Content: []contentBlock{{Type: "text", Text: msg}}}
	}
	if !enabled[req.Name] {
		return fail(fmt.Sprintf("%s is not enabled on this agent", req.Name))
	}
	contractName, ok := sourceToContract[req.Name]
	if !ok {
		return fail("unknown tool: " + req.Name)
	}
	// The channel itself is the endpoint binding: inject the selector the
	// shared validator requires rather than trusting an inbound field.
	wireArgs := make(map[string]any, len(req.Arguments)+1)
	for key, value := range req.Arguments {
		wireArgs[key] = value
	}
	wireArgs["connection_id"] = string(ep.binding.ConnectionID)
	raw, err := json.Marshal(wireArgs)
	if err != nil {
		return fail(fmt.Sprintf("Invalid arguments: %v", err))
	}
	typed, err := toolargs.DecodeRDP(contractName, raw, ep.svc.opts.Limits)
	if err != nil {
		return fail(fmt.Sprintf("Invalid arguments: %v", err))
	}
	args, err := typedArguments(typed)
	if err != nil {
		return fail(err.Error())
	}
	timeout := toolTimeout(ep.svc.opts.Limits, req.Name)
	if typed.TimeoutSeconds != nil {
		timeout = time.Duration(*typed.TimeoutSeconds) * time.Second
	}
	// The legacy RPC channel is served inside the agent; the controller gated
	// the request before it crossed the wire, so no controller Call exists here.
	result, _, err := ep.invoke(ctx, nil, contractName, req.Name, args, timeout)
	if err != nil {
		return fail(err.Error())
	}
	return rpcMessage{Kind: rpcResult, ID: req.ID, Content: result.Content, IsError: result.IsError}
}
