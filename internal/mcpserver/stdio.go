package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxIntValue is the largest value an int can hold on this platform. Stdio
// bounds larger than it cannot be represented for frame buffering.
var maxIntValue = int64(^uint(0) >> 1)

// ServeStdio runs the MCP session over newline-delimited JSON on the supplied
// streams. It bounds every inbound frame before decode and every outbound frame
// before it can reach the caller. A frame without its newline delimiter or one
// byte above maxRequestBytes is never decoded or dispatched: the transport
// writes one bounded diagnostic to stderr and closes.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out, diagnostic io.Writer, maxRequestBytes int64) error {
	if err := s.errNilServer(); err != nil {
		return err
	}
	if in == nil || out == nil || diagnostic == nil {
		return errors.New("mcpserver: stdio streams must be non-nil")
	}
	if maxRequestBytes <= 0 {
		return errors.New("mcpserver: stdio max_request_bytes must be positive")
	}
	if maxRequestBytes > maxIntValue-2 {
		return errors.New("mcpserver: stdio max_request_bytes exceeds the platform frame bound")
	}
	reader, writer := io.Pipe()
	writerLimit := s.limits.Output.MaxResponseBytes
	if writerLimit <= 0 {
		return errors.New("mcpserver: response budget must be positive")
	}
	bounded := &stdioWriter{out: out, diagnostic: diagnostic, limit: writerLimit}
	writeFailure := make(chan error, 1)
	bounded.fail = func(err error) {
		select {
		case writeFailure <- err:
		default:
		}
		// Failing the read side is what terminates mcp.Run; an outbound write
		// failure is a transport failure, not a recoverable protocol event.
		_ = reader.CloseWithError(err)
	}
	pumpResult := make(chan error, 1)
	go func() {
		pumpResult <- s.pumpStdio(ctx, in, writer, bounded, maxRequestBytes)
	}()
	transport := &mcp.IOTransport{
		Reader:        reader,
		Writer:        bounded,
		MaxLineLength: int(maxRequestBytes) + 2,
	}
	// The SDK connection does not propagate root-context cancellation to
	// handlers by default; a failing transport read is what cancels every
	// in-flight request. Failing the pipe closes the session and abandons
	// admitted work, so shutdown actually reads as cancellation.
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = reader.CloseWithError(context.Cause(ctx))
		case <-watchDone:
		}
	}()
	err := s.mcp.Run(ctx, transport)
	// Unblock a pump that is waiting to publish an admitted frame.
	_ = reader.CloseWithError(errStdioTransportClosed)
	_ = writer.Close()
	var pumpErr error
	select {
	case pumpErr = <-pumpResult:
	default:
		// A pump blocked reading the caller's stream can only be detached by
		// closing that stream. Closing it here bounds the shutdown instead of
		// leaving the goroutine and the caller's descriptor pinned.
		if closer, ok := in.(io.Closer); ok {
			_ = closer.Close()
			pumpErr = <-pumpResult
		}
	}
	var writeErr error
	select {
	case writeErr = <-writeFailure:
	default:
	}
	if writeErr != nil {
		return writeErr
	}
	if pumpErr != nil && !errors.Is(pumpErr, errStdioTransportClosed) && !errors.Is(pumpErr, io.ErrClosedPipe) {
		return pumpErr
	}
	return err
}

var errStdioTransportClosed = errors.New("stdio transport closed")

// pumpStdio reads bounded frames, applies admission before the SDK sees a
// request, and publishes admitted frames to the session.
func (s *Server) pumpStdio(ctx context.Context, in io.Reader, out *io.PipeWriter, writer *stdioWriter, maxRequestBytes int64) error {
	reader := bufio.NewReaderSize(in, 64<<10)
	for {
		frame, err := readBoundedFrame(reader, maxRequestBytes)
		if errors.Is(err, io.EOF) {
			_ = out.Close()
			return nil
		}
		if err != nil {
			writer.diagnosticf(err.Error())
			_ = out.CloseWithError(err)
			return err
		}
		admission := s.admitFrame(frame)
		switch admission.kind {
		case frameAdmit, framePassThrough:
			line := make([]byte, 0, len(frame)+1)
			line = append(line, frame...)
			line = append(line, '\n')
			if _, err := out.Write(line); err != nil {
				return errStdioTransportClosed
			}
		case frameRejectMatching, frameRejectProtocol:
			if err := writer.writeResponse(admission.response); err != nil {
				_ = out.CloseWithError(err)
				return err
			}
		default:
			detail := admission.detail
			if detail == "" {
				detail = "request rejected"
			}
			writer.diagnosticf(detail)
			_ = out.CloseWithError(errStdioTransportClosed)
			return errors.New("mcpserver: stdio frame rejected: " + detail)
		}
		select {
		case <-ctx.Done():
			_ = out.CloseWithError(ctx.Err())
			return ctx.Err()
		default:
		}
	}
}

// readBoundedFrame reads one newline-delimited JSON frame. It buffers at most
// max bytes of message payload; the delimiter is not counted. A message of
// exactly max bytes is valid, max+1 is rejected before buffering the extra
// byte, and a missing delimiter (including at EOF) is rejected.
func readBoundedFrame(reader *bufio.Reader, max int64) ([]byte, error) {
	capacity := max
	if capacity > 64<<10 {
		capacity = 64 << 10
	}
	frame := make([]byte, 0, capacity)
	pendingCR := false
	for {
		b, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(frame) == 0 && !pendingCR {
					return nil, io.EOF
				}
				return nil, errMissingDelimiter
			}
			return nil, err
		}
		switch b {
		case '\n':
			if int64(len(frame)) > max {
				return nil, errFrameTooLarge
			}
			return frame, nil
		case '\r':
			if pendingCR {
				if int64(len(frame)) >= max {
					return nil, errFrameTooLarge
				}
				frame = append(frame, '\r')
			}
			pendingCR = true
			continue
		}
		if pendingCR {
			if int64(len(frame)) >= max {
				return nil, errFrameTooLarge
			}
			frame = append(frame, '\r')
			pendingCR = false
		}
		if int64(len(frame)) >= max {
			// The next byte would be max+1; never buffer it.
			return nil, errFrameTooLarge
		}
		frame = append(frame, b)
	}
}

// stdioWriter serializes all writes to one stdio stream and bounds every
// outbound frame. SDK writes and admission responses share the same mutex so a
// rejection can never interleave with a protocol message.
type stdioWriter struct {
	mu         sync.Mutex
	out        io.Writer
	diagnostic io.Writer
	limit      int64
	fail       func(error)
	failed     error
}

// Write receives one complete serialized JSON-RPC frame, including the trailing
// newline the SDK appends. A frame above the response budget is a transport
// failure: no partial or oversized frame reaches the caller.
func (w *stdioWriter) Write(p []byte) (int, error) {
	frame := bytes.TrimSuffix(p, []byte{'\n'})
	w.mu.Lock()
	defer w.mu.Unlock()
	if int64(len(frame)) > w.limit {
		err := errors.New("mcpserver: outbound stdio frame exceeds the response budget")
		w.diagnosticLocked("outbound frame exceeds the response budget")
		w.failLocked(err)
		return 0, err
	}
	written, err := w.out.Write(p)
	if err != nil {
		w.failLocked(err)
		return written, err
	}
	if written < len(p) {
		err = io.ErrShortWrite
		w.failLocked(err)
		return written, err
	}
	return written, nil
}

// failLocked records the first transport failure and notifies the session so
// ServeStdio can terminate instead of waiting for more input.
func (w *stdioWriter) failLocked(err error) {
	if err == nil || w.failed != nil {
		return
	}
	w.failed = err
	if w.fail != nil {
		w.fail(err)
	}
}

// Close releases the writer without closing the caller's stream.
func (w *stdioWriter) Close() error { return nil }

// writeResponse emits one exact admission response followed by the required
// newline delimiter.
func (w *stdioWriter) writeResponse(response []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if int64(len(response)) > w.limit {
		w.diagnosticLocked("admission response exceeds the response budget")
		return errors.New("mcpserver: admission response exceeds the response budget")
	}
	if _, err := w.out.Write(response); err != nil {
		w.failLocked(err)
		return err
	}
	if _, err := w.out.Write([]byte{'\n'}); err != nil {
		w.failLocked(err)
		return err
	}
	return nil
}

// diagnosticf writes one bounded, non-payload diagnostic line.
func (w *stdioWriter) diagnosticf(text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.diagnosticLocked(text)
}

func (w *stdioWriter) diagnosticLocked(text string) {
	text = sanitizeDiagnostic(text)
	if text == "" {
		return
	}
	_, _ = fmt.Fprintf(w.diagnostic, "sallyport: %s\n", text)
}

// sanitizeDiagnostic strips control characters and bounds one diagnostic line.
func sanitizeDiagnostic(text string) string {
	clean := make([]rune, 0, len(text))
	for _, r := range text {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		clean = append(clean, r)
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return string(clean)
}
