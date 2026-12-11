// Package diagnostics writes bounded, redacted operational events to stderr or
// a rotating private file. It never accepts payload attributes.
package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	defaultMaxFileBytes int64  = 10_485_760
	defaultMaxFiles     uint32 = 3
	maxAttributeBytes          = 128
	maxFailureNotice           = 512
)

var (
	stderrSink    io.Writer = os.Stderr
	failureSink   io.Writer = os.Stderr
	renameLogFile           = os.Rename
	removeLogFile           = os.Remove

	// Creation is verified again after the private ACL/chmod is applied. The
	// hooks are injectable so fault tests can prove that a newly created file
	// is removed and a removal failure is surfaced.
	applyNewLogFile = applyPrivateLogFile
	checkNewLogFile = checkPrivateLogHandle
)

var (
	errInvalidOptions = errors.New("invalid diagnostics options")
	errClosed         = errors.New("logger is closed")
	errBroken         = errors.New("logger is unavailable after a sink failure")
	errEventTooLarge  = errors.New("event exceeds the file logging bound")
	errEmptyCode      = errors.New("event code is required")
)

type logError struct {
	op  string
	err error
}

func (e *logError) Error() string {
	return "diagnostics: " + e.op + ": " + errorText(e.err)
}

func (e *logError) Unwrap() error { return e.err }

func fail(op string, err error) error {
	if err == nil {
		err = errors.New("operation failed")
	}
	return &logError{op: op, err: err}
}

func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fail(op, err)
}

func errorText(err error) string {
	for err != nil {
		switch e := err.(type) {
		case *os.PathError:
			err = e.Err
		case *os.LinkError:
			err = e.Err
		case *os.SyscallError:
			err = e.Err
		default:
			return err.Error()
		}
	}
	return "unknown error"
}

// Options selects one bounded sink. FilePath is required only for file mode.
type Options struct {
	Level        string
	Destination  string
	FilePath     string
	MaxFileBytes int64
	MaxFiles     uint32
}

// Event carries only fixed, safe operational attributes.
type Event struct {
	Code      string
	Reference string
	TargetID  contract.TargetID
	State     contract.State
	Bytes     int64
	Duration  time.Duration
}

// Logger is a single bounded sink; it never switches destination on failure.
type Logger struct {
	level        int
	destination  string
	path         string
	maxFileBytes int64
	maxFiles     uint32
	stderr       io.Writer
	file         *os.File
	written      int64
	mu           sync.Mutex
	closed       bool
	broken       bool
}

// NewLogger validates the level, destination, path and finite file bounds.
func NewLogger(opts Options) (*Logger, error) {
	level, err := parseLevel(opts.Level)
	if err != nil {
		return nil, err
	}
	destination := opts.Destination
	if destination == "" {
		destination = "stderr"
	}
	if destination != "stderr" && destination != "file" {
		return nil, fail("new_logger", errInvalidOptions)
	}
	maxBytes := opts.MaxFileBytes
	if maxBytes < 0 {
		return nil, fail("new_logger", errInvalidOptions)
	}
	if maxBytes == 0 {
		maxBytes = defaultMaxFileBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles == 0 {
		maxFiles = defaultMaxFiles
	}

	logger := &Logger{
		level:        level,
		destination:  destination,
		maxFileBytes: maxBytes,
		maxFiles:     maxFiles,
		stderr:       stderrSink,
	}
	if destination == "stderr" {
		if opts.FilePath != "" {
			return nil, fail("new_logger", errInvalidOptions)
		}
		return logger, nil
	}

	if opts.FilePath == "" {
		return nil, fail("new_logger", errInvalidOptions)
	}
	path := filepath.Clean(opts.FilePath)
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return nil, fail("new_logger", errInvalidOptions)
	}
	parent := filepath.Dir(path)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return nil, wrap("new_logger", err)
	}
	if !parentInfo.IsDir() {
		return nil, fail("new_logger", errInvalidOptions)
	}
	logger.path = path

	existing, statErr := os.Lstat(path)
	create := false
	switch {
	case statErr == nil:
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return nil, fail("new_logger", errInvalidOptions)
		}
		if err := checkPrivateLogPath(path, existing); err != nil {
			return nil, err
		}
	case errors.Is(statErr, fs.ErrNotExist):
		create = true
	default:
		return nil, wrap("new_logger", statErr)
	}

	file, err := openPrivateLog(path, create)
	if err != nil {
		return nil, wrap("new_logger", err)
	}
	opened, err := file.Stat()
	if err != nil {
		if create {
			return nil, discardNewLog("new_logger", path, file, wrap("new_logger", err))
		}
		return nil, errors.Join(wrap("new_logger", err), wrap("new_logger", file.Close()))
	}
	if statErr == nil {
		if !os.SameFile(existing, opened) {
			return nil, errors.Join(fail("new_logger", errors.New("log identity changed")), wrap("new_logger", file.Close()))
		}
	} else {
		if err := applyNewLogFile(file); err != nil {
			return nil, discardNewLog("new_logger", path, file, err)
		}
	}
	if err := checkNewLogFile(file); err != nil {
		if create {
			return nil, discardNewLog("new_logger", path, file, err)
		}
		return nil, errors.Join(err, wrap("new_logger", file.Close()))
	}
	logger.file = file
	logger.written = opened.Size()
	return logger, nil
}

// discardNewLog closes and removes a log file this call just created. A removal
// failure is joined into the returned error so the caller knows the artifact
// may remain; only a file created with O_EXCL reaches this path.
func discardNewLog(op, path string, file *os.File, cause error) error {
	closeErr := wrap(op, file.Close())
	removeErr := removeLogFile(path)
	switch {
	case removeErr == nil:
	case errors.Is(removeErr, fs.ErrNotExist):
		removeErr = nil
	default:
		removeErr = wrap(op, removeErr)
	}
	return errors.Join(cause, closeErr, removeErr)
}

// Record writes one JSON line at the severity inferred from the code prefix.
func (l *Logger) Record(ctx context.Context, event Event) error {
	if l == nil {
		return fail("record", errClosed)
	}
	if err := ctx.Err(); err != nil {
		return fail("record", err)
	}
	code := sanitizeAttribute(event.Code)
	if code == "" {
		return fail("record", errEmptyCode)
	}
	level := eventLevel(code)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return fail("record", errClosed)
	}
	if l.broken {
		return fail("record", errBroken)
	}
	if level < l.level {
		return nil
	}

	line, err := encodeEvent(code, event)
	if err != nil {
		return fail("record", err)
	}

	if l.destination == "stderr" {
		if err := writeFull(l.stderr, line); err != nil {
			l.markBrokenLocked("stderr_write", err)
			return fail("record", err)
		}
		return nil
	}

	if int64(len(line)) > l.maxFileBytes {
		return fail("record", errEventTooLarge)
	}
	if l.written+int64(len(line)) > l.maxFileBytes {
		if err := l.rotateLocked(); err != nil {
			l.markBrokenLocked("rotation", err)
			return fail("record", err)
		}
	}
	if err := writeFull(l.file, line); err != nil {
		l.markBrokenLocked("file_write", err)
		return fail("record", err)
	}
	l.written += int64(len(line))
	return nil
}

// Close closes the file sink; it is idempotent.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	if err != nil {
		return wrap("close", err)
	}
	return nil
}

func (l *Logger) rotateLocked() error {
	if l.file != nil {
		if err := l.file.Close(); err != nil {
			l.file = nil
			return wrap("rotation", err)
		}
		l.file = nil
	}
	if l.maxFiles <= 1 {
		if err := removeLogFile(l.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return wrap("rotation", err)
		}
	} else {
		oldest := fmt.Sprintf("%s.%d", l.path, l.maxFiles-1)
		if err := removeLogFile(oldest); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return wrap("rotation", err)
		}
		for index := int(l.maxFiles) - 2; index >= 1; index-- {
			from := fmt.Sprintf("%s.%d", l.path, index)
			to := fmt.Sprintf("%s.%d", l.path, index+1)
			if err := renameLogFile(from, to); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return wrap("rotation", err)
			}
		}
		if err := renameLogFile(l.path, l.path+".1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return wrap("rotation", err)
		}
	}

	file, err := openPrivateLog(l.path, true)
	if err != nil {
		return wrap("rotation", err)
	}
	if err := applyNewLogFile(file); err != nil {
		return discardNewLog("rotation", l.path, file, err)
	}
	if err := checkNewLogFile(file); err != nil {
		return discardNewLog("rotation", l.path, file, err)
	}
	l.file = file
	l.written = 0
	return nil
}

func (l *Logger) markBrokenLocked(op string, err error) {
	l.broken = true
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	reportFailure(op, err)
}

func reportFailure(op string, err error) {
	if failureSink == nil {
		return
	}
	message := "diagnostics: " + op + " failed: " + errorText(err) + "\n"
	if len(message) > maxFailureNotice {
		message = message[:maxFailureNotice] + "\n"
	}
	_, _ = io.WriteString(failureSink, message)
}

func writeFull(writer io.Writer, data []byte) error {
	if writer == nil {
		return errors.New("nil writer")
	}
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

type encodedEvent struct {
	Time       string `json:"ts"`
	Level      string `json:"level"`
	Code       string `json:"code"`
	Reference  string `json:"reference,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	State      string `json:"state,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

func encodeEvent(code string, event Event) ([]byte, error) {
	encoded := encodedEvent{
		Time:       time.Now().UTC().Format(time.RFC3339Nano),
		Level:      levelName(eventLevel(code)),
		Code:       code,
		Reference:  sanitizeAttribute(event.Reference),
		TargetID:   sanitizeAttribute(string(event.TargetID)),
		State:      sanitizeAttribute(string(event.State)),
		Bytes:      event.Bytes,
		DurationMS: event.Duration.Milliseconds(),
	}
	line, err := json.Marshal(encoded)
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

func sanitizeAttribute(value string) string {
	if len(value) > maxAttributeBytes {
		value = value[:maxAttributeBytes]
	}
	var builder strings.Builder
	for _, char := range value {
		if char < 0x20 || char == 0x7f || unicode.IsSpace(char) ||
			char == '"' || char == '\\' || char == '=' {
			builder.WriteByte('_')
			continue
		}
		builder.WriteRune(char)
	}
	return builder.String()
}

func parseLevel(value string) (int, error) {
	switch value {
	case "", "info":
		return 1, nil
	case "debug":
		return 0, nil
	case "warn":
		return 2, nil
	case "error":
		return 3, nil
	default:
		return 0, fail("new_logger", errInvalidOptions)
	}
}

func levelName(level int) string {
	switch level {
	case 0:
		return "debug"
	case 2:
		return "warn"
	case 3:
		return "error"
	default:
		return "info"
	}
}

func eventLevel(code string) int {
	switch {
	case strings.HasPrefix(code, "debug."):
		return 0
	case strings.HasPrefix(code, "warn."):
		return 2
	case strings.HasPrefix(code, "error."):
		return 3
	default:
		return 1
	}
}
