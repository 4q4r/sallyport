package ssh

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

const (
	// markerPrefix begins every completion marker line. Commands containing
	// this prefix are rejected so user output can never forge a marker.
	markerPrefix = "__SALLYPORT_SSH_END_"
	// markerMaxCode bounds the printed exit-status digits.
	markerMaxCode = 16
	// shellReadyTimeout bounds the first marker round trip of a new shell.
	shellReadyTimeout = 15 * time.Second
	// stderrGracePeriod bounds the wait for a stderr marker after stdout has
	// already reported the exit status.
	stderrGracePeriod = 500 * time.Millisecond
	// shellTerm is the PTY terminal type.
	shellTerm = "xterm-256color"
)

// markerToken returns the unique completion token of one command.
func markerToken(id string) string {
	return markerPrefix + id + "__"
}

// markerPrintf renders one marker print. The token is passed to printf in
// two halves so an echoed command line never contains the full token.
func markerPrintf(token, codeExpr, redirect string) string {
	part := token[len(markerPrefix):]
	return fmt.Sprintf("printf '%%s%%s:%%s\\n' '%s' '%s' \"%s\"%s", markerPrefix, part, codeExpr, redirect)
}

// commandPrologue opens a command group whose stdin is detached in the
// epilogue, so the command can never consume the shell's command stream.
func commandPrologue(loginShell bool) string {
	if loginShell {
		return "{\nbash -l -c '"
	}
	return "{\n"
}

// commandEpilogue closes the group, captures its status and prints the
// completion markers with no injected newline before them, so payload bytes
// remain exact even without a trailing newline. A pipe session gets one marker
// per stream. A PTY merges both descriptors into the single channel stream, so
// it gets exactly one marker, and that marker is the last thing its command
// group prints; completion is published only after every marker byte has been
// consumed.
func commandEpilogue(token string, loginShell, pty bool) string {
	closeGroup := "\n} </dev/null\n"
	if loginShell {
		closeGroup = "'\n} </dev/null\n"
	}
	epilogue := closeGroup + "__sallyport_ec=$?\n"
	if pty {
		return epilogue + markerPrintf(token, "$__sallyport_ec", "") + "\n"
	}
	return epilogue +
		markerPrintf(token, "$__sallyport_ec", " >&2") + "\n" +
		markerPrintf(token, "$__sallyport_ec", "") + "\n"
}

// shellSession is one persistent remote shell and its two lifetime pumps.
type shellSession struct {
	session *xssh.Session
	stdin   io.WriteCloser
	// pty is written by startShell before the shell is published and by
	// requestPTY, and read by writeCommand and waitCompletion. Every one of
	// those calls runs on the connection's single runWorker goroutine, so the
	// flag needs no mutex; the lifetime pumps never touch it.
	pty  bool
	cols int
	rows int

	readyToken string
	ready      chan struct{}
	readyOnce  sync.Once

	mu     sync.Mutex
	active *jobRecord

	dead     chan struct{}
	deadOnce sync.Once
	errMu    sync.Mutex
	err      error

	closeOnce sync.Once
	pumps     sync.WaitGroup
}

// shellInitLines returns the exact input sent to a new persistent shell before
// its ready marker: terminal quieting plus history suppression. History comes
// first so the assignment takes effect before any later line can be recorded:
// an automation shell must never write into the operator's history file, where
// a long HISTFILESIZE trim can destroy the operator's own older history. Each
// line is guarded so a non-bash sh ignores what it does not understand.
//
// Scope of the protection, stated honestly: bash honours both variables and is
// the case this protection was built and tested against. dash and ash have no
// history implementation to suppress; fish, csh and tcsh never consult these
// variables; a profile that reassigns HISTFILE defeats the environment
// protection (observed: a 4000-line history trimmed to zero); zsh behaviour
// here is unproven. The caller-visible contract stops at launching the account
// shell with its history pointed away from the operator file.
func shellInitLines() []string {
	return []string{
		"HISTFILE=/dev/null; export HISTFILE 2>/dev/null || true",
		"set +o history 2>/dev/null || true",
		"stty -echo >/dev/null 2>&1 || true",
		"export PS1='' 2>/dev/null || true",
		"unset PROMPT_COMMAND 2>/dev/null || true",
		"set +o vi 2>/dev/null || true",
	}
}

// shellInit renders the complete startup input of a new shell, ending with the
// ready-marker print. It is the only writer of that input.
func shellInit(token string) string {
	return strings.Join(shellInitLines(), "\n") + "\n" + markerPrintf(token, "0", "") + "\n"
}

// shellLaunch starts the persistent shell through a wrapper that exports the
// history suppression into the shell's environment before it executes. Bash
// applies its history limits while reading the history file during startup,
// before any input line can run, so shellInitLines alone is too late to stop a
// long HISTFILESIZE from trimming the operator's own history. The wrapper is
// the command of an exec request: it runs without creating a login shell of
// its own, and then execs the account shell with the login flag for the shells
// that accept one.
//
// The case arm is a basename glob, not a shell taxonomy: *sh also matches
// pwsh, elvish and xonsh, and those shells take the login arm here. This
// project supports POSIX-family shells only: shellInitLines and the command
// prologue/epilogue are POSIX sh syntax, so a non-POSIX account shell is
// outside the contract regardless of this arm. The bare * arm covers everything
// else, for example nu.
const shellLaunch = `shell=${SHELL:-/bin/sh}; case ${shell##*/} in *sh|fish|tcsh) exec env HISTFILE=/dev/null HISTSIZE=0 "$shell" -l;; *) exec env HISTFILE=/dev/null HISTSIZE=0 "$shell";; esac`

// startShell opens one session, optionally requests a PTY before the shell
// starts, launches exactly one pump per stream and waits for the ready
// marker. Initialization output and banners are discarded.
func startShell(ctx context.Context, client *xssh.Client, pty bool, cols, rows int, readyToken string) (*shellSession, error) {
	if client == nil {
		return nil, fault("connection_lost")
	}
	session, err := client.NewSession()
	if err != nil {
		return nil, fault("connection_lost")
	}
	_ = session.Setenv("TERM", "dumb")
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		return nil, fault("connection_lost")
	}
	stdoutPipe, err := session.StdoutPipe()
	if err != nil {
		_ = session.Close()
		return nil, fault("connection_lost")
	}
	stderrPipe, err := session.StderrPipe()
	if err != nil {
		_ = session.Close()
		return nil, fault("connection_lost")
	}
	if pty {
		modes := xssh.TerminalModes{
			xssh.TTY_OP_ISPEED: 115200,
			xssh.TTY_OP_OSPEED: 115200,
		}
		if err := session.RequestPty(shellTerm, rows, cols, modes); err != nil {
			_ = session.Close()
			return nil, fault("invalid_argument")
		}
	}
	if err := session.Start(shellLaunch); err != nil {
		_ = session.Close()
		return nil, fault("connection_lost")
	}
	shell := &shellSession{
		session:    session,
		stdin:      stdin,
		pty:        pty,
		cols:       cols,
		rows:       rows,
		readyToken: readyToken,
		ready:      make(chan struct{}),
		dead:       make(chan struct{}),
	}
	shell.pumps.Add(2)
	go shell.pump(1, stdoutPipe, 0)
	go shell.pump(2, stderrPipe, 1)
	if _, err := io.WriteString(shell.stdin, shellInit(readyToken)); err != nil {
		shell.close()
		return nil, fault("connection_lost")
	}
	timer := time.NewTimer(shellReadyTimeout)
	defer timer.Stop()
	select {
	case <-shell.ready:
		return shell, nil
	case <-shell.dead:
		shell.close()
		return nil, shell.failure()
	case <-timer.C:
		shell.close()
		return nil, fault("deadline_exceeded")
	case <-ctx.Done():
		shell.close()
		return nil, contextFault(ctx)
	}
}

// requestPTY sends a late pty-req to a shell that is already started, matching
// the upstream attach attempt. OpenSSH refuses a pty-req after Start, so on a
// real server this always fails and the caller discards the shell and recreates
// it with a PTY before start; the in-process fixture accepts the request, which
// exercises the accepted path. An existing PTY is never resized or recreated by
// later parameters; the dimensions of the first accepted PTY own the session.
func (s *shellSession) requestPTY(cols, rows int) error {
	if s.pty {
		return nil
	}
	modes := xssh.TerminalModes{
		xssh.TTY_OP_ISPEED: 115200,
		xssh.TTY_OP_OSPEED: 115200,
	}
	if err := s.session.RequestPty(shellTerm, rows, cols, modes); err != nil {
		return err
	}
	s.pty = true
	s.cols = cols
	s.rows = rows
	return nil
}

// isDead reports whether both lifetime pumps observed stream termination.
func (s *shellSession) isDead() bool {
	select {
	case <-s.dead:
		return true
	default:
		return false
	}
}

// currentToken returns the token the pumps should recognize right now.
func (s *shellSession) currentToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil {
		return s.active.marker
	}
	return s.readyToken
}

// activate routes subsequent payload bytes to job. The caller serializes
// commands, so no other job can be active.
func (s *shellSession) activate(job *jobRecord) {
	s.mu.Lock()
	s.active = job
	s.mu.Unlock()
}

// deactivate stops routing payload to job.
func (s *shellSession) deactivate(job *jobRecord) {
	s.mu.Lock()
	if s.active == job {
		s.active = nil
	}
	s.mu.Unlock()
}

func (s *shellSession) pump(stream int, source io.Reader, block uint32) {
	defer s.pumps.Done()
	scanner := &markerScanner{}
	buffer := make([]byte, 32*1024)
	for {
		n, readErr := source.Read(buffer)
		if n > 0 {
			token := s.currentToken()
			emit := func(payload []byte) error {
				return s.emitPayload(block, payload)
			}
			marker := func(code int) {
				s.handleMarker(stream, token, code)
			}
			if err := scanner.feed(buffer[:n], token, emit, marker); err != nil {
				s.fail(err)
				return
			}
		}
		if readErr != nil {
			s.fail(readErr)
			return
		}
	}
}

// emitPayload writes directly to the active consumer writer. No buffering,
// trimming or line limits are applied here.
func (s *shellSession) emitPayload(block uint32, payload []byte) error {
	s.mu.Lock()
	job := s.active
	s.mu.Unlock()
	if job == nil || len(payload) == 0 {
		return nil
	}
	if err := job.writeOutput(job.ctx, block, payload); err != nil {
		job.noteWriteError(err)
		return err
	}
	return nil
}

// handleMarker completes the ready handshake or forwards a command completion.
func (s *shellSession) handleMarker(stream int, token string, code int) {
	if token == s.readyToken {
		var active *jobRecord
		s.mu.Lock()
		active = s.active
		s.mu.Unlock()
		if active == nil {
			s.readyOnce.Do(func() { close(s.ready) })
			return
		}
	}
	s.mu.Lock()
	job := s.active
	s.mu.Unlock()
	if job == nil || job.marker != token {
		return
	}
	target := job.stderrOK
	if stream == 1 {
		target = job.stdoutOK
	}
	select {
	case target <- code:
	default:
	}
}

// fail records the first terminal shell error and wakes the command waiter.
func (s *shellSession) fail(err error) {
	s.deadOnce.Do(func() {
		s.errMu.Lock()
		s.err = err
		s.errMu.Unlock()
		close(s.dead)
	})
}

// failure reports the terminal shell error, if any.
func (s *shellSession) failure() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	if s.err == nil {
		return fault("connection_lost")
	}
	return s.err
}

// close terminates the session and joins both lifetime pumps.
func (s *shellSession) close() {
	s.closeOnce.Do(func() {
		_ = s.session.Close()
	})
	s.pumps.Wait()
}

// markerScanner separates exact payload bytes from completion markers with a
// bounded carry. It never scans with a token-sized allocation per byte and
// never holds more than token+code+2 undecided bytes.
type markerScanner struct {
	carry []byte
	token string
}

func (s *markerScanner) feed(data []byte, token string, emit func([]byte) error, marker func(int)) error {
	if token != s.token {
		s.token = token
		s.carry = s.carry[:0]
	}
	if token == "" {
		return nil
	}
	s.carry = append(s.carry, data...)
	for {
		index := bytes.Index(s.carry, []byte(token))
		if index < 0 {
			keep := len(token) - 1
			if len(s.carry) > keep {
				flush := len(s.carry) - keep
				if err := emit(s.carry[:flush]); err != nil {
					return err
				}
				s.carry = append(s.carry[:0], s.carry[flush:]...)
			}
			return nil
		}
		if index > 0 {
			if err := emit(s.carry[:index]); err != nil {
				return err
			}
			s.carry = append(s.carry[:0], s.carry[index:]...)
		}
		rest := s.carry[len(token):]
		if len(rest) == 0 {
			return nil
		}
		if rest[0] != ':' {
			if err := emit(s.carry[:1]); err != nil {
				return err
			}
			s.carry = append(s.carry[:0], s.carry[1:]...)
			continue
		}
		newline := bytes.IndexByte(rest, '\n')
		if newline < 0 {
			if len(rest) <= 1+markerMaxCode+1 {
				return nil
			}
			if err := emit(s.carry[:1]); err != nil {
				return err
			}
			s.carry = append(s.carry[:0], s.carry[1:]...)
			continue
		}
		digits := rest[1:newline]
		if n := len(digits); n > 0 && digits[n-1] == '\r' {
			// A PTY's ONLCR rewrites the marker's terminating newline as
			// CRLF. The carriage return belongs to the marker, and the whole
			// marker span — CR and LF included — is consumed below; payload
			// bytes are never part of a span that starts with the token.
			digits = digits[:n-1]
		}
		if !decimal(digits) {
			if err := emit(s.carry[:1]); err != nil {
				return err
			}
			s.carry = append(s.carry[:0], s.carry[1:]...)
			continue
		}
		code, convErr := strconv.Atoi(string(digits))
		if convErr != nil {
			return emit(s.carry[:1])
		}
		s.carry = append(s.carry[:0], rest[newline+1:]...)
		marker(code)
	}
}

func decimal(data []byte) bool {
	if len(data) == 0 || len(data) > markerMaxCode {
		return false
	}
	for _, b := range data {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
