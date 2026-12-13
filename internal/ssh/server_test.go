package ssh

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xssh "golang.org/x/crypto/ssh"
)

// loginPrefix is the exact prologue a login-shell wrapped command starts with.
const loginPrefix = "bash -l -c '"

// closeLine is the exact delimiter line that ends one command body.
const closeLine = "} </dev/null\n"

// ptyObservation is one accepted pty-req request as the fixture server saw it.
type ptyObservation struct {
	Term   string
	Cols   uint32
	Rows   uint32
	Width  uint32
	Height uint32
}

type ptyRequestPayload struct {
	Term          string
	Cols, Rows    uint32
	Width, Height uint32
	Modes         string
}

// serverStats is a copyable observation snapshot for assertions.
type serverStats struct {
	Connections    int
	Sessions       int
	ShellStarts    int
	AuthAttempts   int
	PasswordAuths  int
	PublicKeyAuths int
	Commands       []string
	PTY            []ptyObservation
	Init           []string
	Launch         string
	LastBody       string
	LastLogin      bool
	SessionCwds    []string
}

// testSSHServer is an in-process SSH server reached only through net.Pipe. It
// performs a real x/crypto handshake, records authentication attempts, accepts
// PTY requests and emulates the small persistent-shell protocol the manager
// speaks. It never listens on a socket.
type testSSHServer struct {
	mu       sync.Mutex
	hostKey  xssh.Signer
	authKey  xssh.PublicKey
	user     string
	password string

	connections    int
	sessions       int
	shellStarts    int
	authAttempts   int
	passwordAuths  int
	publicKeyAuths int
	commands       []string
	pty            []ptyObservation
	init           []string
	launch         string
	lastBody       string
	lastLogin      bool
	conns          []*xssh.ServerConn
}

func newTestSSHServer(user, password string, hostKey xssh.Signer, authKey xssh.PublicKey) *testSSHServer {
	return &testSSHServer{user: user, password: password, hostKey: hostKey, authKey: authKey}
}

func (s *testSSHServer) setHostKey(signer xssh.Signer) {
	s.mu.Lock()
	s.hostKey = signer
	s.mu.Unlock()
}

func (s *testSSHServer) setAuthorizedKey(key xssh.PublicKey) {
	s.mu.Lock()
	s.authKey = key
	s.mu.Unlock()
}

func (s *testSSHServer) serve(conn net.Conn) {
	s.mu.Lock()
	hostKey := s.hostKey
	s.mu.Unlock()
	config := &xssh.ServerConfig{
		PasswordCallback: func(meta xssh.ConnMetadata, password []byte) (*xssh.Permissions, error) {
			s.mu.Lock()
			s.authAttempts++
			s.passwordAuths++
			wantUser, wantPassword := s.user, s.password
			s.mu.Unlock()
			if meta.User() == wantUser && string(password) == wantPassword {
				return nil, nil
			}
			return nil, fmt.Errorf("authentication denied")
		},
		PublicKeyCallback: func(meta xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			s.mu.Lock()
			s.authAttempts++
			s.publicKeyAuths++
			wantUser, authorized := s.user, s.authKey
			s.mu.Unlock()
			if meta.User() == wantUser && authorized != nil && bytes.Equal(key.Marshal(), authorized.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("authentication denied")
		},
	}
	if hostKey == nil {
		_ = conn.Close()
		return
	}
	config.AddHostKey(hostKey)
	serverConn, channels, requests, err := xssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	s.connections++
	s.conns = append(s.conns, serverConn)
	s.mu.Unlock()
	defer func() { _ = serverConn.Close() }()
	go xssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			_ = incoming.Reject(xssh.UnknownChannelType, "unsupported channel")
			continue
		}
		channel, requestStream, err := incoming.Accept()
		if err != nil {
			continue
		}
		s.mu.Lock()
		s.sessions++
		s.mu.Unlock()
		session := &serverSession{
			server:  s,
			channel: channel,
			cwd:     "/home/fixture",
			env:     map[string]string{"HOME": "/home/fixture", "USER": fixtureUser},
		}
		go session.handle(requestStream)
	}
}

func (s *testSSHServer) dropConnections() {
	s.mu.Lock()
	conns := append([]*xssh.ServerConn(nil), s.conns...)
	s.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (s *testSSHServer) stats() serverStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return serverStats{
		Connections:    s.connections,
		Sessions:       s.sessions,
		ShellStarts:    s.shellStarts,
		AuthAttempts:   s.authAttempts,
		PasswordAuths:  s.passwordAuths,
		PublicKeyAuths: s.publicKeyAuths,
		Commands:       append([]string(nil), s.commands...),
		PTY:            append([]ptyObservation(nil), s.pty...),
		Init:           append([]string(nil), s.init...),
		Launch:         s.launch,
		LastBody:       s.lastBody,
		LastLogin:      s.lastLogin,
	}
}

func (s *testSSHServer) recordPTY(observation ptyObservation) {
	s.mu.Lock()
	s.pty = append(s.pty, observation)
	s.mu.Unlock()
}

func (s *testSSHServer) recordInit(lines []string) {
	s.mu.Lock()
	s.init = append([]string(nil), lines...)
	s.mu.Unlock()
}

// recordLaunch keeps the exact exec command the client used to start the
// persistent shell, so a test can execute it instead of comparing the payload
// against the same constant the client copied it from.
func (s *testSSHServer) recordLaunch(command string) {
	s.mu.Lock()
	s.launch = command
	s.mu.Unlock()
}

func (s *testSSHServer) noteShellStart() {
	s.mu.Lock()
	s.shellStarts++
	s.mu.Unlock()
}

func (s *testSSHServer) recordBody(body string, login bool) {
	s.mu.Lock()
	s.lastBody = body
	s.lastLogin = login
	s.mu.Unlock()
}

func (s *testSSHServer) recordCommand(name string) {
	s.mu.Lock()
	s.commands = append(s.commands, name)
	s.mu.Unlock()
}

// serverSession is one accepted SSH session and its virtual persistent shell.
type serverSession struct {
	server  *testSSHServer
	channel xssh.Channel
	cwd     string
	env     map[string]string
	// pty flips when a pty-req is accepted. The command epilogue shrinks to
	// one marker line over a PTY because both descriptors are merged, and the
	// fixture must read exactly the bytes the client wrote.
	pty atomic.Bool
}

func (s *serverSession) handle(requests <-chan *xssh.Request) {
	for request := range requests {
		switch request.Type {
		case "pty-req":
			var payload ptyRequestPayload
			if err := xssh.Unmarshal(request.Payload, &payload); err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			s.server.recordPTY(ptyObservation{Term: payload.Term, Cols: payload.Cols, Rows: payload.Rows, Width: payload.Width, Height: payload.Height})
			s.pty.Store(true)
			_ = request.Reply(true, nil)
		case "shell":
			_ = request.Reply(true, nil)
			s.server.noteShellStart()
			go s.runShell()
		case "exec":
			var payload struct{ Command string }
			if err := xssh.Unmarshal(request.Payload, &payload); err != nil || payload.Command == "" {
				_ = request.Reply(false, nil)
				continue
			}
			// Record the launch verbatim. The server never runs it; the
			// wrapper is executed for real by the unit test that reads this
			// observation, so a wrapper regression cannot hide behind a
			// comparison of the payload against the constant it came from.
			s.server.recordLaunch(payload.Command)
			_ = request.Reply(true, nil)
			s.server.noteShellStart()
			go s.runShell()
		default:
			_ = request.Reply(false, nil)
		}
	}
}

func (s *serverSession) runShell() {
	defer func() { _ = s.channel.Close() }()
	reader := bufio.NewReader(s.channel)
	init := make([]string, 0, len(shellInitLines()))
	for range shellInitLines() {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		init = append(init, strings.TrimSuffix(line, "\n"))
	}
	s.server.recordInit(init)
	readyLine, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	readyToken := markerTokenFromLine(readyLine)
	if readyToken == "" {
		return
	}
	if _, err := io.WriteString(s.channel, readyToken+":0\n"); err != nil {
		return
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if line != "{\n" {
			return
		}
		login := false
		if peek, peekErr := reader.Peek(len(loginPrefix)); peekErr == nil && string(peek) == loginPrefix {
			login = true
			_, _ = reader.Discard(len(loginPrefix))
		}
		var bodyLines []string
		for {
			bodyLine, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			if bodyLine == closeLine {
				break
			}
			bodyLines = append(bodyLines, strings.TrimSuffix(bodyLine, "\n"))
		}
		if login {
			if len(bodyLines) == 0 {
				return
			}
			last := len(bodyLines) - 1
			bodyLines[last] = strings.TrimSuffix(bodyLines[last], "'")
		}
		body := strings.Join(bodyLines, "\n")
		if login {
			body = strings.ReplaceAll(body, `'\''`, `'`)
		}
		s.server.recordBody(body, login)
		var markerLine string
		epilogueLines := 3
		if s.pty.Load() {
			epilogueLines = 2
		}
		for index := range epilogueLines {
			epilogueLine, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			if index == 1 {
				markerLine = epilogueLine
			}
		}
		token := markerTokenFromLine(markerLine)
		if token == "" {
			return
		}
		stdout, stderr, code, mode, closeShell := s.runCommand(body)
		if closeShell {
			return
		}
		if s.pty.Load() {
			// A real PTY merges both descriptors into the channel stream, so
			// standard error travels on the channel itself and one marker
			// line closes the job.
			if len(stderr) > 0 {
				if _, err := s.channel.Write(stderr); err != nil {
					return
				}
			}
			if len(stdout) > 0 {
				if _, err := s.channel.Write(stdout); err != nil {
					return
				}
			}
			if mode == markersStdoutOnly || mode == markersBoth {
				if _, err := io.WriteString(s.channel, token+":"+strconv.Itoa(code)+"\n"); err != nil {
					return
				}
			}
			continue
		}
		if len(stderr) > 0 {
			if _, err := s.channel.Stderr().Write(stderr); err != nil {
				return
			}
		}
		if len(stdout) > 0 {
			if _, err := s.channel.Write(stdout); err != nil {
				return
			}
		}
		if mode == markersStdoutOnly || mode == markersBoth {
			marker := token + ":" + strconv.Itoa(code) + "\n"
			if mode == markersBoth {
				if _, err := io.WriteString(s.channel.Stderr(), marker); err != nil {
					return
				}
			}
			if _, err := io.WriteString(s.channel, marker); err != nil {
				return
			}
		}
	}
}

type markerMode int

const (
	markersBoth markerMode = iota
	markersStdoutOnly
	markersNone
)

func (s *serverSession) runCommand(body string) (stdout, stderr []byte, code int, mode markerMode, closeShell bool) {
	trimmed := strings.TrimSpace(body)
	firstLine, _, _ := strings.Cut(trimmed, "\n")
	fields := strings.Fields(firstLine)
	if len(fields) == 0 {
		return nil, nil, 0, markersBoth, false
	}
	switch fields[0] {
	case "pwd":
		return []byte(s.cwd + "\n"), nil, 0, markersBoth, false
	case "cd":
		argument := shellLiteral(strings.TrimSpace(strings.TrimPrefix(firstLine, "cd")), s.env)
		if argument == "" || argument == "/nonexistent" {
			return nil, []byte("cd: " + argument + ": No such file or directory\n"), 1, markersBoth, false
		}
		if strings.HasPrefix(argument, "/") {
			s.cwd = argument
		} else {
			s.cwd = strings.TrimRight(s.cwd, "/") + "/" + argument
		}
		return nil, nil, 0, markersBoth, false
	case "export":
		argument := shellLiteral(strings.TrimSpace(strings.TrimPrefix(firstLine, "export")), s.env)
		if name, value, ok := strings.Cut(argument, "="); ok {
			s.env[name] = value
		}
		return nil, nil, 0, markersBoth, false
	case "echo":
		argument := shellLiteral(strings.TrimSpace(strings.TrimPrefix(firstLine, "echo")), s.env)
		return []byte(argument + "\n"), nil, 0, markersBoth, false
	case "printf":
		argument := shellLiteral(strings.TrimSpace(strings.TrimPrefix(firstLine, "printf")), s.env)
		return []byte(printfEscapes(argument)), nil, 0, markersBoth, false
	case "emit-out":
		out, _ := hex.DecodeString(fieldAt(fields, 1))
		return out, nil, 0, markersBoth, false
	case "emit-err":
		errOut, _ := hex.DecodeString(fieldAt(fields, 1))
		codeValue, _ := strconv.Atoi(fieldAt(fields, 2))
		return nil, errOut, codeValue, markersBoth, false
	case "emit-both":
		out, _ := hex.DecodeString(fieldAt(fields, 1))
		errOut, _ := hex.DecodeString(fieldAt(fields, 2))
		return out, errOut, 0, markersBoth, false
	case "emit-big":
		count, _ := strconv.Atoi(fieldAt(fields, 1))
		return patternBytes(count), nil, 0, markersBoth, false
	case "body-len":
		return []byte(strconv.Itoa(len(body)) + "\n"), nil, 0, markersBoth, false
	case "emit-body":
		return []byte(body), nil, 0, markersBoth, false
	case "tag":
		name := fieldAt(fields, 1)
		s.server.recordCommand(name)
		return []byte(name + "\n"), nil, 0, markersBoth, false
	case "sleep":
		milliseconds, _ := strconv.Atoi(fieldAt(fields, 1))
		time.Sleep(time.Duration(milliseconds) * time.Millisecond)
		return nil, nil, 0, markersBoth, false
	case "sleep-emit":
		milliseconds, _ := strconv.Atoi(fieldAt(fields, 1))
		out, _ := hex.DecodeString(fieldAt(fields, 2))
		time.Sleep(time.Duration(milliseconds) * time.Millisecond)
		return out, nil, 0, markersBoth, false
	case "exit":
		codeValue, _ := strconv.Atoi(fieldAt(fields, 1))
		return nil, nil, codeValue, markersBoth, false
	case "no-stderr-marker":
		return []byte("partial\n"), nil, 0, markersStdoutOnly, false
	case "close-shell":
		return nil, nil, 0, markersNone, true
	case "env-dump":
		var builder strings.Builder
		fmt.Fprintf(&builder, "PWD=%s\n", s.cwd)
		for name, value := range s.env {
			fmt.Fprintf(&builder, "%s=%s\n", name, value)
		}
		return []byte(builder.String()), nil, 0, markersBoth, false
	}
	return nil, nil, 0, markersBoth, false
}

func fieldAt(fields []string, index int) string {
	if index < len(fields) {
		return fields[index]
	}
	return ""
}

func markerTokenFromLine(line string) string {
	arguments := singleQuotedArguments(line)
	if len(arguments) < 3 {
		return ""
	}
	token := arguments[1] + arguments[2]
	if !strings.HasPrefix(token, markerPrefix) {
		return ""
	}
	return token
}

func singleQuotedArguments(line string) []string {
	var out []string
	for index := 0; index < len(line); index++ {
		if line[index] != '\'' {
			continue
		}
		rest := line[index+1:]
		end := strings.IndexByte(rest, '\'')
		if end < 0 {
			break
		}
		out = append(out, rest[:end])
		index += end + 1
	}
	return out
}

// shellLiteral evaluates the literal/expansion subset the fixture shell needs.
func shellLiteral(value string, env map[string]string) string {
	var builder strings.Builder
	for index := 0; index < len(value); index++ {
		switch value[index] {
		case '\'':
			end := strings.IndexByte(value[index+1:], '\'')
			if end < 0 {
				return builder.String()
			}
			builder.WriteString(value[index+1 : index+1+end])
			index += end + 1
		case '"':
			end := strings.IndexByte(value[index+1:], '"')
			if end < 0 {
				return builder.String()
			}
			builder.WriteString(expandVariables(value[index+1:index+1+end], env))
			index += end + 1
		case '\\':
			if index+1 < len(value) {
				builder.WriteByte(value[index+1])
				index++
			}
		default:
			if value[index] == '$' {
				expanded, consumed := expandVariable(value[index:], env)
				builder.WriteString(expanded)
				index += consumed - 1
				continue
			}
			builder.WriteByte(value[index])
		}
	}
	return builder.String()
}

func expandVariables(value string, env map[string]string) string {
	var builder strings.Builder
	for index := 0; index < len(value); index++ {
		if value[index] != '$' {
			builder.WriteByte(value[index])
			continue
		}
		expanded, consumed := expandVariable(value[index:], env)
		builder.WriteString(expanded)
		index += consumed - 1
	}
	return builder.String()
}

func expandVariable(value string, env map[string]string) (string, int) {
	if len(value) < 2 {
		return "$", 1
	}
	if value[1] == '{' {
		end := strings.IndexByte(value[2:], '}')
		if end < 0 {
			return value[:2], 2
		}
		name := value[2 : 2+end]
		return env[name], 2 + end + 1
	}
	end := 1
	for end < len(value) && (value[end] == '_' || (value[end] >= 'a' && value[end] <= 'z') || (value[end] >= 'A' && value[end] <= 'Z') || (value[end] >= '0' && value[end] <= '9')) {
		end++
	}
	if end == 1 {
		return "$", 1
	}
	return env[value[1:end]], end
}

func printfEscapes(value string) string {
	var builder strings.Builder
	for index := 0; index < len(value); index++ {
		if value[index] != '\\' || index+1 >= len(value) {
			builder.WriteByte(value[index])
			continue
		}
		index++
		switch value[index] {
		case 'n':
			builder.WriteByte('\n')
		case 't':
			builder.WriteByte('\t')
		case 'r':
			builder.WriteByte('\r')
		case '\\':
			builder.WriteByte('\\')
		default:
			builder.WriteByte(value[index])
		}
	}
	return builder.String()
}

func patternBytes(count int) []byte {
	out := make([]byte, count)
	for index := range out {
		out[index] = byte(index*31 + 7)
	}
	return out
}
