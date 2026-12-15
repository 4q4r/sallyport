package rdp

import (
	"context"
	"errors"
	"fmt"
	"image"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	json "encoding/json/v2"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/grdp/plugin/drdynvc"
	"github.com/4q4r/sallyport/internal/rdpdr"
)

const (
	agentUNCPath        = `\\tsclient\` + driveName
	agentExeName        = "win-rdp-mcp.exe"
	agentConfigName     = "agent.toml"
	agentStartWait      = 30 * time.Second
	agentReattachWait   = 15 * time.Second
	agentAdoptWait      = 2 * time.Second
	driveAcceptWait     = 60 * time.Second
	runDialogSettle     = 1200 * time.Millisecond
	runDialogTries      = 3
	screenCheckWait     = 3 * time.Second
	screenCheckInterval = 100 * time.Millisecond
)

var errAgentChannelClosed = errors.New("the in-session agent's channel closed")

type agentLink struct {
	build   string
	enabled []string

	mu      sync.Mutex
	current *agentConn
	changed chan struct{}
}

func newAgentLink(build string, enabled []string) *agentLink {
	return &agentLink{build: build, enabled: enabled, changed: make(chan struct{})}
}

func (l *agentLink) Process([]byte) {}

func (l *agentLink) NewChannelHandler() drdynvc.DvcChannelHandler {
	return &agentConn{link: l, pending: map[string]chan rpcMessage{}}
}

func (l *agentLink) broadcastLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *agentLink) connection() *agentConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.current
}

func (l *agentLink) attach(c *agentConn, version string) {
	l.mu.Lock()
	previous := l.current
	l.current = c
	l.broadcastLocked()
	l.mu.Unlock()
	logf("agent %s connected over the %s channel", version, agentChannelName)
	if previous != nil && previous != c {
		// The replaced stream's association is dead: retire it and fail its v1
		// transfers instead of letting stale ids look live.
		previous.invalidateWire()
		previous.retire()
	}
}

func (l *agentLink) detach(c *agentConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.current == c {
		l.current = nil
		l.broadcastLocked()
	}
}

func (l *agentLink) dropAll() {
	if c := l.connection(); c != nil {
		c.OnChannelClosed()
	}
}

func (l *agentLink) wait(ctx context.Context, timeout time.Duration) (*agentConn, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		l.mu.Lock()
		current, changed := l.current, l.changed
		l.mu.Unlock()
		if current != nil {
			return current, nil
		}
		select {
		case <-changed:
		case <-timer.C:
			return nil, fmt.Errorf("the in-session agent did not connect within %s", timeout)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// waitDetached waits for the agent to detach from the link, bounded by timeout.
// It reports whether no agent is attached any more.
func (l *agentLink) waitDetached(timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		l.mu.Lock()
		current, changed := l.current, l.changed
		l.mu.Unlock()
		if current == nil {
			return true
		}
		select {
		case <-changed:
		case <-timer.C:
			return false
		}
	}
}

type agentConn struct {
	link *agentLink

	sendMu sync.Mutex
	send   func([]byte)

	mu      sync.Mutex
	bodies  frameBodies
	pending map[string]chan rpcMessage
	closed  bool

	// wire is the IF-1 v1 session probed over the same channel. It is nil
	// until a managed call needs it, and it is invalidated with the channel so
	// no association outlives the stream that admitted it.
	wireMu    sync.Mutex
	wire      *wireClient
	wireReady chan struct{}
	wireErr   error
}

func (c *agentConn) SetSendFunc(f func([]byte)) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.send = f
}

func (c *agentConn) OnChannelCreated() {}

func (c *agentConn) OnChannelClosed() {
	c.mu.Lock()
	c.closed = true
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()
	c.wireMu.Lock()
	wire := c.wire
	c.wire = nil
	c.wireErr = errAgentChannelClosed
	c.wireMu.Unlock()
	if wire != nil {
		wire.close(errAgentChannelClosed)
	}
	c.link.detach(c)
}

// invalidateWire retires the v1 association of this stream before a
// replacement is attached. No transfer, upload or task resumes on the old one.
func (c *agentConn) invalidateWire() {
	c.wireMu.Lock()
	wire := c.wire
	c.wire = nil
	c.wireErr = errAgentChannelClosed
	c.wireMu.Unlock()
	if wire != nil {
		wire.close(errAgentChannelClosed)
	}
}

// wireSession returns the v1 client bound to this stream, or nil while the
// stream speaks only the legacy protocol.
func (c *agentConn) wireSession() *wireClient {
	c.wireMu.Lock()
	defer c.wireMu.Unlock()
	return c.wire
}

func (c *agentConn) Process(data []byte) {
	c.mu.Lock()
	bodies, err := c.bodies.push(data)
	c.mu.Unlock()
	if err != nil {
		slog.Error("agent channel: dropping undecodable data", "err", err)
		return
	}
	for _, body := range bodies {
		v1, classErr := wireBodyVersion(body)
		if classErr != nil {
			slog.Error("agent channel: dropping an undecodable frame", "err", classErr)
			return
		}
		if v1 {
			c.handleWireBody(body)
			continue
		}
		msg, decodeErr := decodeLegacyBody(body)
		if decodeErr != nil {
			slog.Error("agent channel: dropping undecodable data", "err", decodeErr)
			continue
		}
		switch msg.Kind {
		case rpcHello:
			if msg.Build != c.link.build {
				logf("retiring an agent of another build (%s, version %s); this controller pushes %s", msg.Build, msg.Version, c.link.build)
				c.retire()
				continue
			}
			if err := c.write(rpcMessage{Kind: rpcConfigure, Enabled: c.link.enabled}); err != nil {
				slog.Error("agent channel: configuring the agent", "err", err)
				continue
			}
			c.link.attach(c, msg.Version)
		case rpcResult:
			c.deliver(msg)
		default:
			slog.Warn("agent channel: unexpected message", "kind", msg.Kind)
		}
	}
}

func (c *agentConn) deliver(msg rpcMessage) {
	c.mu.Lock()
	ch, ok := c.pending[msg.ID]
	delete(c.pending, msg.ID)
	c.mu.Unlock()
	if !ok {
		slog.Warn("agent channel: result for an unknown call", "id", msg.ID)
		return
	}
	ch <- msg
}

func (c *agentConn) write(msg rpcMessage) error {
	frame, err := encodeFrame(msg)
	if err != nil {
		return err
	}
	return c.writeRaw(frame)
}

// writeRaw sends one already-framed body under the channel's single send lock.
func (c *agentConn) writeRaw(frame []byte) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.send == nil {
		return errAgentChannelClosed
	}
	c.send(frame)
	return nil
}

// agentFrameWriter adapts the channel to the v1 client's frame sink. The v1
// writer hands it complete frames, so raw and legacy sends share one lock.
type agentFrameWriter struct{ c *agentConn }

func (w agentFrameWriter) Write(p []byte) (int, error) {
	if err := w.c.writeRaw(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *agentConn) handleWireBody(body []byte) {
	msg, err := decodeWireBody(body)
	if err != nil {
		slog.Error("agent channel: dropping an undecodable v1 frame", "err", err)
		c.invalidateWire()
		return
	}
	c.wireMu.Lock()
	client := c.wire
	c.wireMu.Unlock()
	if client == nil {
		slog.Warn("agent channel: a v1 frame arrived without a probed session", "kind", msg.Kind)
		return
	}
	client.dispatch(msg)
}

// ensureWire probes the IF-1 v1 session on this channel exactly once. A status
// frame with an unknown operation is a harmless probe: an older agent ignores
// the unknown kind, so mixed builds fall back to the legacy path without side
// effects. A newer agent announces itself on the first v1 frame.
func (c *agentConn) ensureWire(timeout time.Duration, controllerGeneration contract.Generation, maxUploads int) (*wireClient, error) {
	c.wireMu.Lock()
	if c.wireReady != nil {
		ready, client := c.wireReady, c.wire
		c.wireMu.Unlock()
		<-ready
		c.wireMu.Lock()
		err := c.wireErr
		c.wireMu.Unlock()
		if err != nil {
			return nil, err
		}
		return client, nil
	}
	if c.closedSnapshot() {
		c.wireMu.Unlock()
		return nil, errAgentChannelClosed
	}
	ready := make(chan struct{})
	client := newWireClient(agentFrameWriter{c: c}, maxUploads)
	c.wireReady = ready
	c.wire = client
	c.wireMu.Unlock()

	go func() {
		err := c.probeWire(client, timeout, controllerGeneration)
		c.wireMu.Lock()
		c.wireErr = err
		if err != nil && c.wire == client {
			c.wire = nil
		}
		c.wireMu.Unlock()
		close(ready)
	}()
	<-ready
	c.wireMu.Lock()
	err := c.wireErr
	c.wireMu.Unlock()
	if err != nil {
		return nil, err
	}
	return client, nil
}

func (c *agentConn) closedSnapshot() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *agentConn) probeWire(client *wireClient, timeout time.Duration, controllerGeneration contract.Generation) error {
	probeID, err := newCallID()
	if err != nil {
		return err
	}
	probeTransfer, err := newCallID()
	if err != nil {
		return err
	}
	if err := client.send(wireMessage{
		Version:     wireVersionNumber,
		Kind:        wireStatus,
		OperationID: contract.OperationID(probeID),
		TransferID:  contract.TransferID(probeTransfer),
	}); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = wireRequestTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	hello, err := client.awaitHello(ctx)
	if err != nil {
		return fmt.Errorf("the agent did not answer the rdpvc handshake: %w", err)
	}
	if hello.Build != c.link.build {
		return fmt.Errorf("the agent build %q does not match the pinned build %q", hello.Build, c.link.build)
	}
	if hello.AgentGeneration == "" {
		return errors.New("the agent announced no generation")
	}
	tools := make([]contract.ToolName, 0, len(c.link.enabled))
	for _, source := range c.link.enabled {
		if name, ok := sourceToContract[source]; ok {
			tools = append(tools, name)
		}
	}
	slices.Sort(tools)
	payload, err := json.Marshal(wireConfigurePayload{Tools: tools})
	if err != nil {
		return err
	}
	return client.send(wireMessage{
		Version:              wireVersionNumber,
		Kind:                 wireConfigure,
		ControllerGeneration: controllerGeneration,
		Arguments:            payload,
	})
}

func (c *agentConn) retire() {
	if err := c.write(rpcMessage{Kind: rpcBye}); err != nil {
		slog.Warn("agent channel: retiring an agent", "err", err)
	}
}

// sendBye sends one bye frame without letting a stalled transport hold the
// caller: the write runs in its own goroutine and is abandoned on timeout,
// where the transport close that teardown always performs unblocks it. It
// reports whether the send completed within the budget.
func (c *agentConn) sendBye(timeout time.Duration) bool {
	bye := func() {
		if err := c.write(rpcMessage{Kind: rpcBye}); err != nil {
			logf("retiring the in-session agent: %v", err)
		}
	}
	if client := c.wireSession(); client != nil {
		bye = func() {
			if err := client.send(wireMessage{Version: wireVersionNumber, Kind: wireBye}); err != nil {
				logf("retiring the in-session agent: %v", err)
			}
		}
	}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		bye()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-sent:
		return true
	case <-timer.C:
		return false
	}
}

func (c *agentConn) request(ctx context.Context, msg rpcMessage, what string) (rpcMessage, error) {
	id, err := newCallID()
	if err != nil {
		return rpcMessage{}, err
	}
	msg.ID = id
	reply := make(chan rpcMessage, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return rpcMessage{}, errAgentChannelClosed
	}
	c.pending[id] = reply
	c.mu.Unlock()

	if err := c.write(msg); err != nil {
		c.forget(id)
		return rpcMessage{}, err
	}
	select {
	case res, ok := <-reply:
		if !ok {
			return rpcMessage{}, fmt.Errorf("%w while %s was running, so its result was lost", errAgentChannelClosed, what)
		}
		return res, nil
	case <-ctx.Done():
		c.forget(id)
		return rpcMessage{}, ctx.Err()
	}
}

func (c *agentConn) call(ctx context.Context, name string, args map[string]any) (toolResult, error) {
	res, err := c.request(ctx, rpcMessage{Kind: rpcCall, Name: name, Arguments: args}, name)
	if err != nil {
		return toolResult{}, err
	}
	return toolResult{Content: res.Content, IsError: res.IsError}, nil
}

func (c *agentConn) elementCenter(ctx context.Context, index int) (image.Point, error) {
	res, err := c.request(ctx, rpcMessage{Kind: rpcElement, Index: index}, "the element lookup")
	if err != nil {
		return image.Point{}, err
	}
	if res.IsError {
		return image.Point{}, errors.New(firstText(res.Content))
	}
	return image.Pt(res.X, res.Y), nil
}

func (c *agentConn) copyFile(ctx context.Context, tool, src, dst string) (int64, error) {
	res, err := c.request(ctx, rpcMessage{Kind: rpcCopyFile, Name: tool, Text: src, Path: dst}, tool)
	if err != nil {
		return 0, err
	}
	if res.IsError {
		return 0, errors.New(firstText(res.Content))
	}
	return res.Bytes, nil
}

func (c *agentConn) restoreClipboard(ctx context.Context, text string) error {
	res, err := c.request(ctx, rpcMessage{Kind: rpcRestoreClipboard, Text: text}, "the clipboard restore")
	if err != nil {
		return err
	}
	if res.IsError {
		return errors.New(firstText(res.Content))
	}
	return nil
}

func (c *agentConn) forget(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, id)
}

type agentProxy struct {
	session  *rdpSession
	agentExe string
	enabled  map[string]bool
	link     *agentLink

	launchMu      sync.Mutex
	everConnected bool
	adoptChecked  bool
	failedLaunch  bool

	// wire is an in-package test seam only: production probes the live channel
	// through session/link, while a focused fixture can supply one wire client
	// without a real RDP session. It is never set by production code.
	wire *wireClient

	// acceptDrive is an in-package test seam only: production leaves it nil
	// and launch waits on the session's real redirected drive, while a focused
	// fixture can supply acceptance without a live RDP session. It is never
	// set by production code.
	acceptDrive func(context.Context, *rdpdr.Drive) error
}

func newAgentProxy(session *rdpSession, agentExe string, enabled map[string]bool) (*agentProxy, error) {
	f, err := os.Open(agentExe)
	if err != nil {
		return nil, fmt.Errorf("opening the agent binary: %w", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			logf("closing agent binary: %v", err)
		}
	}()
	build, err := buildIDOf(f)
	if err != nil {
		return nil, err
	}
	return &agentProxy{session: session, agentExe: agentExe, enabled: enabled, link: newAgentLink(build, toolNames(enabled))}, nil
}

func (p *agentProxy) ready() bool { return p.link.connection() != nil }

const runDialogMaxChars = 259

// agentConfigTOML is the staged minimal agent configuration: every setting
// uses its documented default, so the file carries no credentials or targets.
const agentConfigTOML = "# Sallyport in-session agent: every setting uses its documented default.\n"

func stageAgentConfig(dir string) error {
	if dir == "" {
		return errors.New("no redirected drive directory to stage the agent configuration into")
	}
	dst := filepath.Join(dir, agentConfigName)
	if err := os.WriteFile(dst, []byte(agentConfigTOML), 0o600); err != nil {
		return fmt.Errorf("staging the agent configuration %s onto the redirected drive: %w", dst, err)
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return fmt.Errorf("restricting the staged agent configuration %s: %w", dst, err)
	}
	return nil
}

func (p *agentProxy) launchCommand() string {
	exe := agentUNCPath + `\` + agentExeName
	cfg := agentUNCPath + `\` + agentConfigName
	return `cmd /c ` + exe + ` agent -transport rdpvc -build ` + p.link.build + ` -config ` + cfg
}

// wireSession probes and reuses the IF-1 v1 association of the current agent
// channel. A legacy agent answers with no hello, so the probe fails once after
// the handshake budget and every later managed candidate falls back without
// repeating the wait.
func (p *agentProxy) wireSession(ctx context.Context, timeout time.Duration, generation contract.Generation, maxUploads int) (*wireClient, error) {
	if p == nil {
		return nil, errors.New("the agent proxy is absent")
	}
	if p.wire != nil {
		if p.wire.isClosed() {
			return nil, errAgentChannelClosed
		}
		return p.wire, nil
	}
	if p.session == nil || p.link == nil {
		return nil, errors.New("the agent proxy has no live session")
	}
	conn, err := p.connection(ctx)
	if err != nil {
		return nil, err
	}
	return conn.ensureWire(timeout, generation, maxUploads)
}

func (p *agentProxy) connection(ctx context.Context) (*agentConn, error) {
	p.session.mu.Lock()
	err := p.session.ensureConnected(ctx)
	p.session.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if c := p.link.connection(); c != nil {
		return c, nil
	}

	p.launchMu.Lock()
	defer p.launchMu.Unlock()
	if c := p.link.connection(); c != nil {
		return c, nil
	}
	switch {
	case p.everConnected:
		if c, err := p.link.wait(ctx, agentReattachWait); err == nil {
			return c, nil
		}
		logf("the in-session agent did not come back within %s; launching it again", agentReattachWait)
	case !p.adoptChecked:
		p.adoptChecked = true
		if c, err := p.link.wait(ctx, agentAdoptWait); err == nil {
			p.everConnected = true
			return c, nil
		}
	}
	p.session.mu.Lock()
	userClipboard := p.session.conn.remoteClipboardText()
	p.session.mu.Unlock()
	if err := p.launch(ctx, p.failedLaunch); err != nil {
		p.failedLaunch = true
		return nil, err
	}
	c, err := p.link.wait(ctx, agentStartWait)
	if err != nil {
		p.failedLaunch = true
		return nil, fmt.Errorf("%w (the Run-dialog launch failed, or Defender blocked the agent)", err)
	}
	p.everConnected, p.failedLaunch = true, false
	if err := c.restoreClipboard(ctx, userClipboard); err != nil {
		logf("could not restore the session clipboard after launching the agent: %v", err)
	}
	return c, nil
}

// stageAgentForLaunch copies the agent binary and stages its minimal
// configuration onto the redirected drive, returning the Run-dialog command.
func (p *agentProxy) stageAgentForLaunch() (string, error) {
	dir := p.session.workdir
	if dir == "" {
		return "", errors.New("no redirected drive directory to stage the agent onto")
	}
	dst := filepath.Join(dir, agentExeName)
	if err := copyFile(p.agentExe, dst); err != nil {
		return "", fmt.Errorf("staging the agent %s onto the redirected drive: %w", p.agentExe, err)
	}
	if err := stageAgentConfig(dir); err != nil {
		return "", err
	}
	return p.launchCommand(), nil
}

func (p *agentProxy) launch(ctx context.Context, dismissLeftovers bool) error {
	acceptCtx, cancel := context.WithTimeout(ctx, driveAcceptWait)
	var err error
	if p.acceptDrive != nil {
		err = p.acceptDrive(acceptCtx, p.session.drive)
	} else {
		err = p.session.drive.WaitAccepted(acceptCtx)
	}
	cancel()
	if err != nil {
		return fmt.Errorf("the session did not accept the redirected drive within %s (is drive redirection disabled on the target?): %w", driveAcceptWait, err)
	}
	launch, err := p.stageAgentForLaunch()
	if err != nil {
		return err
	}

	logf("launching the agent in the session: %s", launch)
	_, err = p.session.withInput(ctx, func(in *desktopInput) (toolResult, error) {
		var err error
		for try := range runDialogTries {
			err = p.runInSession(ctx, in, launch, dismissLeftovers || try > 0)
			if !errors.Is(err, errRunDialogNotShown) {
				break
			}
		}
		return toolResult{}, err
	})
	if err != nil {
		return fmt.Errorf("launching the agent through the Run dialog: %w", err)
	}
	return nil
}

var (
	errRunDialogNotShown = errors.New("the Run dialog did not come up in front after Win+R (another window kept focus, or a Run dialog was already open), so nothing was pasted")
	errPasteMissedRunBox = errors.New("the pasted command did not appear in the Run dialog, so Enter was not pressed")
)

func (p *agentProxy) runInSession(ctx context.Context, in *desktopInput, command string, dismissLeftovers bool) error {
	conn := p.session.conn
	area := runDialogArea(p.session.size.width, p.session.size.height)
	settle := func() { conn.waitQuiet(ctx, captureQuiet, runDialogSettle, false) }
	if dismissLeftovers {
		painted := conn.lastPaint.Load()
		if err := in.press(keyEsc); err != nil {
			return err
		}
		conn.waitPaintAfter(ctx, painted, runDialogSettle)
		settle()
	}

	beforeRun := conn.capture()
	if err := in.press(keyWin, keyR); err != nil {
		return err
	}
	_, change := awaitScreen(ctx, conn, beforeRun, area, screenChange.dialogAppeared)
	if !change.dialogAppeared() {
		return fmt.Errorf("%w [%s]", errRunDialogNotShown, change)
	}
	settle()
	beforePaste := conn.capture()

	if err := in.paste(ctx, command); err != nil {
		return err
	}
	if _, change := awaitScreen(ctx, conn, beforePaste, area, screenChange.landedInside); !change.landedInside() {
		return fmt.Errorf("%w [%s]", errPasteMissedRunBox, change)
	}
	settle()
	if err := in.press(keyDel); err != nil {
		return err
	}
	return in.press(keyEnter)
}

func (p *agentProxy) transfer(ctx context.Context, tool string, args arguments) (toolResult, error) {
	local, err := filepath.Abs(args.stringOr("local_path", ""))
	if err != nil {
		return toolResult{}, fmt.Errorf("resolving local_path: %w", err)
	}
	target := args.stringOr("path", "")
	if tool == "FileUpload" && args.has("data_base64") {
		return toolResult{}, errors.New("give either local_path or data_base64, not both")
	}
	conn, err := p.connection(ctx)
	if err != nil {
		return toolResult{}, err
	}
	id, err := newCallID()
	if err != nil {
		return toolResult{}, err
	}
	staged := filepath.Join(p.session.workdir, "xfer-"+id)
	stagedUNC := agentUNCPath + `\xfer-` + id
	defer func() {
		if err := os.Remove(staged); err != nil && !errors.Is(err, os.ErrNotExist) {
			logf("removing staged transfer: %v", err)
		}
	}()
	if tool == "FileUpload" {
		if _, err := copyFileSized(local, staged); err != nil {
			return toolResult{}, fmt.Errorf("reading %s: %w", local, err)
		}
		n, err := conn.copyFile(ctx, tool, stagedUNC, target)
		if err != nil {
			return toolResult{}, err
		}
		return textResult("Uploaded %s from %s to %s", humanBytes(n), local, target), nil
	}
	n, err := conn.copyFile(ctx, tool, target, stagedUNC)
	if err != nil {
		return toolResult{}, err
	}
	if _, err := copyFileCreatingDirs(staged, local); err != nil {
		return toolResult{}, fmt.Errorf("writing %s: %w", local, err)
	}
	return textResult("Downloaded %s from %s to %s", humanBytes(n), target, local), nil
}

func awaitScreen(ctx context.Context, conn *rdpConn, before *image.RGBA, area image.Rectangle, done func(screenChange) bool) (*image.RGBA, screenChange) {
	deadline := time.Now().Add(screenCheckWait)
	for {
		now := conn.capture()
		change := diffScreens(before, now, area)
		if done(change) || time.Now().After(deadline) || !sleepCtx(ctx, screenCheckInterval) {
			return now, change
		}
	}
}

func (p *agentProxy) call(ctx context.Context, name string, args map[string]any) (toolResult, error) {
	conn, err := p.connection(ctx)
	if err != nil {
		// Reaching the agent failed, so the call never left the controller and
		// the effect provably did not happen.
		return toolResult{}, declareUndelivered(err)
	}
	result, err := conn.call(ctx, name, args)
	if errors.Is(err, errAgentChannelClosed) {
		p.session.mu.Lock()
		if p.session.conn != nil && !p.session.conn.alive() {
			err = fmt.Errorf("%w: the RDP connection dropped (%s)", err, p.session.conn.exitReason())
		}
		p.session.mu.Unlock()
	}
	return result, err
}

func copyFile(src, dst string) error {
	_, err := copyFileSized(src, dst)
	return err
}

func copyFileCreatingDirs(src, dst string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	return copyFileSized(src, dst)
}

func copyFileSized(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err := in.Close(); err != nil {
			logf("closing copy source: %v", err)
		}
	}()
	tmp := dst + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if err != nil {
		return n, errors.Join(err, out.Close(), os.Remove(tmp))
	}
	if err := out.Close(); err != nil {
		return n, errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, dst); err != nil {
		return n, errors.Join(err, os.Remove(tmp))
	}
	return n, nil
}
