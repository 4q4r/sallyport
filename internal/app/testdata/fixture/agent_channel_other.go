//go:build !windows

// Test-only fixture build of the non-Windows agent-channel adapter. Gate
// scripts apply this file with `go test -overlay` over
// internal/rdp/agent_channel_other.go, so the production sources keep the
// permanent unsupported-platform adapter and no production artifact contains
// this replacement. There is no runtime test flag and no exported production
// factory.
package rdp

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

var (
	fixtureOpenerMu sync.Mutex
	fixtureOpener   func(string) (io.ReadWriteCloser, error)
	fixtureOpens    atomic.Int64
	fixtureLastMu   sync.Mutex
	fixtureLast     string
)

// FixtureAgentSetOpener installs the controlled opener the fixture adapter
// uses. It exists only in the fixture build selected by the gate overlay.
func FixtureAgentSetOpener(open func(string) (io.ReadWriteCloser, error)) {
	fixtureOpenerMu.Lock()
	fixtureOpener = open
	fixtureOpenerMu.Unlock()
	fixtureOpens.Store(0)
	fixtureLastMu.Lock()
	fixtureLast = ""
	fixtureLastMu.Unlock()
}

// FixtureAgentOpenCount reports how many native opens the service attempted.
func FixtureAgentOpenCount() int64 { return fixtureOpens.Load() }

// FixtureAgentLastName reports the channel name of the last open attempt.
func FixtureAgentLastName() string {
	fixtureLastMu.Lock()
	defer fixtureLastMu.Unlock()
	return fixtureLast
}

// openAgentChannel is the fixture replacement of the production non-Windows
// adapter. Production returns a permanent unsupported-platform error here.
func openAgentChannel(name string) (io.ReadWriteCloser, error) {
	fixtureOpens.Add(1)
	fixtureLastMu.Lock()
	fixtureLast = name
	fixtureLastMu.Unlock()
	fixtureOpenerMu.Lock()
	open := fixtureOpener
	fixtureOpenerMu.Unlock()
	if open == nil {
		return nil, errors.New("fixture agent channel: no controlled opener installed")
	}
	return open(name)
}
