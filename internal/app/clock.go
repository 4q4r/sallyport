package app

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// randomBytes is the one production random source for generations, opaque
// identifiers and directory suffixes. A failing source never yields a
// fabricated value.
func randomBytes(size int) ([]byte, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("reading the system random source: %w", err)
	}
	return buf, nil
}

func randomHex(size int) (string, error) {
	buf, err := randomBytes(size)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// newGeneration returns one 32-lowercase-hex process generation.
func newGeneration() (contract.Generation, error) {
	value, err := randomHex(16)
	if err != nil {
		return "", err
	}
	return contract.Generation(value), nil
}

// newOpaqueID returns one 32-lowercase-hex opaque identifier.
func newOpaqueID() (string, error) {
	return randomHex(16)
}

// validBuildID accepts exactly the 16 hex characters the controller derives
// from the agent binary. The controller emits lowercase; either case decodes.
func validBuildID(value string) bool {
	if len(value) != 2*buildIDBytes {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == buildIDBytes
}

// buildIDBytes is the retained rdp agent binary digest width.
const buildIDBytes = 8

// systemClock is the production contract.Clock.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) NewTimer(after time.Duration) contract.Timer {
	return &systemTimer{timer: time.NewTimer(after)}
}

type systemTimer struct {
	timer *time.Timer
}

func (t *systemTimer) C() <-chan time.Time { return t.timer.C }

func (t *systemTimer) Stop() bool { return t.timer.Stop() }

// jitter returns a uniform value in [0, cap]. A failing random source falls
// back to the cap, which remains inside the consumer's allowed range.
func jitter(cap time.Duration) time.Duration {
	if cap <= 0 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return cap
	}
	value := binary.BigEndian.Uint64(buf[:])
	return time.Duration(value % uint64(cap))
}

// productionDialer is the shared transport dialer for SSH and the RDP fetch
// guard. Addresses are always vetted by the consumer before a call.
func productionDialer() *net.Dialer { return &net.Dialer{} }

// productionResolver is the shared DNS port. Consumers authorize the name and
// validate every returned address before dialing.
func productionResolver() *net.Resolver { return net.DefaultResolver }

// defaultRootDirectory creates the documented per-process private directory
// beneath the OS temporary root when the operator configured none.
func defaultRootDirectory(purpose string, generation contract.Generation) (string, error) {
	generationText := string(generation)
	if len(generationText) > 8 {
		generationText = generationText[:8]
	}
	suffix, err := randomHex(8)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("sallyport-%s-%s-%s", purpose, generationText, suffix))
	if !filepath.IsAbs(dir) {
		return "", errors.New("the OS temporary root is not an absolute path")
	}
	return dir, nil
}
