package output

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/4q4r/sallyport/internal/contract"
)

// Cursors are server-issued opaque tokens. The token carries only the result
// reference, block index and page sequence, protected by a process-local MAC.
// No representation of a file name, caller offset or filesystem path is
// exposed, and validation needs O(1) metadata rather than a replay cache.
const (
	cursorVersion = 1
	cursorPayload = 1 + 16 + 4 + 8
	cursorMAC     = 16
	cursorBytes   = cursorPayload + cursorMAC
)

var (
	errBadCursor = errors.New("invalid opaque cursor")
	cursorDomain = []byte("sallyport-output-cursor-v1")
)

type cursorInfo struct {
	ref   contract.ResultRef
	block uint32
	seq   uint64
}

func (s *Store) cursorToken(ref contract.ResultRef, block uint32, seq uint64) contract.Cursor {
	raw, err := hex.DecodeString(string(ref))
	if err != nil || len(raw) != 16 {
		return ""
	}
	payload := make([]byte, cursorPayload)
	payload[0] = cursorVersion
	copy(payload[1:17], raw)
	binary.BigEndian.PutUint32(payload[17:21], block)
	binary.BigEndian.PutUint64(payload[21:29], seq)
	mac := hmac.New(sha256.New, s.cursorKey[:])
	_, _ = mac.Write(cursorDomain)
	_, _ = mac.Write(payload)
	token := make([]byte, 0, cursorBytes)
	token = append(token, payload...)
	token = append(token, mac.Sum(nil)[:cursorMAC]...)
	return contract.Cursor(base64.RawURLEncoding.EncodeToString(token))
}

func (s *Store) parseCursor(token contract.Cursor) (cursorInfo, error) {
	var out cursorInfo
	if len(token) == 0 || len(token) > 192 {
		return out, errBadCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(token))
	if err != nil || len(raw) != cursorBytes || raw[0] != cursorVersion {
		return out, errBadCursor
	}
	payload := raw[:cursorPayload]
	mac := hmac.New(sha256.New, s.cursorKey[:])
	_, _ = mac.Write(cursorDomain)
	_, _ = mac.Write(payload)
	if subtle.ConstantTimeCompare(mac.Sum(nil)[:cursorMAC], raw[cursorPayload:]) != 1 {
		return out, errBadCursor
	}
	out.ref = contract.ResultRef(hex.EncodeToString(payload[1:17]))
	out.block = binary.BigEndian.Uint32(payload[17:21])
	out.seq = binary.BigEndian.Uint64(payload[21:29])
	return out, nil
}

// chargeFor is the one quota formula for a block. It charges the unread
// bytes, the still-unwritten initial reservation, and any consumed bytes
// whose segment removal failed. Once a byte is acknowledged its reservation
// share is released, so a full spool cannot deadlock at a short page boundary.
func chargeFor(reserved, accepted, acked, unremoved int64) int64 {
	unread := accepted - acked
	covered := accepted
	if acked > covered {
		covered = acked
	}
	unused := reserved - covered
	if unused < 0 {
		unused = 0
	}
	return unread + unused + unremoved
}
