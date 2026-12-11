package output

import (
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

var fuzzKey = [32]byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
}

const fuzzRef = contract.ResultRef("0123456789abcdef0123456789abcdef")

func FuzzCursorRoundTrip(f *testing.F) {
	f.Add(uint32(0), uint64(0))
	f.Add(uint32(1), uint64(1))
	f.Add(uint32(4294967295), uint64(18446744073709551615))
	f.Fuzz(func(t *testing.T, block uint32, seq uint64) {
		s := &Store{cursorKey: fuzzKey}
		token := s.cursorToken(fuzzRef, block, seq)
		if len(token) == 0 || len(token) > 192 {
			t.Fatalf("issued cursor length %d outside the contract bound", len(token))
		}
		for _, r := range token {
			if r < 0x21 || r > 0x7e {
				t.Fatalf("issued cursor contains non-printable ASCII %q", r)
			}
		}
		got, err := s.parseCursor(token)
		if err != nil {
			t.Fatalf("issued cursor does not parse: %v", err)
		}
		if got.ref != fuzzRef || got.block != block || got.seq != seq {
			t.Fatalf("round trip = %+v, want block %d seq %d", got, block, seq)
		}
	})
}

func FuzzParseCursor(f *testing.F) {
	f.Add("")
	f.Add("AAAA")
	f.Add("!!!!")
	f.Add("0123456789abcdef0123456789abcdef")
	f.Fuzz(func(t *testing.T, token string) {
		if len(token) > 4096 {
			return
		}
		s := &Store{cursorKey: fuzzKey}
		// Parsing untrusted input must never panic or accept a token the
		// store did not issue for the encoded binding.
		if got, err := s.parseCursor(contract.Cursor(token)); err == nil {
			if got.ref == "" && got.block == 0 && got.seq == 0 {
				return
			}
			reissued := s.cursorToken(got.ref, got.block, got.seq)
			if reissued != contract.Cursor(token) {
				t.Fatalf("accepted a token that is not the canonical encoding")
			}
		}
	})
}

func FuzzChargeFormula(f *testing.F) {
	f.Add(int64(0), int64(0), int64(0), int64(0))
	f.Add(int64(16), int64(10), int64(0), int64(0))
	f.Add(int64(64), int64(48), int64(0), int64(0))
	f.Add(int64(16), int64(16), int64(10), int64(5))
	f.Fuzz(func(t *testing.T, accepted, acked, reserved, unremoved int64) {
		if accepted < 0 || acked < 0 || acked > accepted || reserved < 0 || unremoved < 0 || unremoved > acked {
			return
		}
		charge := chargeFor(reserved, accepted, acked, unremoved)
		if charge < 0 {
			t.Fatalf("negative charge %d", charge)
		}
		// The charge is at most everything the block can still occupy.
		if max := reserved + accepted + unremoved; charge > max {
			t.Fatalf("charge %d exceeds bound %d", charge, max)
		}
		// Charge never falls below the bytes physically retained.
		if retained := accepted - acked + unremoved; charge < retained {
			t.Fatalf("charge %d below retained bytes %d", charge, retained)
		}
	})
}
