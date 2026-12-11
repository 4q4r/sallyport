package rdp

import (
	"encoding/binary"
	"testing"
)

// FuzzWireFrameLength drives both frame-length parsers with hostile 32-bit
// lengths. The invariant: an oversized header fails closed, an accepted body
// is within the 64 MiB bound, and no input panics or over-reads.
func FuzzWireFrameLength(f *testing.F) {
	for _, n := range []uint32{0, 1, 4, 32, 64 << 10, 64<<20 - 1, 64 << 20, 0x7fffffff, 0x80000000, 0xffffffff} {
		seed := make([]byte, wireHeaderBytes)
		binary.LittleEndian.PutUint32(seed, n)
		f.Add(seed)
	}
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		var dec wireDecoder
		if err := dec.push(data); err == nil {
			for {
				msg, ok := dec.next()
				if !ok {
					break
				}
				if err := msg.validate(); err != nil {
					t.Fatalf("an accepted frame is invalid: %v", err)
				}
			}
		}

		var legacy frameBodies
		bodies, err := legacy.push(data)
		if err != nil {
			return
		}
		for _, body := range bodies {
			if len(body) > maxRPCFrame {
				t.Fatalf("the legacy reader returned a %d byte body", len(body))
			}
		}
	})
}

// FuzzWireDecodeBody feeds arbitrary bodies to the strict v1 decoder: anything
// it accepts must satisfy the per-kind field table and every bound.
func FuzzWireDecodeBody(f *testing.F) {
	f.Add([]byte(`{"version":1,"kind":"hello","build":"x","agent_generation":"g"}`))
	f.Add([]byte(`{"version":1,"kind":"hello","build":"x"}`))
	f.Add([]byte(`{"version":1,"kind":"chunk","transfer_id":"t","direction":"upload","chunk":{"sequence":1,"block":0,"offset":0,"data":"YWJj","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}`))
	f.Add([]byte(`{"version":1,"kind":"chunk","transfer_id":"t","direction":"upload","chunk":{"sequence":1,"block":0,"offset":0,"data":"YWJj","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}`))
	f.Add([]byte(`{"version":2,"kind":"hello","build":"x","agent_generation":"g"}`))
	f.Add([]byte(`{"version":1,"kind":"unknown"}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, body []byte) {
		msg, err := decodeWireBody(body)
		if err != nil {
			return
		}
		if err := msg.validate(); err != nil {
			t.Fatalf("decodeWireBody accepted an invalid message: %v", err)
		}
		if len(msg.Arguments) > maxWireArgumentBytes {
			t.Fatalf("accepted %d argument bytes over the bound", len(msg.Arguments))
		}
		if msg.Chunk != nil && len(msg.Chunk.Data) > maxWireChunk {
			t.Fatalf("accepted a %d byte chunk over the bound", len(msg.Chunk.Data))
		}
	})
}

// FuzzDecodeInline bounds the inline alternative: a decoded payload never
// exceeds the size bound and never panics on mixed block shapes.
func FuzzDecodeInline(f *testing.F) {
	f.Add([]byte(`{"inline":[{"kind":"text","text":"hi","mime":"text/plain"}]}`))
	f.Add([]byte(`{"inline":[{"kind":"image","data":"YWJj","mime":"image/png"}],"is_error":true}`))
	f.Add([]byte(`{"inline":[{"kind":"other"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, raw []byte) {
		payload, err := decodeInline(raw)
		if err != nil {
			return
		}
		if len(raw) > maxInlineResultBytes {
			t.Fatalf("decoded a %d byte payload over the bound", len(raw))
		}
		// result() is the only consumer of the decoded shape; it must map
		// every accepted block without panicking.
		_ = payload.result()
	})
}
