package input

import (
	"math"
	"testing"
)

func TestAcceptChunkShape(t *testing.T) {
	cases := []struct {
		offset, length, accepted, size, chunk int64
		ok                                    bool
		next                                  int64
	}{
		{0, 4, 0, 10, 4, true, 4},
		{4, 4, 4, 10, 4, true, 8},
		{8, 2, 8, 10, 4, true, 10},
		{0, 2, 0, 10, 4, false, 0},
		{0, 5, 0, 10, 4, false, 0},
		{0, 4, 0, 4, 4, true, 4},
		{0, 0, 0, 0, 4, false, 0},
		{4, 4, 0, 10, 4, false, 0},
		{0, 0, 0, 10, 4, false, 0},
		{-1, 4, 0, 10, 4, false, 0},
		{0, -1, 0, 10, 4, false, 0},
	}
	for _, tc := range cases {
		next, err := acceptChunk(tc.offset, tc.length, tc.accepted, tc.size, tc.chunk)
		if tc.ok {
			if err != nil || next != tc.next {
				t.Fatalf("acceptChunk(%+v) = %d, %v", tc, next, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("acceptChunk(%+v) accepted", tc)
		}
	}
}

func FuzzChunkShape(f *testing.F) {
	f.Add(int64(0), int64(4), int64(0), int64(10), int64(4))
	f.Add(int64(8), int64(2), int64(8), int64(10), int64(4))
	f.Add(int64(0), int64(0), int64(0), int64(0), int64(1))
	f.Add(int64(-1), int64(4), int64(0), int64(10), int64(4))
	f.Fuzz(func(t *testing.T, offset, length, accepted, size, chunk int64) {
		if chunk <= 0 || size < 0 {
			return
		}
		next, err := acceptChunk(offset, length, accepted, size, chunk)
		if err != nil {
			return
		}
		if offset != accepted {
			t.Fatalf("accepted non-contiguous chunk: offset %d accepted %d", offset, accepted)
		}
		if length <= 0 {
			t.Fatalf("accepted empty chunk")
		}
		if offset > math.MaxInt64-length || next != offset+length {
			t.Fatalf("overflowing next offset: %d + %d", offset, length)
		}
		if next > size {
			t.Fatalf("accepted overrun: next %d size %d", next, size)
		}
		want := size - offset
		if want > chunk {
			want = chunk
		}
		if length != want {
			t.Fatalf("accepted wrong chunk length: %d want %d", length, want)
		}
	})
}
