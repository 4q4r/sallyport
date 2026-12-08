// rle_test.go
package core

import (
	"fmt"
	"strconv"
	"testing"
)

func BenchmarkDecompress3(b *testing.B) {
	input := []byte{
		192, 44, 200, 8, 132, 200, 8, 200, 8, 200, 8, 200, 8, 0, 19, 132, 232, 8, 12, 50, 142, 66, 77, 58, 208, 59, 225, 25, 1, 0, 0, 0, 0, 0, 0, 0, 132, 139, 33, 142, 66, 142, 66, 142, 66, 208, 59, 4, 43, 1, 0, 0, 0, 0, 0, 0, 0, 132, 203, 41, 142, 66, 142, 66, 142, 66, 208, 59, 96, 0, 1, 0, 0, 0, 0, 0, 0, 0, 132, 9, 17, 142, 66, 142, 66, 142, 66, 208, 59, 230, 27, 1, 0, 0, 0, 0, 0, 0, 0, 132, 200, 8, 9, 17, 139, 33, 74, 25, 243, 133, 14, 200, 8, 132, 200, 8, 200, 8, 200, 8, 200, 8,
	}
	dst := make([]uint8, 64*64*3)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		DecompressInto(input, dst, 64, 64, 3)
	}
}

func TestSum(t *testing.T) {
	input := []byte{
		192, 44, 200, 8, 132, 200, 8, 200, 8, 200, 8, 200, 8, 0, 19, 132, 232, 8, 12, 50, 142, 66, 77, 58, 208, 59, 225, 25, 1, 0, 0, 0, 0, 0, 0, 0, 132, 139, 33, 142, 66, 142, 66, 142, 66, 208, 59, 4, 43, 1, 0, 0, 0, 0, 0, 0, 0, 132, 203, 41, 142, 66, 142, 66, 142, 66, 208, 59, 96, 0, 1, 0, 0, 0, 0, 0, 0, 0, 132, 9, 17, 142, 66, 142, 66, 142, 66, 208, 59, 230, 27, 1, 0, 0, 0, 0, 0, 0, 0, 132, 200, 8, 9, 17, 139, 33, 74, 25, 243, 133, 14, 200, 8, 132, 200, 8, 200, 8, 200, 8, 200, 8,
	}
	out := Decompress(input, 64, 64, 3)
	fmt.Println(string(out))
}

func TestDecompressIntoRejectsDimensionsOutsideImagePolicy(t *testing.T) {
	if got := DecompressInto([]byte{0}, nil, MaxRDPImageWidth+1, 1, 4); got != nil {
		t.Fatalf("unsupported bitmap dimensions produced %d output bytes", len(got))
	}
}

func TestDecompressIntoRejectsDimensionOverflowOn32Bit(t *testing.T) {
	if strconv.IntSize != 32 {
		t.Skip("wire dimensions overflow int only on 32-bit targets")
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("invalid bitmap dimensions panicked before rejection: %v", recovered)
		}
	}()
	if got := DecompressInto(nil, nil, 65_535, 65_535, 4); got != nil {
		t.Fatalf("overflowing bitmap dimensions produced %d output bytes", len(got))
	}
}
