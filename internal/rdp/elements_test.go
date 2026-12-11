package rdp

import (
	"image"
	"strings"
	"testing"
)

func TestClickTarget(t *testing.T) {
	resolve := func(i int) (image.Point, error) { return image.Pt(i*10, i*20), nil }
	cases := []struct {
		args    arguments
		want    image.Point
		wantErr string
	}{
		{arguments{"x": 5.0, "y": 6.0}, image.Pt(5, 6), ""},
		{arguments{"element": 3.0}, image.Pt(30, 60), ""},
		{arguments{"element": 3.0, "x": 1.0}, image.Point{}, "not both"},
		{arguments{"x": 1.0}, image.Point{}, "give x and y"},
		{arguments{}, image.Point{}, "give x and y"},
	}
	for _, tc := range cases {
		got, err := clickTarget(tc.args, resolve)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("clickTarget(%v) error = %v, want %q", tc.args, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("clickTarget(%v) = %v, %v; want %v", tc.args, got, err, tc.want)
		}
	}
}

func TestElementCenterUsesTheLatestListing(t *testing.T) {
	store := &elementStore{}
	if _, err := store.center(1); err == nil || !strings.Contains(err.Error(), "Snapshot first") {
		t.Fatalf("lookup before any listing gave %v", err)
	}
	store.remember([]uiElement{
		{Index: 1, Class: "Button", Text: "OK", Rect: image.Rect(10, 10, 30, 20)},
		{Index: 2, Class: "Edit", Rect: image.Rect(0, 100, 200, 120)},
	})
	if at, err := store.center(2); err != nil || at != image.Pt(100, 110) {
		t.Fatalf("element 2 = %v, %v", at, err)
	}
	if _, err := store.center(9); err == nil || !strings.Contains(err.Error(), "listed 2") {
		t.Fatalf("missing element gave %v", err)
	}
}

// A negative max_elements is a caller error, not a slice-bounds panic. The
// regression this pins: the check must run against a non-empty element list
// before the slice expression, so the panic is reachable only before the fix.
func TestLimitElementsRejectsNegativeBudget(t *testing.T) {
	elements := []uiElement{{Index: 1}, {Index: 2}}
	if _, err := limitElements(elements, -1); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("negative max_elements gave %v, want a clear caller error", err)
	}
	if got, err := limitElements(elements, 1); err != nil || len(got) != 1 || got[0].Index != 1 {
		t.Fatalf("limitElements(2, 1) = %v, %v", got, err)
	}
	if got, err := limitElements(elements, 0); err != nil || len(got) != 0 {
		t.Fatalf("limitElements(2, 0) = %v, %v", got, err)
	}
	if got, err := limitElements(elements, 5); err != nil || len(got) != 2 {
		t.Fatalf("limitElements(2, 5) = %v, %v", got, err)
	}
}
