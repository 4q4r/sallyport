package rdp

import (
	"errors"
	"fmt"
	"image"
	"sync"
)

// elementStore is one endpoint's snapshot element list. The endpoint already
// carries owner+target+connection identity; the generation guard invalidates
// the list whenever the desktop is reset, the session reconnects or a forced
// reconnect replaces the desktop.
type elementStore struct {
	mu   sync.Mutex
	list []uiElement
}

func (s *elementStore) remember(elements []uiElement) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append([]uiElement(nil), elements...)
}

// reset invalidates the list after a desktop change (disconnect, reconnect or
// a forced session replacement).
func (s *elementStore) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = nil
}

func (s *elementStore) center(index int) (image.Point, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.list) == 0 {
		return image.Point{}, errors.New("no elements have been listed yet; take a Snapshot first")
	}
	for _, el := range s.list {
		if el.Index == index {
			x, y := el.center()
			return image.Pt(x, y), nil
		}
	}
	return image.Point{}, fmt.Errorf("element %d is not in the latest Snapshot, which listed %d elements", index, len(s.list))
}

func clickTarget(args arguments, resolve func(int) (image.Point, error)) (image.Point, error) {
	if args.has("element") {
		if args.has("x") || args.has("y") {
			return image.Point{}, errors.New("give either element or x and y, not both")
		}
		return resolve(args.intOr("element", 0))
	}
	if !args.has("x") || !args.has("y") {
		return image.Point{}, errors.New("give x and y, or an element number from the latest Snapshot")
	}
	return image.Pt(args.intOr("x", 0), args.intOr("y", 0)), nil
}

// limitElements applies the caller's max_elements budget. A negative budget is
// a caller error rather than a slice-bounds panic, and the check runs against
// the real list before the slice expression.
func limitElements(elements []uiElement, maxElements int) ([]uiElement, error) {
	if maxElements < 0 {
		return nil, fmt.Errorf("max_elements must not be negative, got %d", maxElements)
	}
	if len(elements) > maxElements {
		return elements[:maxElements], nil
	}
	return elements, nil
}
