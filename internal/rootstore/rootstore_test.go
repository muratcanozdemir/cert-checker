package rootstore

import (
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Count(textproto, "\ntrust_anchors {"); len(s.Roots) != want {
		t.Fatalf("loaded %d roots, textproto lists %d", len(s.Roots), want)
	}
}
