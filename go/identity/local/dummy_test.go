package local

import (
	"testing"

	"github.com/davcs86/homelab-node-kit/go/internal/kittest"
)

func TestDummyHashIsBuiltWithTheSource(t *testing.T) {
	db, _ := kittest.Open(t)
	if s := NewSource(db); s.dummy == "" {
		t.Fatal("the unknown-username hash is not built when the source is constructed")
	}
}
