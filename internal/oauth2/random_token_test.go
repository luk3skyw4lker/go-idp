package oauth2

import (
	"errors"
	"testing"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

func TestRandomToken_PanicsWhenRandFails(t *testing.T) {
	orig := randReader
	randReader = failingReader{}
	t.Cleanup(func() { randReader = orig })

	defer func() {
		if recover() == nil {
			t.Fatal("expected randomToken to panic when crypto/rand fails")
		}
	}()
	tok := randomToken(16)
	t.Fatalf("randomToken returned %q instead of panicking", tok)
}
