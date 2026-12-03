package scope_test

import (
	"testing"

	"github.com/hunt0x110/rpscan/internal/scope"
)

func FuzzNormalizeNeverPanics(f *testing.F) {
	for _, seed := range []string{
		"https://example.test/", "file:///etc/passwd", "https://user:pass@example.test/",
		"https://example.test/%2e%2e/x", "http://[::1]/", "not a url", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := scope.Normalize(raw)
		if err != nil {
			return
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			t.Fatalf("Normalize returned disallowed scheme %q", u.Scheme)
		}
		if u.User != nil {
			t.Fatal("Normalize returned userinfo")
		}
	})
}
