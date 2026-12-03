package redact_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hunt0x110/rpscan/internal/redact"
)

func TestStringRemovesCredentials(t *testing.T) {
	cases := []string{
		"Authorization: Bearer abc.def.ghi",
		"Cookie: session=VERY_SECRET; theme=dark",
		"token=VERY_SECRET&x=1",
		"api_key: VERY_SECRET",
		"user@example.test",
	}
	for _, input := range cases {
		cleaned, changed := redact.String(input)
		if !changed || strings.Contains(cleaned, "VERY_SECRET") || strings.Contains(cleaned, "abc.def.ghi") || strings.Contains(cleaned, "user@example.test") {
			t.Fatalf("redact.String(%q) = %q changed=%v", input, cleaned, changed)
		}
	}
}

func TestHeadersRedactsSensitiveValues(t *testing.T) {
	h := http.Header{
		"Authorization": {"Bearer secret"},
		"Set-Cookie":    {"session=secret"},
		"X-Test":        {"ok"},
	}
	out := redact.Headers(h)
	if out["authorization"] != "[REDACTED]" || out["set-cookie"] != "[REDACTED]" || out["x-test"] != "ok" {
		t.Fatalf("headers = %+v", out)
	}
}

func TestURLRemovesUserinfoAndSensitiveQuery(t *testing.T) {
	out := redact.URL("https://user:pass@example.test/path?token=SECRET&x=1")
	if strings.Contains(out, "user") || strings.Contains(out, "pass@") || strings.Contains(out, "SECRET") {
		t.Fatalf("URL not scrubbed: %s", out)
	}
}

func FuzzStringNeverPanics(f *testing.F) {
	for _, seed := range []string{"", "Bearer x", "token=secret", "normal text", "a@b.test"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		_, _ = redact.String(value)
	})
}
