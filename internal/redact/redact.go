// Package redact removes credentials and personal data from anything that can
// reach a log, an error message, evidence or a report.
package redact

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-wp-nonce":          true,
	"x-csrf-token":        true,
	"x-auth-token":        true,
	"www-authenticate":    true,
}

var patterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*`), `$1 [REDACTED]`},
	{regexp.MustCompile(`(?i)\b(token)\s+token=[^\s,;&"']+`), `token token=[REDACTED]`},
	{regexp.MustCompile(`(?i)\b(authorization|proxy-authorization)\s*:\s*[^\r\n]+`), `$1: [REDACTED]`},
	{regexp.MustCompile(`(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]+`), `$1: [REDACTED]`},
	{regexp.MustCompile(`(?i)\b(pass(?:word|wd)?|pwd|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|nonce|session|cookie|csrf|pskey)\b\s*[=:]\s*("[^"]*"|'[^']*'|[^\s,;&"'}]+)`), `$1=[REDACTED]`},
	{regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`), `[REDACTED_EMAIL]`},
}

// String scrubs a string. The boolean reports whether anything changed.
func String(s string) (string, bool) {
	out := s
	for _, p := range patterns {
		out = p.re.ReplaceAllString(out, p.repl)
	}
	return out, out != s
}

// Headers returns a sorted, scrubbed representation of response headers.
func Headers(h http.Header) map[string]string {
	if h == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		lk := strings.ToLower(k)
		if sensitiveHeaders[lk] {
			out[lk] = "[REDACTED]"
			continue
		}
		if lk == "location" || lk == "link" || lk == "content-security-policy" {
			joined := strings.Join(v, ", ")
			clean, _ := String(joined)
			out[lk] = clean
			continue
		}
		joined := strings.Join(v, ", ")
		clean, _ := String(joined)
		out[lk] = truncate(clean, 512)
	}
	return out
}

// HeaderExcerpt renders scrubbed headers as "name: value" lines.
func HeaderExcerpt(h http.Header) string {
	m := Headers(h)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(m[k])
	}
	return b.String()
}

// URL removes userinfo and redacts sensitive query parameter values.
func URL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[unparseable-url]"
	}
	u.User = nil
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "key") ||
			strings.Contains(lk, "password") || strings.Contains(lk, "secret") ||
			strings.Contains(lk, "session") || strings.Contains(lk, "nonce") {
			q.Set(k, "[REDACTED]")
		}
	}
	u.RawQuery = q.Encode()
	out := u.String()
	clean, _ := String(out)
	return clean
}

// Excerpt truncates and scrubs an evidence excerpt.
func Excerpt(s string, limit int) string {
	if limit <= 0 {
		limit = 4096
	}
	clean, _ := String(s)
	if len(clean) > limit {
		return clean[:limit] + "\n[truncated]"
	}
	return clean
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
