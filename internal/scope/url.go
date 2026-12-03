package scope

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// Violation is a scope policy failure. CLI maps it to exit code 3.
type Violation struct {
	Code   string
	Reason string
}

func (v *Violation) Error() string { return "scope violation (" + v.Code + "): " + v.Reason }

func Violationf(code, format string, args ...any) *Violation {
	return &Violation{Code: code, Reason: fmt.Sprintf(format, args...)}
}

// Normalize parses and canonicalizes a target URL.
//
// It rejects userinfo, non-HTTP schemes, malformed ports, encoded path
// separators and dot segments, so that later prefix checks cannot be bypassed
// with alternative encodings.
func Normalize(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, Violationf("empty_url", "empty URL")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return nil, Violationf("control_char", "URL contains control characters")
		}
	}
	if strings.ContainsAny(raw, " \t\r\n\\") {
		return nil, Violationf("illegal_char", "URL contains whitespace or a backslash")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, Violationf("parse_error", "cannot parse URL: %v", err)
	}
	if !u.IsAbs() || u.Host == "" {
		return nil, Violationf("not_absolute", "URL must be absolute and include a host")
	}
	if u.User != nil {
		return nil, Violationf("userinfo", "URL must not contain userinfo credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, Violationf("scheme_not_allowed", "scheme %q is not allowed (only http and https)", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, Violationf("empty_host", "URL has an empty host")
	}
	if strings.ContainsAny(host, "\\/") {
		return nil, Violationf("illegal_host", "host contains an illegal character")
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, Violationf("invalid_port", "port %q is not valid", port)
		}
		if (scheme == "http" && p == 80) || (scheme == "https" && p == 443) {
			port = ""
		}
	}
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") || strings.Contains(esc, "%00") {
		return nil, Violationf("encoded_separator", "path contains an encoded separator or NUL byte")
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if strings.Contains(p, "\x00") {
		return nil, Violationf("illegal_path", "path contains a NUL byte")
	}
	for _, seg := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
		if seg == ".." {
			return nil, Violationf("dot_segment", "path contains a '..' segment")
		}
	}
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}

	hostport := host
	if port != "" {
		hostport = net.JoinHostPort(host, port)
	}
	return &url.URL{Scheme: scheme, Host: hostport, Path: p, RawQuery: u.RawQuery}, nil
}

// URLKey returns a stable comparison key for loop detection.
func URLKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	q := u.Query()
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.Path + "?" + q.Encode()
}

// StripQueryValues removes values of sensitive-looking query parameters.
func StripQueryValues(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	changed := false
	for k := range q {
		if sensitiveParam(k) {
			q.Set(k, "[REDACTED]")
			changed = true
		}
	}
	if !changed {
		return raw
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func sensitiveParam(k string) bool {
	lk := strings.ToLower(k)
	for _, s := range []string{"token", "key", "apikey", "api_key", "password", "passwd", "secret", "session", "nonce", "auth"} {
		if strings.Contains(lk, s) {
			return true
		}
	}
	return false
}

// PathWithinPrefix reports whether p is inside prefix at a path boundary.
func PathWithinPrefix(prefix, p string) bool {
	if prefix == "" {
		prefix = "/"
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	prefix = path.Clean(prefix)
	p = path.Clean(p)
	if prefix == "/" {
		return true
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}
