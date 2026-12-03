// Package versioncmp compares WordPress-style version strings without assuming
// strict SemVer. The provider's own operator semantics are interpreted by the
// caller; this package only orders versions deterministically.
package versioncmp

import (
	"errors"
	"strings"
)

var ErrUnparseable = errors.New("unparseable version")

// Compare returns -1 if a < b, 0 if equal, 1 if a > b.
func Compare(a, b string) (int, error) {
	pa, err := parse(a)
	if err != nil {
		return 0, err
	}
	pb, err := parse(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(pa.nums) || i < len(pb.nums); i++ {
		var x, y int
		if i < len(pa.nums) {
			x = pa.nums[i]
		}
		if i < len(pb.nums) {
			y = pb.nums[i]
		}
		if x != y {
			if x < y {
				return -1, nil
			}
			return 1, nil
		}
	}
	// A pre-release (beta, rc, alpha, dev, ...) sorts before the release.
	return comparePrerelease(pa.pre, pb.pre), nil
}

type parsed struct {
	nums []int
	pre  []preToken
}

type preToken struct {
	value   string
	number  int
	numeric bool
}

func comparePrerelease(a, b []preToken) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 {
		return 1
	}
	if len(b) == 0 {
		return -1
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		if i >= len(a) {
			return -1
		}
		if i >= len(b) {
			return 1
		}
		if cmp := compareToken(a[i], b[i]); cmp != 0 {
			return cmp
		}
	}
	return 0
}

func compareToken(a, b preToken) int {
	if a.numeric && b.numeric {
		if a.number < b.number {
			return -1
		}
		if a.number > b.number {
			return 1
		}
		return 0
	}
	if a.numeric != b.numeric {
		if a.numeric {
			return -1 // SemVer: numeric identifiers have lower precedence
		}
		return 1
	}
	ra, rb := preRank(a.value), preRank(b.value)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return strings.Compare(a.value, b.value)
}

func preRank(value string) int {
	switch strings.ToLower(value) {
	case "dev", "snapshot":
		return 0
	case "alpha", "a":
		return 1
	case "beta", "b":
		return 2
	case "rc", "pre", "preview":
		return 3
	case "pl", "p", "patch":
		return 5
	default:
		return 4
	}
}

func parse(v string) (parsed, error) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	if v == "" {
		return parsed{}, ErrUnparseable
	}
	if len(v) > 64 {
		return parsed{}, ErrUnparseable
	}
	var p parsed
	// Build metadata does not affect precedence.
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	main := v
	if i := strings.IndexByte(main, '-'); i >= 0 {
		p.pre = tokenizePrerelease(main[i+1:])
		main = main[:i]
	}
	main = strings.ReplaceAll(main, "_", ".")
	// 1.2.3.4 style, plus things like "6.4" and "5.8.2.1".
	for _, seg := range strings.Split(main, ".") {
		if seg == "" {
			return parsed{}, ErrUnparseable
		}
		n := 0
		for _, r := range seg {
			if r < '0' || r > '9' {
				return parsed{}, ErrUnparseable
			}
			n = n*10 + int(r-'0')
			if n > 1_000_000 {
				return parsed{}, ErrUnparseable
			}
		}
		p.nums = append(p.nums, n)
	}
	if len(p.nums) == 0 {
		return parsed{}, ErrUnparseable
	}
	return p, nil
}

func tokenizePrerelease(value string) []preToken {
	value = strings.ReplaceAll(value, "_", ".")
	var out []preToken
	for i := 0; i < len(value); {
		start := i
		digit := value[i] >= '0' && value[i] <= '9'
		if digit {
			for i < len(value) && value[i] >= '0' && value[i] <= '9' {
				i++
			}
			n := 0
			for _, r := range value[start:i] {
				n = n*10 + int(r-'0')
				if n > 1_000_000 {
					n = 1_000_000
				}
			}
			out = append(out, preToken{number: n, numeric: true})
			continue
		}
		for i < len(value) && !(value[i] >= '0' && value[i] <= '9') {
			if value[i] == '.' || value[i] == '-' || value[i] == '_' {
				if i == start {
					i++
					start = i
					continue
				}
				break
			}
			i++
		}
		if i > start {
			out = append(out, preToken{value: strings.ToLower(value[start:i])})
		}
		if i < len(value) && (value[i] == '.' || value[i] == '-' || value[i] == '_') {
			i++
		}
	}
	return out
}

// MajorMinor returns the first two numeric components, used to build a
// conservative branch comparison when a full version is unavailable.
func MajorMinor(v string) (string, bool) {
	p, err := parse(v)
	if err != nil || len(p.nums) < 2 {
		return "", false
	}
	return strings.Join([]string{itoa(p.nums[0]), itoa(p.nums[1])}, "."), true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
