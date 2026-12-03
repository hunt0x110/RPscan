// Package integrity verifies WordPress core file checksums. A mismatch means
// "differs from the official distribution", not "malware".
package integrity

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const DefaultBaseURL = "https://api.wordpress.org/core/checksums/1.0/"

type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

type Client struct {
	BaseURL   string
	HTTP      Doer
	Now       func() time.Time
	UserAgent string
}

func New() *Client {
	return &Client{
		BaseURL:   DefaultBaseURL,
		HTTP:      &http.Client{Timeout: 30 * time.Second},
		Now:       time.Now,
		UserAgent: "RPscan/0.1 (+https://github.com/hunt0x110)",
	}
}

// CoreChecksums fetches the official md5 map for a core version and locale.
func (c *Client) CoreChecksums(ctx context.Context, version, locale string) (map[string]string, error) {
	if strings.TrimSpace(version) == "" {
		return nil, fmt.Errorf("integrity: version is required")
	}
	if locale == "" {
		locale = "en_US"
	}
	base, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/") + "/")
	if err != nil {
		return nil, err
	}
	q := base.Query()
	q.Set("version", version)
	q.Set("locale", locale)
	base.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	doer := c.HTTP
	if doer == nil {
		doer = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := doer.Do(req)
	if err != nil {
		return nil, fmt.Errorf("integrity: request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("integrity: HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Checksums map[string]string `json:"checksums"`
		Error     string            `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("integrity: invalid JSON: %w", err)
	}
	if payload.Error != "" {
		return nil, fmt.Errorf("integrity: %s", payload.Error)
	}
	if len(payload.Checksums) == 0 {
		return nil, fmt.Errorf("integrity: checksum response contained no checksums")
	}
	return payload.Checksums, nil
}

// Result summarizes a comparison against the official checksums.
type Result struct {
	Checked  int
	Modified []string
	Missing  []string
	Skipped  int
}

// Verify compares files under root with the official md5 map.
func Verify(root string, checksums map[string]string) Result {
	var res Result
	paths := make([]string, 0, len(checksums))
	for p := range checksums {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, rel := range paths {
		if !relevant(rel) {
			res.Skipped++
			continue
		}
		full, ok := safeJoin(root, rel)
		if !ok {
			res.Skipped++
			continue
		}
		info, err := os.Lstat(full)
		if err != nil || !info.Mode().IsRegular() {
			res.Missing = append(res.Missing, rel)
			continue
		}
		sum, err := md5File(full)
		if err != nil {
			res.Skipped++
			continue
		}
		res.Checked++
		if !strings.EqualFold(sum, checksums[rel]) {
			res.Modified = append(res.Modified, rel)
		}
	}
	return res
}

// relevant limits work to core-distributed paths; wp-content is site data.
func relevant(rel string) bool {
	rel = filepath.ToSlash(rel)
	if strings.HasPrefix(rel, "wp-content/") || strings.HasPrefix(rel, "wp-config") {
		return false
	}
	return strings.HasPrefix(rel, "wp-admin/") || strings.HasPrefix(rel, "wp-includes/") ||
		!strings.Contains(rel, "/")
}

func safeJoin(root, rel string) (string, bool) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", false
	}
	candidate := filepath.Join(absRoot, clean)
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		// The file may legitimately be missing. Resolve the deepest existing
		// parent so a symlinked parent cannot escape the root.
		parent := filepath.Dir(candidate)
		for {
			resolvedParent, perr := filepath.EvalSymlinks(parent)
			if perr == nil {
				suffix, rerr := filepath.Rel(parent, candidate)
				if rerr != nil {
					return "", false
				}
				resolved = filepath.Join(resolvedParent, suffix)
				break
			}
			next := filepath.Dir(parent)
			if next == parent {
				return "", false
			}
			parent = next
		}
	}
	relCheck, err := filepath.Rel(realRoot, resolved)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", false
	}
	return resolved, true
}

func md5File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	const maxHashBytes = int64(64 * 1024 * 1024)
	if info.Size() > maxHashBytes {
		return "", fmt.Errorf("file is larger than the %d-byte hash limit", maxHashBytes)
	}
	h := md5.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
