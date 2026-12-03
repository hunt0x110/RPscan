// Package connector talks to the optional RPscan Connector plugin running inside
// a WordPress installation. The connector is read-only: it collects evidence the
// site can see about itself and hands it to the local Go scanner for analysis.
package connector

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ErrTokenNotFound means no stored pairing exists for the requested site.
var ErrTokenNotFound = errors.New("connector: no pairing stored for that site")

// StoreVersion is the on-disk pairing store version.
const StoreVersion = 1

// Pairing is one site's stored connection material.
type Pairing struct {
	Site       string    `json:"site"`
	Token      string    `json:"token"`
	Label      string    `json:"label,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
}

// Store is the local pairing file. Tokens never appear in reports or URLs.
type Store struct {
	Version    int       `json:"version"`
	Connectors []Pairing `json:"connectors"`
}

// StorePath resolves the pairing store location.
func StorePath(env func(string) string) string {
	if p := strings.TrimSpace(env("RPSCAN_CONNECTOR_STORE")); p != "" {
		return p
	}
	if xdg := strings.TrimSpace(env("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "rpscan", "connectors.json")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "rpscan", "connectors.json")
	}
	return "rpscan-connectors.json"
}

// GenerateToken returns a 256-bit URL-safe token.
func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("connector: generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Fingerprint is a stable, non-secret identifier for a token, safe to display.
func Fingerprint(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])[:12]
}

// ValidateTokenShape rejects obviously malformed tokens before any network call.
func ValidateTokenShape(token string) error {
	t := strings.TrimSpace(token)
	if len(t) < 32 || len(t) > 128 {
		return fmt.Errorf("connector: token length %d is outside the accepted 32-128 range", len(t))
	}
	for _, r := range t {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			continue
		}
		return errors.New("connector: token contains characters outside the URL-safe alphabet")
	}
	return nil
}

// LoadStore reads the pairing store; a missing file is an empty store.
func LoadStore(path string) (Store, error) {
	store := Store{Version: StoreVersion}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return store, fmt.Errorf("connector: read store: %w", err)
	}
	if err := json.Unmarshal(data, &store); err != nil {
		return Store{Version: StoreVersion}, fmt.Errorf("connector: parse store: %w", err)
	}
	if store.Version != StoreVersion {
		return store, fmt.Errorf("connector: unsupported store version %d", store.Version)
	}
	return store, nil
}

// SaveStore writes the pairing store with owner-only permissions.
func SaveStore(path string, store Store) error {
	store.Version = StoreVersion
	sort.SliceStable(store.Connectors, func(i, j int) bool { return store.Connectors[i].Site < store.Connectors[j].Site })
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("connector: create store dir: %w", err)
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return fmt.Errorf("connector: encode store: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".connectors-*.json")
	if err != nil {
		return fmt.Errorf("connector: write store: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("connector: chmod store: %w", err)
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("connector: write store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("connector: sync store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("connector: close store: %w", err)
	}
	return os.Rename(name, path)
}

// NormalizeSite canonicalises a site URL for storage and comparison.
func NormalizeSite(site string) (string, error) {
	s := strings.TrimSpace(site)
	if s == "" {
		return "", errors.New("connector: site is required")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := ParseSite(s)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// Upsert adds or replaces the pairing for a site.
func (s *Store) Upsert(p Pairing) {
	key := strings.TrimRight(p.Site, "/")
	for i := range s.Connectors {
		if strings.TrimRight(s.Connectors[i].Site, "/") == key {
			s.Connectors[i] = p
			return
		}
	}
	s.Connectors = append(s.Connectors, p)
}

// Find returns the pairing for a site.
func (s Store) Find(site string) (Pairing, error) {
	key := strings.TrimRight(strings.TrimSpace(site), "/")
	for _, p := range s.Connectors {
		if strings.TrimRight(p.Site, "/") == key {
			return p, nil
		}
	}
	return Pairing{}, ErrTokenNotFound
}

// Remove deletes the pairing for a site and reports whether it existed.
func (s *Store) Remove(site string) bool {
	key := strings.TrimRight(strings.TrimSpace(site), "/")
	for i := range s.Connectors {
		if strings.TrimRight(s.Connectors[i].Site, "/") == key {
			s.Connectors = append(s.Connectors[:i], s.Connectors[i+1:]...)
			return true
		}
	}
	return false
}
