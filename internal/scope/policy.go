package scope

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// File is a parsed scope file (scope.v1).
type File struct {
	Version    int        `yaml:"version" json:"version"`
	Engagement Engagement `yaml:"engagement" json:"engagement"`
	Targets    []Target   `yaml:"targets" json:"targets"`
	Policy     Policy     `yaml:"policy" json:"policy"`
}

type Engagement struct {
	Name                   string    `yaml:"name" json:"name"`
	AuthorizationReference string    `yaml:"authorization_reference" json:"authorization_reference"`
	ExpiresAt              time.Time `yaml:"expires_at" json:"expires_at"`
	LabMode                bool      `yaml:"lab_mode" json:"lab_mode"`
}

type Target struct {
	BaseURL          string   `yaml:"base_url" json:"base_url"`
	AllowedHosts     []string `yaml:"allowed_hosts" json:"allowed_hosts"`
	AllowedPrefixes  []string `yaml:"allowed_path_prefixes" json:"allowed_path_prefixes"`
	MaxRequests      int      `yaml:"max_requests" json:"max_requests"`
	MaxResponseBytes int64    `yaml:"max_response_bytes" json:"max_response_bytes"`
	AllowPassiveScan bool     `yaml:"allow_passive_scan" json:"allow_passive_scan"`
	AllowLocalAudit  bool     `yaml:"allow_local_audit" json:"allow_local_audit"`
}

type Policy struct {
	AllowRedirectsSameHost    bool `yaml:"allow_redirects_same_host" json:"allow_redirects_same_host"`
	MaxRedirects              int  `yaml:"max_redirects" json:"max_redirects"`
	AllowExternalAssetFetch   bool `yaml:"allow_external_asset_fetch" json:"allow_external_asset_fetch"`
	AllowStateChangingMethods bool `yaml:"allow_state_changing_methods" json:"allow_state_changing_methods"`
	AllowPrivateTargets       bool `yaml:"allow_private_targets" json:"allow_private_targets"`
}

// Parse decodes a scope file strictly: unknown fields are errors, matching the
// JSON schema's additionalProperties=false.
func Parse(data []byte) (*File, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("scope file is empty")
		}
		return nil, fmt.Errorf("invalid scope YAML: %w", err)
	}
	return &f, nil
}

func Load(path string) (*File, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	f, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// Validate enforces every rule that must hold before any network activity.
func (f *File) Validate(now time.Time) error {
	if f.Version != 1 {
		return Violationf("scope_version", "unsupported scope version %d (expected 1)", f.Version)
	}
	if strings.TrimSpace(f.Engagement.Name) == "" {
		return Violationf("engagement_name", "engagement.name is required")
	}
	if strings.TrimSpace(f.Engagement.AuthorizationReference) == "" {
		return Violationf("authorization_reference", "engagement.authorization_reference is required")
	}
	if f.Engagement.ExpiresAt.IsZero() {
		return Violationf("expires_at", "engagement.expires_at is required (RFC3339)")
	}
	if !f.Engagement.ExpiresAt.After(now) {
		return Violationf("expired", "engagement expired at %s", f.Engagement.ExpiresAt.Format(time.RFC3339))
	}
	if len(f.Targets) == 0 {
		return Violationf("no_targets", "scope must define at least one target")
	}
	if f.Policy.MaxRedirects < 0 || f.Policy.MaxRedirects > 5 {
		return Violationf("max_redirects", "policy.max_redirects must be between 0 and 5")
	}
	for i, t := range f.Targets {
		base, err := Normalize(t.BaseURL)
		if err != nil {
			return Violationf("target_base_url", "targets[%d].base_url: %v", i, err)
		}
		if len(t.AllowedHosts) == 0 {
			return Violationf("allowed_hosts", "targets[%d].allowed_hosts must not be empty", i)
		}
		baseHost := strings.ToLower(base.Hostname())
		found := false
		for _, h := range t.AllowedHosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				return Violationf("allowed_hosts", "targets[%d].allowed_hosts contains an empty host", i)
			}
			if h == baseHost {
				found = true
			}
		}
		if !found {
			return Violationf("base_not_allowed", "targets[%d].base_url host %q is not in allowed_hosts", i, baseHost)
		}
		if len(t.AllowedPrefixes) == 0 {
			return Violationf("path_prefixes", "targets[%d].allowed_path_prefixes must not be empty", i)
		}
		for _, p := range t.AllowedPrefixes {
			if !strings.HasPrefix(p, "/") {
				return Violationf("path_prefixes", "targets[%d] prefix %q must start with '/'", i, p)
			}
			if strings.Contains(p, "..") {
				return Violationf("path_prefixes", "targets[%d] prefix %q must not contain '..'", i, p)
			}
		}
		if t.MaxRequests < 1 || t.MaxRequests > 100 {
			return Violationf("max_requests", "targets[%d].max_requests must be between 1 and 100", i)
		}
		if t.MaxResponseBytes < 1024 || t.MaxResponseBytes > 8388608 {
			return Violationf("max_response_bytes", "targets[%d].max_response_bytes must be between 1024 and 8388608", i)
		}
		if !t.AllowPassiveScan && !t.AllowLocalAudit {
			return Violationf("target_capability", "targets[%d] allows neither passive scan nor local audit", i)
		}
	}
	if f.Policy.AllowStateChangingMethods {
		return Violationf("state_changing", "policy.allow_state_changing_methods must be false; RPscan is passive-only")
	}
	if f.Policy.AllowPrivateTargets && !f.Engagement.LabMode {
		return Violationf("lab_mode", "policy.allow_private_targets requires engagement.lab_mode=true")
	}
	return nil
}

// Match returns the target that authorizes rawURL for the given mode.
func (f *File) Match(rawURL string, mode string) (*Target, *url.URL, error) {
	u, err := Normalize(rawURL)
	if err != nil {
		return nil, nil, err
	}
	for i := range f.Targets {
		t := &f.Targets[i]
		if mode == "passive" && !t.AllowPassiveScan {
			continue
		}
		if mode == "local-audit" && !t.AllowLocalAudit {
			continue
		}
		if err := t.Authorize(u); err != nil {
			continue
		}
		return t, u, nil
	}
	return nil, nil, Violationf("out_of_scope", "%s is not authorized by any target in this scope", StripQueryValues(rawURL))
}

// Authorize checks scheme, host and path prefix for one URL.
func (t *Target) Authorize(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return Violationf("scheme_not_allowed", "scheme %q is not allowed", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	ok := false
	for _, h := range t.AllowedHosts {
		if strings.ToLower(strings.TrimSpace(h)) == host {
			ok = true
			break
		}
	}
	if !ok {
		return Violationf("host_not_allowed", "host %q is not in allowed_hosts", host)
	}
	// Ports must be the scheme default or the base URL's explicit port.
	base, err := Normalize(t.BaseURL)
	if err == nil {
		basePort := base.Port()
		p := u.Port()
		if p != "" && p != basePort {
			return Violationf("port_not_allowed", "port %q is not authorized for this target", p)
		}
	}
	for _, prefix := range t.AllowedPrefixes {
		if PathWithinPrefix(prefix, u.Path) {
			return nil
		}
	}
	return Violationf("path_not_allowed", "path %q is outside the allowed prefixes", u.Path)
}
