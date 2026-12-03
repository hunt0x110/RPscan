// Package inventory extracts plugin, theme and core versions from asset paths
// that were actually observed. It never guesses slugs or probes directories.
package inventory

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/redact"
)

const Version = "1.0.0"

var (
	assetRe = regexp.MustCompile(`/wp-content/(plugins|themes)/([A-Za-z0-9][A-Za-z0-9._-]{0,99})/[^"'\s<>()]*`)
	verRe   = regexp.MustCompile(`[?&]ver=([0-9][0-9A-Za-z._-]*)`)
	coreRe  = regexp.MustCompile(`/wp-includes/[^"'\s<>()]*[?&]ver=([0-9]+\.[0-9]+(?:\.[0-9]+){0,2})`)
)

// Asset is one observed component reference.
type Asset struct {
	Kind    contracts.ComponentType
	Slug    string
	Version string
	URL     string
}

// Extract returns deduplicated assets found in HTML.
func Extract(body string) []Asset {
	seen := map[string]int{}
	var out []Asset
	add := func(kind contracts.ComponentType, slug, version, url string) {
		key := string(kind) + "|" + slug
		if idx, ok := seen[key]; ok {
			if out[idx].Version == "" && version != "" {
				out[idx].Version = version
			}
			return
		}
		seen[key] = len(out)
		out = append(out, Asset{Kind: kind, Slug: slug, Version: version, URL: url})
	}
	for _, m := range assetRe.FindAllStringSubmatch(body, -1) {
		full := m[0]
		kind := contracts.ComponentPlugin
		if m[1] == "themes" {
			kind = contracts.ComponentTheme
		}
		version := ""
		if v := verRe.FindStringSubmatch(full); len(v) == 2 {
			// ?ver= is a weak indicator: it can be a cache-buster or a
			// build hash, not the installed version.
			if looksLikeVersion(v[1]) {
				version = v[1]
			}
		}
		add(kind, strings.ToLower(m[2]), version, full)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Slug < out[j].Slug
	})
	return out
}

// CoreVersionFromAssets finds a core version from wp-includes asset queries.
func CoreVersionFromAssets(body string) string {
	if m := coreRe.FindStringSubmatch(body); len(m) == 2 {
		return m[1]
	}
	return ""
}

func looksLikeVersion(s string) bool {
	if s == "" || len(s) > 24 {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	first := parts[0]
	if first == "" {
		return false
	}
	for _, r := range first {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type Engine struct{}

func (e *Engine) Name() string    { return "wp-inventory" }
func (e *Engine) Version() string { return Version }
func (e *Engine) SupportedModes() []contracts.Mode {
	return []contracts.Mode{contracts.ModeRemotePassive}
}
func (e *Engine) RequiredCapabilities() []string { return []string{"http"} }

func (e *Engine) Run(ctx context.Context, in contracts.EngineInput) ([]contracts.FindingCandidate, error) {
	if in.Root == nil {
		return nil, errors.New("inventory: no root response")
	}
	body := string(in.Root.Body)
	assets := Extract(body)
	for _, a := range assets {
		excerpt := "observed asset path: " + redact.URL(in.Root.URL) + " -> " + redact.URL(a.URL)
		eid, err := in.Evidence.Record(ctx, contracts.Evidence{
			Kind:             contracts.EvidenceComponent,
			Source:           in.Root.URL,
			ObservedAt:       in.Now,
			Method:           "GET",
			Excerpt:          excerpt,
			RedactionApplied: true,
			Limitations:      []string{"public asset path observed in HTML; activation state is unknown"},
		})
		if err != nil {
			return nil, err
		}
		conf := contracts.ConfidenceUnknown
		evKind := "asset_path_without_version"
		lims := []string{"slug was observed in a public asset path; this does not prove the plugin is active"}
		if a.Version != "" {
			conf = contracts.ConfidenceLow
			evKind = "asset_query_ver"
			lims = append(lims, "version came from a ?ver= asset query, which may be a cache-buster or build hash")
		}
		in.Emit.AddComponent(contracts.Component{
			Type:                a.Kind,
			Slug:                a.Slug,
			Version:             a.Version,
			VersionConfidence:   conf,
			VersionEvidenceKind: evKind,
			InstalledState:      "observed_public_asset",
			ActiveState:         "unknown",
			EvidenceIDs:         []string{eid},
			Limitations:         lims,
		})
	}

	if v := CoreVersionFromAssets(body); v != "" {
		eid, err := in.Evidence.Record(ctx, contracts.Evidence{
			Kind:             contracts.EvidenceComponent,
			Source:           in.Root.URL,
			ObservedAt:       in.Now,
			Method:           "GET",
			Excerpt:          "wp-includes asset version query reported " + v,
			RedactionApplied: true,
			Limitations:      []string{"core version inferred from an asset query; medium confidence only"},
		})
		if err != nil {
			return nil, err
		}
		in.Emit.AddComponent(contracts.Component{
			Type:                contracts.ComponentCore,
			Name:                "WordPress",
			Version:             v,
			VersionConfidence:   contracts.ConfidenceMedium,
			VersionEvidenceKind: "wp_includes_asset_version",
			InstalledState:      "confirmed_installed",
			ActiveState:         "active",
			EvidenceIDs:         []string{eid},
			Limitations:         []string{"derived from an asset version query, not from the application"},
		})
	}
	return nil, nil
}
