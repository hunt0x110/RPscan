package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/analysis/semgrep"
	"github.com/hunt0x110/rpscan/internal/analyzer"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/evidence"
	"github.com/hunt0x110/rpscan/internal/id"
	"github.com/hunt0x110/rpscan/internal/integrity"
	"github.com/hunt0x110/rpscan/internal/report"
	"github.com/hunt0x110/rpscan/internal/validation"
)

var (
	versionRe        = regexp.MustCompile(`\$wp_version\s*=\s*['"]([0-9][0-9A-Za-z._-]*)['"]`)
	pluginNameRe     = regexp.MustCompile(`(?mi)^[\s/*#@]*Plugin Name:\s*(.+?)\s*$`)
	pluginVersionRe  = regexp.MustCompile(`(?mi)^[\s/*#@]*Version:\s*([0-9][0-9A-Za-z._-]*)\s*$`)
	themeNameRe      = regexp.MustCompile(`(?mi)^[\s/*#@]*Theme Name:\s*(.+?)\s*$`)
	themeVersionRe   = regexp.MustCompile(`(?mi)^[\s/*#@]*Version:\s*([0-9][0-9A-Za-z._-]*)\s*$`)
	localHeaderLimit = int64(16 * 1024)
)

// LocalOptions configures a local WordPress audit.
type LocalOptions struct {
	Root                 string
	Label                string // optional report label, e.g. the archive name
	AllowProviderNetwork bool
	SemgrepBinary        string
	SemgrepRules         string
	SkipSemgrep          bool
	Now                  func() time.Time
	Store                contracts.Store
	Progress             func(string)
}

// RunLocal audits a WordPress installation on disk.
func RunLocal(ctx context.Context, opts LocalOptions) (contracts.Report, error) {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	started := now()
	scanID := id.New("scan")
	rootLabel := filepath.Base(opts.Root)
	if strings.TrimSpace(opts.Label) != "" {
		rootLabel = strings.TrimSpace(opts.Label)
	}
	rep := contracts.Report{
		Scan: contracts.ScanInfo{
			ID:        scanID,
			StartedAt: started,
			Mode:      contracts.ModeLocalAudit,
			Target:    contracts.ReportTarget{Kind: "local", LocalRootLabel: rootLabel},
		},
		Tool: toolInfo(),
	}
	if opts.Progress == nil {
		opts.Progress = func(string) {}
	}

	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return rep, err
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return rep, fmt.Errorf("local root %q is not a readable directory", opts.Root)
	}

	rec := evidence.New()
	emit := analyzer.New()
	components, stats, err := scanTree(ctx, root, now, rec)
	if err != nil {
		return rep, err
	}
	for _, c := range components {
		emit.AddComponent(c)
	}

	coverage := []contracts.EngineCoverage{{
		EngineName: "local-inventory",
		Version:    "1.0.0",
		Status:     contracts.CoverageExecuted,
		Details: map[string]any{
			"php_files":     stats.phpFiles,
			"total_files":   stats.totalFiles,
			"symlink_skips": stats.symlinkSkips,
			"has_wpconfig":  stats.hasWpConfig,
			"plugin_dirs":   stats.pluginDirs,
			"theme_dirs":    stats.themeDirs,
		},
	}}

	// Static analysis with the user's own Semgrep, optional.
	var candidates []contracts.FindingCandidate
	if opts.SkipSemgrep {
		coverage = append(coverage, contracts.EngineCoverage{
			EngineName: "semgrep-local", Version: semgrep.Version,
			Status: contracts.CoverageSkipped, Details: map[string]any{"reason": "disabled by flag"},
		})
	} else {
		opts.Progress("running local static analysis")
		runner := &semgrep.Runner{Binary: opts.SemgrepBinary, RulesPath: opts.SemgrepRules}
		res := runner.Scan(ctx, root)
		cov := contracts.EngineCoverage{
			EngineName: "semgrep-local",
			Version:    res.Version,
			Status:     mapSemgrepStatus(res.Status),
			Details: map[string]any{
				"rules_hash": res.RulesHash,
				"php_files":  stats.phpFiles,
			},
		}
		if res.Status == "executed" {
			normalized, seeds := semgrep.Normalize(root, res.Findings, res.Version, res.RulesHash)
			ids, rerr := RecordSeeds(ctx, rec, seeds, now())
			if rerr != nil {
				return rep, rerr
			}
			for i := range normalized {
				if i < len(ids) {
					normalized[i].EvidenceIDs = []string{ids[i]}
				}
			}
			candidates = append(candidates, normalized...)
			cov.Findings = len(normalized)
			cov.Details["semgrep_version"] = res.Version
		} else {
			cov.ErrorCode = res.Status
			cov.ErrorMessage = scrub(res.Error)
			if res.Status == "not_available" {
				cov.Details["install_hint"] = "pipx install semgrep (optional; RPscan never installs it for you)"
			}
		}
		coverage = append(coverage, cov)
	}

	// File integrity requires an explicit opt-in to provider network access.
	var coreVersion string
	for _, c := range components {
		if c.Type == contracts.ComponentCore {
			coreVersion = c.Version
		}
	}
	if opts.AllowProviderNetwork && coreVersion != "" {
		opts.Progress("verifying core checksums")
		client := integrity.New()
		checksums, cerr := client.CoreChecksums(ctx, coreVersion, "en_US")
		cov := contracts.EngineCoverage{EngineName: "file-integrity", Version: "1.0.0"}
		if cerr != nil {
			cov.Status = contracts.CoverageFailed
			cov.ErrorCode = "checksum_fetch_failed"
			cov.ErrorMessage = scrub(cerr.Error())
		} else {
			res := integrity.Verify(root, checksums)
			cov.Status = contracts.CoverageExecuted
			integrityFindings := 0
			cov.Details = map[string]any{
				"checked":        res.Checked,
				"modified":       len(res.Modified),
				"missing":        len(res.Missing),
				"skipped":        res.Skipped,
				"core_version":   coreVersion,
				"modified_files": firstN(res.Modified, 20),
			}
			if len(res.Modified) > 0 {
				eid, rerr := rec.Record(ctx, contracts.Evidence{
					Kind:             contracts.EvidenceLocalFileHash,
					Source:           "local core files",
					ObservedAt:       now(),
					Method:           "md5 comparison with api.wordpress.org/core/checksums/1.0/",
					Excerpt:          "files differing from official " + coreVersion + " checksums: " + strings.Join(firstN(res.Modified, 10), ", "),
					RedactionApplied: true,
					Limitations: []string{
						"a checksum mismatch can be caused by a security patch, a modification, or a partial update; it is not proof of malware",
					},
				})
				if rerr != nil {
					return rep, rerr
				}
				integrityFindings = 1
				candidates = append(candidates, contracts.FindingCandidate{
					RuleID:             "rpscan-integrity-core-modified",
					Title:              "Core files differ from the official distribution",
					Category:           "file_integrity",
					Severity:           contracts.SeverityMedium,
					InitialConfidence:  contracts.ConfidenceHigh,
					EvidenceIDs:        []string{eid},
					Description:        fmt.Sprintf("%d core file(s) do not match the official checksums for WordPress %s. Treat as suspicious, not confirmed malware.", len(res.Modified), coreVersion),
					ValidationRequired: true,
					Metadata:           map[string]any{"suggested_status": string(contracts.StatusPotential), "modified": firstN(res.Modified, 50)},
					Remediation:        []string{"Reinstall core files from the official release and investigate unexpected modifications."},
				})
			}
			cov.Findings = integrityFindings
		}
		coverage = append(coverage, cov)
	} else {
		coverage = append(coverage, contracts.EngineCoverage{
			EngineName: "file-integrity",
			Version:    "1.0.0",
			Status:     contracts.CoverageSkipped,
			Details: map[string]any{
				"reason": "requires --allow-provider-network and a detected core version",
			},
		})
	}

	validator := validation.Default{Now: now}
	var findings []contracts.Finding
	for _, cand := range candidates {
		var evs []contracts.Evidence
		for _, eid := range cand.EvidenceIDs {
			if e, ok := rec.Get(eid); ok {
				evs = append(evs, e)
			}
		}
		f, verr := validator.Validate(ctx, cand, evs, nil, nil)
		if verr != nil {
			return rep, verr
		}
		findings = append(findings, f)
	}
	findings = validation.Dedupe(findings)
	SortFindings(findings)

	finished := now()
	rep.Scan.FinishedAt = &finished
	rep.Scan.Status = contracts.ScanComplete
	rep.Coverage = coverage
	rep.Components = emit.Components()
	rep.Evidence = rec.Items()
	rep.Findings = findings
	rep.Errors = []contracts.RunError{}
	for _, cov := range coverage {
		if cov.Status == contracts.CoverageFailed {
			rep.Errors = append(rep.Errors, contracts.RunError{
				Code: "engine_failed", Message: cov.EngineName + ": " + cov.ErrorMessage, Recoverable: true,
			})
			rep.Scan.Status = contracts.ScanPartial
		}
		if cov.Status == contracts.CoverageNotAvailable {
			rep.Scan.Status = contracts.ScanPartial
		}
	}
	report.Build(&rep)

	if opts.Store != nil {
		if perr := persist(ctx, opts.Store, rep); perr != nil {
			rep.Scan.Status = contracts.ScanPartial
			rep.Errors = append(rep.Errors, contracts.RunError{
				Code: "persistence_failed", Message: scrub(perr.Error()), Recoverable: true,
			})
			report.Build(&rep)
			return rep, fmt.Errorf("%w: %v", ErrPersistence, perr)
		}
	}
	return rep, nil
}

func mapSemgrepStatus(s string) string {
	switch s {
	case "executed":
		return contracts.CoverageExecuted
	case "not_available":
		return contracts.CoverageNotAvailable
	case "failed":
		return contracts.CoverageFailed
	default:
		return contracts.CoverageInconclusive
	}
}

type treeStats struct {
	totalFiles   int
	phpFiles     int
	symlinkSkips int
	hasWpConfig  bool
	pluginDirs   int
	themeDirs    int
}

func scanTree(ctx context.Context, root string, now func() time.Time, rec *evidence.Recorder) ([]contracts.Component, treeStats, error) {
	var stats treeStats
	var version string
	pluginDirs := map[string]bool{}
	themeDirs := map[string]bool{}
	versionFile := ""
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			stats.symlinkSkips++
			resolved, lerr := filepath.EvalSymlinks(path)
			if lerr == nil {
				absRoot, _ := filepath.Abs(root)
				absResolved, _ := filepath.Abs(resolved)
				if r, e := filepath.Rel(absRoot, absResolved); e != nil || strings.HasPrefix(r, "..") {
					return nil
				}
			}
			return nil
		}
		if d.IsDir() {
			parts := strings.Split(filepath.ToSlash(rel), "/")
			if len(parts) == 3 && parts[0] == "wp-content" {
				switch parts[1] {
				case "plugins":
					pluginDirs[parts[2]] = true
				case "themes":
					themeDirs[parts[2]] = true
				}
			}
			return nil
		}
		stats.totalFiles++
		if strings.EqualFold(filepath.Ext(path), ".php") {
			stats.phpFiles++
		}
		if rel == "wp-config.php" {
			stats.hasWpConfig = true
		}
		if filepath.ToSlash(rel) == "wp-includes/version.php" {
			versionFile = path
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, context.Canceled) {
		return nil, stats, walkErr
	}
	if versionFile != "" {
		if data, err := os.ReadFile(versionFile); err == nil {
			if m := versionRe.FindSubmatch(data); len(m) == 2 {
				version = string(m[1])
			}
		}
	}
	stats.pluginDirs = len(pluginDirs)
	stats.themeDirs = len(themeDirs)

	components := []contracts.Component{}
	if version != "" {
		eid, err := rec.Record(ctx, contracts.Evidence{
			Kind:             contracts.EvidenceLocalFileHash,
			Source:           "wp-includes/version.php",
			ObservedAt:       now(),
			Method:           "local file read",
			Excerpt:          "wp_version = " + version,
			RedactionApplied: true,
		})
		if err != nil {
			return nil, stats, err
		}
		components = append(components, contracts.Component{
			Type:                contracts.ComponentCore,
			Name:                "WordPress",
			Version:             version,
			VersionConfidence:   contracts.ConfidenceHigh,
			VersionEvidenceKind: "local_version_php",
			InstalledState:      "confirmed_installed",
			ActiveState:         "active",
			EvidenceIDs:         []string{eid},
		})
	}
	pluginSlugs := sortedKeys(pluginDirs)
	for _, slug := range pluginSlugs {
		name, pluginVersion, source := readPluginMetadata(root, slug)
		component := contracts.Component{
			Type:                contracts.ComponentPlugin,
			Slug:                slug,
			Name:                name,
			Version:             pluginVersion,
			VersionConfidence:   contracts.ConfidenceUnknown,
			VersionEvidenceKind: "directory_present",
			InstalledState:      "confirmed_installed",
			ActiveState:         "unknown",
			EvidenceIDs:         []string{},
			Limitations:         []string{"plugin directory exists on disk; activation was not determined"},
		}
		if source != "" {
			excerpt := "plugin metadata: " + name
			if pluginVersion != "" {
				excerpt += "\nVersion: " + pluginVersion
			}
			eid, rerr := rec.Record(ctx, contracts.Evidence{
				Kind: contracts.EvidenceComponent, Source: source, ObservedAt: now(),
				Method: "local plugin header read", Excerpt: excerpt, RedactionApplied: true,
			})
			if rerr != nil {
				return nil, stats, rerr
			}
			component.EvidenceIDs = []string{eid}
			if pluginVersion != "" {
				component.VersionConfidence = contracts.ConfidenceHigh
				component.VersionEvidenceKind = "local_metadata"
			}
		}
		components = append(components, component)
	}
	themeSlugs := sortedKeys(themeDirs)
	for _, slug := range themeSlugs {
		name, themeVersion, source := readThemeMetadata(root, slug)
		component := contracts.Component{
			Type:                contracts.ComponentTheme,
			Slug:                slug,
			Name:                name,
			Version:             themeVersion,
			VersionConfidence:   contracts.ConfidenceUnknown,
			VersionEvidenceKind: "directory_present",
			InstalledState:      "confirmed_installed",
			ActiveState:         "unknown",
			EvidenceIDs:         []string{},
			Limitations:         []string{"theme directory exists on disk; activation was not determined"},
		}
		if source != "" {
			excerpt := "theme metadata: " + name
			if themeVersion != "" {
				excerpt += "\nVersion: " + themeVersion
			}
			eid, rerr := rec.Record(ctx, contracts.Evidence{
				Kind: contracts.EvidenceComponent, Source: source, ObservedAt: now(),
				Method: "local theme header read", Excerpt: excerpt, RedactionApplied: true,
			})
			if rerr != nil {
				return nil, stats, rerr
			}
			component.EvidenceIDs = []string{eid}
			if themeVersion != "" {
				component.VersionConfidence = contracts.ConfidenceHigh
				component.VersionEvidenceKind = "local_metadata"
			}
		}
		components = append(components, component)
	}
	if len(components) == 0 {
		bundle, berr := detectBundle(ctx, root, now, rec)
		if berr != nil {
			return nil, stats, berr
		}
		if bundle != nil {
			components = append(components, *bundle)
		}
	}
	return components, stats, nil
}

// detectBundle handles an archive or directory that is a single plugin or theme
// rather than a full WordPress tree (for example a ZIP downloaded from the plugin
// directory). Without it, `audit-local --zip plugin.zip` would read no metadata.
func detectBundle(ctx context.Context, root string, now func() time.Time, rec *evidence.Recorder) (*contracts.Component, error) {
	var candidate string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || candidate != "" {
			return nil
		}
		if d.IsDir() {
			rel, _ := filepath.Rel(root, path)
			if rel != "." && strings.Count(filepath.ToSlash(rel), "/") >= 2 {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(filepath.Ext(path), ".php") {
			return nil
		}
		head, rerr := readHeader(path)
		if rerr != nil {
			return nil
		}
		if pluginNameRe.MatchString(head) || themeNameRe.MatchString(head) {
			candidate = path
		}
		return nil
	})
	if candidate == "" {
		return nil, nil
	}
	head, err := readHeader(candidate)
	if err != nil {
		return nil, nil
	}
	rel, _ := filepath.Rel(root, candidate)
	slug := filepath.Base(filepath.Dir(rel))
	if slug == "." || slug == string(filepath.Separator) || slug == "" {
		slug = filepath.Base(root)
	}
	component := contracts.Component{
		Slug:                slug,
		VersionConfidence:   contracts.ConfidenceUnknown,
		VersionEvidenceKind: "bundle_header_without_version",
		InstalledState:      "inferred",
		ActiveState:         "unknown",
		Limitations:         []string{"bundle metadata read from an archive or directory; the component is not necessarily installed or active"},
	}
	excerpt := ""
	if name := pluginNameRe.FindStringSubmatch(head); len(name) == 2 {
		component.Type = contracts.ComponentPlugin
		component.Name = strings.TrimSpace(name[1])
		excerpt = "plugin header: " + component.Name
		if v := pluginVersionRe.FindStringSubmatch(head); len(v) == 2 {
			component.Version = v[1]
			excerpt += "\nVersion: " + component.Version
			component.VersionConfidence = contracts.ConfidenceHigh
			component.VersionEvidenceKind = "local_metadata"
		}
	} else if name := themeNameRe.FindStringSubmatch(head); len(name) == 2 {
		component.Type = contracts.ComponentTheme
		component.Name = strings.TrimSpace(name[1])
		excerpt = "theme header: " + component.Name
		if v := themeVersionRe.FindStringSubmatch(head); len(v) == 2 {
			component.Version = v[1]
			excerpt += "\nVersion: " + component.Version
			component.VersionConfidence = contracts.ConfidenceHigh
			component.VersionEvidenceKind = "local_metadata"
		}
	} else {
		return nil, nil
	}
	eid, err := rec.Record(ctx, contracts.Evidence{
		Kind: contracts.EvidenceComponent, Source: filepath.ToSlash(rel), ObservedAt: now(),
		Method: "local bundle header read", Excerpt: excerpt, RedactionApplied: true,
	})
	if err != nil {
		return nil, err
	}
	component.EvidenceIDs = []string{eid}
	return &component, nil
}

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func readPluginMetadata(root, slug string) (name, version, source string) {
	if filepath.Base(slug) != slug || slug == "." || slug == ".." {
		return "", "", ""
	}
	dir := filepath.Join(root, "wp-content", "plugins", slug)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", ""
	}
	preferred := slug + ".php"
	ordered := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 || !strings.EqualFold(filepath.Ext(entry.Name()), ".php") {
			continue
		}
		ordered = append(ordered, entry.Name())
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i] == preferred {
			return true
		}
		if ordered[j] == preferred {
			return false
		}
		return ordered[i] < ordered[j]
	})
	for _, filename := range ordered {
		data, err := readHeader(filepath.Join(dir, filename))
		if err != nil {
			continue
		}
		nameMatch := pluginNameRe.FindStringSubmatch(data)
		if len(nameMatch) != 2 {
			continue
		}
		name = strings.TrimSpace(nameMatch[1])
		if versionMatch := pluginVersionRe.FindStringSubmatch(data); len(versionMatch) == 2 {
			version = strings.TrimSpace(versionMatch[1])
		}
		return name, version, filepath.ToSlash(filepath.Join("wp-content", "plugins", slug, filename))
	}
	return "", "", ""
}

func readThemeMetadata(root, slug string) (name, version, source string) {
	if filepath.Base(slug) != slug || slug == "." || slug == ".." {
		return "", "", ""
	}
	path := filepath.Join(root, "wp-content", "themes", slug, "style.css")
	data, err := readHeader(path)
	if err != nil {
		return "", "", ""
	}
	nameMatch := themeNameRe.FindStringSubmatch(data)
	if len(nameMatch) != 2 {
		return "", "", ""
	}
	name = strings.TrimSpace(nameMatch[1])
	if versionMatch := themeVersionRe.FindStringSubmatch(data); len(versionMatch) == 2 {
		version = strings.TrimSpace(versionMatch[1])
	}
	return name, version, filepath.ToSlash(filepath.Join("wp-content", "themes", slug, "style.css"))
}

func readHeader(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, localHeaderLimit))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func firstN(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}
