package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/analyzer"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/engines/fingerprint"
	"github.com/hunt0x110/rpscan/internal/engines/inventory"
	"github.com/hunt0x110/rpscan/internal/engines/passivechecks"
	"github.com/hunt0x110/rpscan/internal/evidence"
	"github.com/hunt0x110/rpscan/internal/id"
	"github.com/hunt0x110/rpscan/internal/netx"
	"github.com/hunt0x110/rpscan/internal/providers"
	"github.com/hunt0x110/rpscan/internal/providers/wordpressorg"
	"github.com/hunt0x110/rpscan/internal/providers/wpvulnerability"
	"github.com/hunt0x110/rpscan/internal/report"
	"github.com/hunt0x110/rpscan/internal/scope"
	"github.com/hunt0x110/rpscan/internal/validation"
)

// RemoteOptions configures a passive remote scan.
type RemoteOptions struct {
	Scope            *scope.File
	Target           *scope.Target
	URL              *url.URL
	Offline          bool
	AllowPrivate     bool
	MaxRequests      int
	MaxResponseBytes int64
	Timeout          time.Duration
	TotalTimeout     time.Duration
	Concurrency      int
	ProviderURL      string
	WPOrgURL         string
	Now              func() time.Time
	Store            contracts.Store
	Progress         func(string)
}

type cacheCounts struct {
	entries int
	fresh   int
	stale   int
	miss    int
}

// RunRemote performs a bounded passive scan. The returned report is valid even
// when an error is returned alongside ErrPersistence.
func RunRemote(ctx context.Context, opts RemoteOptions) (contracts.Report, error) {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Progress == nil {
		opts.Progress = func(string) {}
	}
	started := now()
	scanID := id.New("scan")
	origin := opts.URL.Scheme + "://" + opts.URL.Host
	rep := contracts.Report{
		Scan: contracts.ScanInfo{
			ID:        scanID,
			StartedAt: started,
			Mode:      contracts.ModeRemotePassive,
			Target: contracts.ReportTarget{
				Kind: "remote", Origin: origin, BasePath: opts.URL.Path,
			},
			AuthorizationReference: opts.Scope.Engagement.AuthorizationReference,
		},
		Tool: toolInfo(),
	}
	finish := func(status string) contracts.Report {
		f := now()
		rep.Scan.FinishedAt = &f
		rep.Scan.Status = status
		report.Build(&rep)
		return rep
	}
	fail := func(code, msg string) (contracts.Report, error) {
		rep.Errors = append(rep.Errors, contracts.RunError{Code: code, Message: scrub(msg), Recoverable: false})
		rep.Coverage = skippedCoverage("target request failed")
		if opts.Store != nil {
			if perr := persist(ctx, opts.Store, finish(contracts.ScanFailed)); perr != nil {
				return rep, fmt.Errorf("%w: %v", ErrPersistence, perr)
			}
		}
		return finish(contracts.ScanFailed), errors.New(scrub(msg))
	}

	maxResponseBytes := opts.Target.MaxResponseBytes
	if opts.MaxResponseBytes > 0 && opts.MaxResponseBytes < maxResponseBytes {
		maxResponseBytes = opts.MaxResponseBytes
	}
	budget := contracts.Budget{
		MaxRequests:      opts.MaxRequests,
		MaxResponseBytes: maxResponseBytes,
		MaxRedirects:     opts.Scope.Policy.MaxRedirects,
		RequestTimeout:   opts.Timeout,
		TotalTimeout:     opts.TotalTimeout,
		MaxConcurrency:   opts.Concurrency,
	}
	client, err := netx.New(netx.Options{
		Target:       contractsTarget(opts),
		Budget:       budget,
		Policy:       opts.Scope.Policy,
		AllowPrivate: opts.AllowPrivate,
		Now:          now,
	})
	if err != nil {
		return fail("client_init_failed", err.Error())
	}

	opts.Progress("requesting target root page")
	rootURL := *opts.URL
	if rootURL.Path == "" {
		rootURL.Path = "/"
	}
	root, err := client.Fetch(ctx, rootURL.String())
	if err != nil {
		var v *scope.Violation
		if errors.As(err, &v) {
			rep, ferr := fail("policy_violation", v.Error())
			if errors.Is(ferr, ErrPersistence) {
				return rep, ferr
			}
			// Preserve the typed violation so the CLI maps it to exit code 3.
			return rep, v
		}
		return fail("target_unreachable", err.Error())
	}

	extra := map[string]*contracts.FetchResult{}
	restURL := *opts.URL
	restURL.Path = path.Join(restURL.Path, "wp-json") + "/"
	if _, aerr := scope.Normalize(restURL.String()); aerr == nil {
		if err := opts.Target.Authorize(&restURL); err == nil {
			opts.Progress("probing the REST API index")
			if rest, rerr := client.Fetch(ctx, restURL.String()); rerr == nil {
				extra["wp-json"] = rest
			}
		}
	}

	// WordPress-specific exposure probes. They only run when the target already
	// looks like WordPress, so a scan of an unrelated site does not spray
	// WordPress paths. Each probe is bounded by the same scope, redirect policy
	// and request budget as the root fetch; a probe that is denied or fails is
	// skipped rather than failing the scan.
	if looksLikeWordPress(root, extra["wp-json"]) {
		probes := []struct {
			key   string
			path  string
			query string
		}{
			{key: "rest-users", path: "wp-json/wp/v2/users", query: "per_page=1"},
			{key: "readme", path: "readme.html"},
			{key: "xmlrpc", path: "xmlrpc.php"},
			{key: "debug-log", path: "wp-content/debug.log"},
		}
		for _, probe := range probes {
			probeURL := *opts.URL
			probeURL.Path = path.Join(probeURL.Path, probe.path)
			probeURL.RawQuery = probe.query
			if _, perr := scope.Normalize(probeURL.String()); perr != nil {
				continue
			}
			if err := opts.Target.Authorize(&probeURL); err != nil {
				continue
			}
			opts.Progress("probing /" + probe.path)
			if res, perr := client.Fetch(ctx, probeURL.String()); perr == nil {
				extra[probe.key] = res
			}
			if ctx.Err() != nil {
				break
			}
		}
	}

	rec := evidence.New()
	emit := analyzer.New()
	engineInput := contracts.EngineInput{
		ScanID: scanID,
		Mode:   contracts.ModeRemotePassive,
		Target: contracts.Target{
			BaseURL:         opts.URL.String(),
			AllowedHosts:    opts.Target.AllowedHosts,
			AllowedPrefixes: opts.Target.AllowedPrefixes,
			LabMode:         opts.Scope.Engagement.LabMode,
		},
		Budget:   contracts.Budget{MaxRequests: opts.MaxRequests, MaxResponseBytes: opts.Target.MaxResponseBytes},
		Root:     root,
		Extra:    extra,
		Evidence: rec,
		HTTP:     client,
		Emit:     emit,
		Now:      now(),
	}

	opts.Progress("fingerprinting and inventory")
	var coverage []contracts.EngineCoverage
	var candidates []contracts.FindingCandidate
	for _, e := range []contracts.Engine{
		&fingerprint.Engine{},
		&inventory.Engine{},
		&passivechecks.Engine{},
	} {
		cov, produced := RunEngine(ctx, e, engineInput, emit)
		coverage = append(coverage, cov)
		candidates = append(candidates, produced...)
	}

	components := emit.Components()
	componentByID := map[string]contracts.Component{}
	for _, c := range components {
		componentByID[c.ID] = c
	}

	// Advisory providers have their own budget and never affect scope.
	var providerFindings []contracts.Finding
	wpCov := contracts.EngineCoverage{EngineName: "wpvulnerability", Version: wpvulnerability.SchemaVersion}
	orgCov := contracts.EngineCoverage{EngineName: "wordpress.org-metadata"}
	counts := cacheCounts{}
	var providerErrs []string
	switch {
	case opts.Offline:
		wpCov.Status = contracts.CoverageSkipped
		wpCov.Details = map[string]any{"reason": "--offline was requested"}
		orgCov.Status = contracts.CoverageSkipped
		orgCov.Details = map[string]any{"reason": "--offline was requested"}
	default:
		opts.Progress("matching known vulnerabilities")
		wp := wpvulnerability.New()
		if opts.ProviderURL != "" {
			wp.BaseURL = opts.ProviderURL
		}
		if opts.Store != nil {
			wp.Cache = opts.Store
		}
		wp.Now = now
		org := wordpressorg.New()
		if opts.WPOrgURL != "" {
			org.BaseURL = opts.WPOrgURL
		}
		org.Now = now

		lookups := 0
		failures := 0
		for _, c := range components {
			ref, ok := providerRef(c)
			if !ok {
				continue
			}
			lookups++
			res, lerr := wp.Lookup(ctx, ref)
			if lerr != nil {
				failures++
				providerErrs = append(providerErrs, c.Slug+": "+scrub(lerr.Error()))
				continue
			}
			counts.entries++
			switch res.CacheStatus {
			case providers.CacheFresh:
				counts.fresh++
			case providers.CacheStale:
				counts.stale++
			default:
				counts.miss++
			}
			for _, adv := range res.Advisories {
				m := validation.EvaluateAdvisory(c, adv)
				if !m.Matched {
					continue
				}
				eid, rerr := rec.Record(ctx, contracts.Evidence{
					Kind:             contracts.EvidenceProviderAdvisory,
					Source:           adv.SourceURL,
					ObservedAt:       now(),
					Method:           "provider lookup " + adv.Provider,
					Excerpt:          advisoryExcerpt(adv),
					RedactionApplied: true,
					IntegrityHash:    adv.RawHash,
					Limitations: []string{
						"provider data is not verified against the target; no exploitation was attempted",
					},
				})
				if rerr != nil {
					return fail("evidence_failed", rerr.Error())
				}
				f := AdvisoryFinding(c, m, eid, now())
				if res.CacheStatus == providers.CacheStale {
					f.Limitations = append(f.Limitations, "provider data was served from a stale cache")
				}
				providerFindings = append(providerFindings, f)
			}
			if c.Type == contracts.ComponentPlugin {
				if info, ierr := org.PluginInfo(ctx, c.Slug); ierr == nil {
					if i, ok := componentIndex(components, c.ID); ok {
						if components[i].Name == "" {
							components[i].Name = info.Name
						}
						if components[i].Attributes == nil {
							components[i].Attributes = map[string]string{}
						}
						components[i].Attributes["directory_version"] = info.Version
						components[i].Attributes["directory_last_updated"] = info.LastUpdated
						components[i].Attributes["directory_source"] = "wordpress.org plugin_information (metadata only)"
					}
				}
			}
		}
		wpCov.Details = map[string]any{
			"lookups":       lookups,
			"failures":      failures,
			"cache_entries": counts.entries,
			"cache_fresh":   counts.fresh,
			"cache_stale":   counts.stale,
			"cache_miss":    counts.miss,
			"api_version":   wpvulnerability.SchemaVersion,
		}
		if failures > 0 && countLookups(components, failures) > 0 {
			wpCov.Status = contracts.CoverageFailed
			wpCov.ErrorCode = "provider_error"
			wpCov.ErrorMessage = scrub(strings.Join(providerErrs, "; "))
		} else {
			wpCov.Status = contracts.CoverageExecuted
		}
		wpCov.Findings = len(providerFindings)
		orgCov.Status = contracts.CoverageExecuted
		orgCov.Details = map[string]any{"role": "plugin metadata only; not a vulnerability source"}
	}
	coverage = append(coverage, wpCov, orgCov)

	// Engine candidates pass through the validator.
	validator := validation.Default{Now: now}
	var findings []contracts.Finding
	for _, cand := range candidates {
		var evs []contracts.Evidence
		for _, eid := range cand.EvidenceIDs {
			if e, ok := rec.Get(eid); ok {
				evs = append(evs, e)
			}
		}
		var compPtr *contracts.Component
		if c, ok := componentByID[cand.ComponentID]; ok {
			compPtr = &c
		}
		f, verr := validator.Validate(ctx, cand, evs, compPtr, nil)
		if verr != nil {
			return fail("validation_failed", verr.Error())
		}
		findings = append(findings, f)
	}
	findings = append(findings, providerFindings...)
	findings = validation.Dedupe(findings)
	SortFindings(findings)

	status := contracts.ScanComplete
	for _, cov := range coverage {
		if cov.Status == contracts.CoverageFailed {
			status = contracts.ScanPartial
			rep.Errors = append(rep.Errors, contracts.RunError{
				Code: "engine_failed", Message: cov.EngineName + ": " + cov.ErrorMessage, Recoverable: true,
			})
		}
		if cov.Status == contracts.CoverageNotAvailable {
			status = contracts.ScanPartial
		}
	}
	if cancelled(ctx) {
		status = contracts.ScanCancelled
		rep.Errors = append(rep.Errors, contracts.RunError{
			Code: "cancelled", Message: "scan was interrupted; results are incomplete", Recoverable: true,
		})
	}

	rep.Coverage = coverage
	rep.Components = components
	rep.Evidence = rec.Items()
	rep.Findings = findings
	if rep.Errors == nil {
		rep.Errors = []contracts.RunError{}
	}
	rep.Summary.RequestsToTarget = client.Requests()
	rep.Summary.ResponseBytes = client.Bytes()
	finish(status)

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

func contractsTarget(opts RemoteOptions) scope.Target {
	return scope.Target{
		BaseURL:          opts.URL.String(),
		AllowedHosts:     opts.Target.AllowedHosts,
		AllowedPrefixes:  opts.Target.AllowedPrefixes,
		MaxRequests:      opts.MaxRequests,
		MaxResponseBytes: opts.Target.MaxResponseBytes,
		AllowPassiveScan: opts.Target.AllowPassiveScan,
	}
}

func providerRef(c contracts.Component) (contracts.ComponentRef, bool) {
	switch c.Type {
	case contracts.ComponentCore:
		if c.Version == "" {
			return contracts.ComponentRef{}, false
		}
		if c.VersionConfidence != contracts.ConfidenceHigh && c.VersionConfidence != contracts.ConfidenceMedium {
			return contracts.ComponentRef{}, false
		}
		return contracts.ComponentRef{Type: c.Type, Version: c.Version}, true
	case contracts.ComponentPlugin, contracts.ComponentTheme:
		if c.Slug == "" {
			return contracts.ComponentRef{}, false
		}
		return contracts.ComponentRef{Type: c.Type, Slug: c.Slug, Version: c.Version}, true
	default:
		return contracts.ComponentRef{}, false
	}
}

func countLookups(components []contracts.Component, failures int) int {
	n := 0
	for _, c := range components {
		if _, ok := providerRef(c); ok {
			n++
		}
	}
	return n
}

func componentIndex(components []contracts.Component, id string) (int, bool) {
	for i := range components {
		if components[i].ID == id {
			return i, true
		}
	}
	return 0, false
}

func advisoryExcerpt(a contracts.Advisory) string {
	ids := append(append([]string{}, a.CVEIDs...), a.GHSAIDs...)
	s := a.Provider + " advisory " + a.ProviderRecordID
	if len(ids) > 0 {
		s += " (" + strings.Join(ids, ", ") + ")"
	}
	s += ": " + a.Title
	if len(a.FixedVersions) > 0 {
		s += "; fixed in " + strings.Join(a.FixedVersions, ", ")
	}
	return s
}

func skippedCoverage(reason string) []contracts.EngineCoverage {
	names := []string{"wp-fingerprint", "wp-inventory", "passive-checks", "wpvulnerability", "wordpress.org-metadata"}
	out := make([]contracts.EngineCoverage, 0, len(names))
	for _, n := range names {
		out = append(out, contracts.EngineCoverage{
			EngineName: n,
			Status:     contracts.CoverageSkipped,
			Details:    map[string]any{"reason": reason},
		})
	}
	return out
}

// Compile-time check that the SQLite store satisfies the provider cache.
var _ providers.Cache = (contracts.Store)(nil)

// looksLikeWordPress keeps WordPress-specific probes off unrelated targets.
func looksLikeWordPress(root *contracts.FetchResult, rest *contracts.FetchResult) bool {
	if root == nil {
		return false
	}
	if rest != nil && (rest.Status == 200 || rest.Status == 401 || rest.Status == 403) {
		return true
	}
	body := strings.ToLower(string(root.Body))
	return strings.Contains(body, "wp-content") || strings.Contains(body, "wp-includes") ||
		strings.Contains(body, "content=\"wordpress")
}
