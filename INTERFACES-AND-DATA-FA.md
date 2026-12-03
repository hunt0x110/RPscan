# قراردادهای دقیق ماژول‌ها و مدل داده — RPscan MVP

این سند مکمل `MVP-SPEC-FA.md` است. نام packageها و signatureها قرارداد اجرایی پیشنهادی‌اند؛ ایجنت می‌تواند فقط با ADR دلیل‌دار آن‌ها را تغییر دهد.

## 1. ساختار فایل‌های MVP

```text
rpscan/
├── AGENTS.md
├── README.md
├── go.mod
├── cmd/rpscan/main.go
├── internal/
│   ├── app/app.go
│   ├── cli/root.go
│   ├── config/config.go
│   ├── config/scope.go
│   ├── contracts/models.go
│   ├── contracts/interfaces.go
│   ├── scope/policy.go
│   ├── scope/resolver.go
│   ├── netx/client.go
│   ├── netx/dialer.go
│   ├── netx/redirect.go
│   ├── netx/budget.go
│   ├── redact/redact.go
│   ├── orchestrator/runner.go
│   ├── engines/fingerprint/engine.go
│   ├── engines/inventory/engine.go
│   ├── engines/passivechecks/engine.go
│   ├── providers/wpvulnerability/client.go
│   ├── providers/wpvulnerability/normalize.go
│   ├── providers/wordpressorg/plugins.go
│   ├── providers/cache/cache.go
│   ├── analysis/semgrep/runner.go
│   ├── analysis/semgrep/normalize.go
│   ├── validation/validator.go
│   ├── risk/score.go
│   ├── report/json.go
│   ├── report/validate.go
│   ├── store/sqlite/store.go
│   └── store/sqlite/migrations.go
├── schemas/report.v1.schema.json
├── schemas/finding.v1.schema.json
├── sql/001_init.sql
├── rules/semgrep/rpscan.yml
├── rules/semgrep/tests/php-tainted-output.php
├── rules/semgrep/tests/php-sqli.php
├── rules/semgrep/tests/php-command-exec.php
├── rules/semgrep/tests/php-unserialize.php
├── tests/fixtures/http/
├── tests/fixtures/providers/wpvulnerability/
├── tests/fixtures/php/positive/
├── tests/fixtures/php/negative/
├── docs/implementation-plan.md
├── docs/data-sources.md
├── docs/test-results.md
├── docs/vendor/
└── adr/
```

MVP uses Go standard library + `gopkg.in/yaml.v3` + `modernc.org/sqlite` + a Draft 2020-12-capable JSON Schema validator (pin exact module versions in `go.mod`) and optional Semgrep CLI. MVP does not require web UI, worker queue, Docker Compose, PostgreSQL, or a resident service.

## 2. Go contracts

The snippets below are normative interface sketches, not a fully compiling implementation. The agent must implement them, add errors and tests, and avoid circular imports.

### 2.1 Enums and models (`internal/contracts/models.go`)

```go
package contracts

import (
    "time"
)

type Mode string
const (
    ModeRemotePassive Mode = "passive"
    ModeLocalAudit    Mode = "local-audit"
)

type ComponentType string
const (
    ComponentCore    ComponentType = "wordpress_core"
    ComponentPlugin  ComponentType = "plugin"
    ComponentTheme   ComponentType = "theme"
    ComponentPHP     ComponentType = "php_runtime"
    ComponentServer  ComponentType = "web_server"
    ComponentUnknown ComponentType = "unknown"
)

type Confidence string
const (
    ConfidenceHigh    Confidence = "high"
    ConfidenceMedium  Confidence = "medium"
    ConfidenceLow     Confidence = "low"
    ConfidenceUnknown Confidence = "unknown"
)

type FindingStatus string
const (
    StatusConfirmedBehavior FindingStatus = "confirmed_behavior"
    StatusAffectedVersion   FindingStatus = "affected_version_match"
    StatusLikely             FindingStatus = "likely_vulnerable"
    StatusPotential          FindingStatus = "potentially_vulnerable"
    StatusInconclusive       FindingStatus = "inconclusive"
    StatusNotDetected        FindingStatus = "not_detected"
    StatusNotTested          FindingStatus = "not_tested"
    StatusNotApplicable      FindingStatus = "not_applicable"
    StatusBlocked            FindingStatus = "blocked_by_control"
)

type Severity string
const (
    SeverityCritical Severity = "critical"
    SeverityHigh     Severity = "high"
    SeverityMedium   Severity = "medium"
    SeverityLow      Severity = "low"
    SeverityInfo     Severity = "info"
    SeverityUnknown  Severity = "unknown"
)

type EvidenceKind string
const (
    EvidenceHTTPObservation     EvidenceKind = "http_observation"
    EvidenceComponent           EvidenceKind = "component_observation"
    EvidenceProviderAdvisory    EvidenceKind = "provider_advisory"
    EvidenceStaticAnalysis      EvidenceKind = "static_analysis"
    EvidenceLocalFileHash       EvidenceKind = "local_file_hash"
    EvidenceConfigCheck         EvidenceKind = "configuration_check"
)

type Component struct {
    ID                  string            `json:"id"`
    Type                ComponentType     `json:"type"`
    Slug                string            `json:"slug,omitempty"`
    Name                string            `json:"name,omitempty"`
    Version             string            `json:"version,omitempty"`
    VersionConfidence   Confidence        `json:"version_confidence"`
    VersionEvidenceKind string            `json:"version_evidence_kind"`
    InstalledState      string            `json:"installed_state"`
    ActiveState         string            `json:"active_state"`
    EvidenceIDs         []string          `json:"evidence_ids"`
    Limitations         []string          `json:"limitations,omitempty"`
    Attributes          map[string]string `json:"attributes,omitempty"`
}

type Evidence struct {
    ID               string      `json:"id"`
    Kind             EvidenceKind `json:"kind"`
    Source           string      `json:"source"`
    ObservedAt       time.Time   `json:"observed_at"`
    Method           string      `json:"method"`
    Excerpt          string      `json:"excerpt,omitempty"`
    ExcerptSHA256    string      `json:"excerpt_sha256,omitempty"`
    RedactionApplied bool        `json:"redaction_applied"`
    IntegrityHash    string      `json:"integrity_hash,omitempty"`
    Limitations      []string    `json:"limitations,omitempty"`
}

type FindingCandidate struct {
    CandidateID        string         `json:"candidate_id"`
    RuleID             string         `json:"rule_id"`
    Title              string         `json:"title"`
    Category           string         `json:"category"`
    ComponentID        string         `json:"component_id,omitempty"`
    Severity           Severity       `json:"severity"`
    InitialConfidence  Confidence     `json:"initial_confidence"`
    EvidenceIDs        []string       `json:"evidence_ids"`
    AdvisoryIDs        []string       `json:"advisory_ids,omitempty"`
    Description        string         `json:"description"`
    Remediation        []string       `json:"remediation,omitempty"`
    ValidationRequired bool           `json:"validation_required"`
    Metadata           map[string]any `json:"metadata,omitempty"`
}

type ReportTarget struct {
    Kind           string `json:"kind"` // remote or local
    Origin         string `json:"origin,omitempty"`
    BasePath       string `json:"base_path,omitempty"`
    LocalRootLabel string `json:"local_root_label,omitempty"`
}

type ScanInfo struct {
    ID                     string       `json:"id"`
    StartedAt              time.Time    `json:"started_at"`
    FinishedAt             *time.Time   `json:"finished_at,omitempty"`
    Mode                   Mode         `json:"mode"`
    Status                 string       `json:"status"`
    Target                 ReportTarget `json:"target"`
    AuthorizationReference string       `json:"authorization_reference,omitempty"`
}

type EngineCoverage struct {
    EngineName   string         `json:"engine"`
    Version      string         `json:"version,omitempty"`
    Status       string         `json:"status"`
    Findings     int            `json:"findings"`
    ErrorCode    string         `json:"error_code,omitempty"`
    ErrorMessage string         `json:"error_message,omitempty"`
    Details      map[string]any `json:"details,omitempty"`
}

type ScanSummary struct {
    RequestsToTarget int            `json:"requests_to_target"`
    ResponseBytes    int64          `json:"response_bytes,omitempty"`
    Components       int            `json:"components"`
    Findings         int            `json:"findings"`
    ByStatus         map[string]int `json:"findings_by_status,omitempty"`
    BySeverity       map[string]int `json:"findings_by_severity,omitempty"`
}

type ToolInfo struct {
    Name        string `json:"name"`
    Version     string `json:"version"`
    BuildCommit string `json:"build_commit,omitempty"`
}

type Report struct {
    SchemaVersion string           `json:"schema_version"`
    Scan          ScanInfo         `json:"scan"`
    Tool          ToolInfo         `json:"tool"`
    Summary       ScanSummary      `json:"summary"`
    Coverage      []EngineCoverage `json:"coverage"`
    Components    []Component      `json:"components"`
    Evidence      []Evidence       `json:"evidence"`
    Findings      []Finding        `json:"findings"`
    Errors        []RunError       `json:"errors"`
}

type RunError struct {
    Code       string `json:"code"`
    Message    string `json:"message"`
    Component  string `json:"component,omitempty"`
    Recoverable bool  `json:"recoverable"`
}

type Finding struct {
    ID           string         `json:"id"`
    Fingerprint  string         `json:"fingerprint,omitempty"`
    RuleID       string         `json:"rule_id"`
    Title        string         `json:"title"`
    Category     string         `json:"category"`
    Status       FindingStatus  `json:"status"`
    Severity     Severity       `json:"severity"`
    Confidence   Confidence     `json:"confidence"`
    ComponentID  string         `json:"component_id,omitempty"`
    EvidenceIDs  []string       `json:"evidence_ids"`
    AdvisoryIDs  []string       `json:"advisory_ids,omitempty"`
    Description  string         `json:"description"`
    Remediation  []string       `json:"remediation,omitempty"`
    Limitations  []string       `json:"limitations,omitempty"`
    FirstSeenAt  time.Time      `json:"first_seen_at"`
    Metadata     map[string]any `json:"metadata,omitempty"`
}
```

Rules:
- `Component.ID`, `Evidence.ID`, `FindingCandidate.CandidateID`, `Finding.ID`, `Scan.ID` must be deterministic within a report and unique. Prefer random UUIDs for primary IDs and stable fingerprint for cross-run deduplication.
- No raw Authorization/Cookie/API keys in any model.
- `Metadata` must be allowlisted/scrubbed before serialization; never use it as an unbounded secret bag.

### 2.2 Run and budget models

```go
package contracts

import (
    "context"
    "net/url"
    "time"
)

type Budget struct {
    MaxRequests       int
    MaxResponseBytes  int64
    MaxRedirects      int
    RequestTimeout    time.Duration
    TotalTimeout      time.Duration
    MaxConcurrency    int
}

type Target struct {
    BaseURL        *url.URL
    AllowedHosts   []string
    AllowedPrefixes []string
    LabMode        bool
}

type EngineInput struct {
    ScanID       string
    Mode         Mode
    Target       Target
    LocalRoot    string
    Budget       Budget
    Components   []Component
    Observations []Observation
    Evidence     EvidenceRecorder
    HTTP         ScopedHTTP
}

type Observation struct {
    ID         string
    Kind       string
    Source     string
    ObservedAt time.Time
    Data       map[string]any
    Confidence Confidence
    EvidenceID string
}

// Engine executes one bounded audit capability. Engine implementations must not bypass ScopePolicy.
type Engine interface {
    Name() string
    Version() string
    SupportedModes() []Mode
    RequiredCapabilities() []string
    Run(ctx context.Context, in EngineInput) ([]FindingCandidate, error)
}
```

Do not pass a raw `*http.Client` to engines. `ScopedHTTP` must enforce method, host, IP, redirect, byte and request budgets.

### 2.3 HTTP and Evidence interfaces (`internal/contracts/interfaces.go`)

```go
package contracts

import (
    "context"
    "io"
    "net/http"
)

type ScopedHTTP interface {
    Do(ctx context.Context, req *http.Request) (*http.Response, error)
}

type EvidenceRecorder interface {
    Record(ctx context.Context, item Evidence) (string, error)
}

type ComponentRef struct {
    Type    ComponentType
    Slug    string
    Version string
}

type Advisory struct {
    Provider          string
    ProviderRecordID  string
    ComponentType     ComponentType
    ComponentSlug     string
    AffectedRanges    []VersionRange
    FixedVersions     []string
    CVEIDs            []string
    GHSAIDs           []string
    Severity          Severity
    CVSS              *float64
    Title             string
    References        []string
    PublishedAt       *string
    UpdatedAt         *string
    SourceURL         string
    RetrievedAt       string
    ProviderUpdatedAt *string
    RawHash           string
}

type VersionRange struct {
    Introduced string `json:"introduced,omitempty"`
    Fixed      string `json:"fixed,omitempty"`
    LastAffected string `json:"last_affected,omitempty"`
    Operator   string `json:"operator,omitempty"`
    Version    string `json:"version,omitempty"`
}

type ProviderResult struct {
    Provider       string
    Advisories     []Advisory
    RetrievedAt    string
    ProviderUpdated string
    CacheStatus    string // fresh, stale, miss, bypassed
    Limitations    []string
}

type AdvisoryProvider interface {
    Name() string
    Enabled() bool
    Lookup(ctx context.Context, ref ComponentRef) (ProviderResult, error)
}

type Validator interface {
    Validate(ctx context.Context, candidate FindingCandidate, evidence []Evidence, component *Component, advisories []Advisory) (Finding, error)
}

type Reporter interface {
    Format() string
    Write(ctx context.Context, report Report, dst io.Writer) error
}

type Store interface {
    SaveScan(ctx context.Context, scan ScanInfo, summary ScanSummary) error
    SaveComponent(ctx context.Context, scanID string, component Component) error
    SaveEvidence(ctx context.Context, scanID string, item Evidence) error
    SaveFinding(ctx context.Context, scanID string, item Finding) error
    SaveCoverage(ctx context.Context, scanID string, item EngineCoverage) error
    GetProviderCache(ctx context.Context, key string) (ProviderResult, bool, error)
    PutProviderCache(ctx context.Context, key string, result ProviderResult, expiresAt, staleUntil string) error
    Close() error
}
```

### 2.4 Orchestration error behavior

- One engine failure is recorded in `coverage[].error` and does not erase results from other engines.
- If a required engine fails, the overall run is `partial` or `failed`, per CLI contract; it must never be shown as fully successful.
- Context cancellation must stop pending requests and external commands.
- Provider errors do not imply no advisory exists.
- A stale cache fallback must make `cache_status=stale` visible in report.

## 3. Versioned JSON report (conceptual example)

```json
{
  "schema_version": "1.0.0",
  "scan": {
    "id": "b1cb1a3e-83d0-41bd-b675-14ea1ca56f7b",
    "started_at": "2026-12-02T10:00:00Z",
    "finished_at": "2026-12-02T10:00:11Z",
    "mode": "passive",
    "status": "partial",
    "target": {"origin": "https://staging.example.test", "base_path": "/"},
    "authorization_reference": "ticket-SEC-1042"
  },
  "tool": {"name": "rpscan", "version": "0.1.0"},
  "summary": {"requests_to_target": 8, "components": 3, "findings": 1},
  "coverage": [
    {"engine": "wp-fingerprint", "status": "executed", "findings": 0},
    {"engine": "semgrep-local", "status": "not_available", "findings": 0}
  ],
  "components": [],
  "evidence": [],
  "findings": [],
  "errors": []
}
```

This is illustrative test data; never hard-code these values in production output.

## 4. SQLite schema and migration

The normative initial DDL is `sql/001_init.sql`. Requirements:

- Enable foreign keys for every connection.
- Use UTC RFC3339 timestamps in text columns or consistent integer epoch units; document the choice and do not mix formats.
- Use transactions for scan/report persistence.
- Cache/provider raw payload is retained only when necessary; prefer normalized data plus raw hash. If full raw response is saved for debugging, it must be opt-in and scrubbed.
- Migrations must be append-only (`002_...sql`, `003_...sql`). Never mutate an already-shipped migration silently.
- DB failure must not result in a success report that claims persistence succeeded.

## 5. Deduplication fingerprint

For cross-run comparison use a stable fingerprint over normalized fields, for example:

`SHA256(rule_id + component_type + component_slug + normalized_location + normalized_sink + advisory_id)`

Do not include time, random IDs, full request URL query strings, credentials, or raw user data. Keep the primary finding ID separately from the fingerprint.

## 6. Severity and risk logic

- `severity`: use provider severity/CVSS when provided, otherwise rule default; preserve original source value and version.
- `confidence`: quality of evidence supporting this finding, not severity.
- `exploitability`: separate optional descriptor; only set when advisory or test conditions support it.
- `site_risk`: only compute when target relevance/preconditions are known; document formula and input data. The MVP can leave it `unknown` rather than manufacture a score.
- Do not average unrelated findings into a pseudo-precise security score.

## 7. Semgrep rule mapping

For every Semgrep result preserve:

- `check_id` / rule ID.
- path relative to local root (no absolute username/home path in report).
- start/end line and column.
- matched snippet hash or carefully scrubbed snippet.
- severity and CWE metadata from internal rule.
- Semgrep version and rule bundle version/hash.

Default mapping: rule hit -> `potentially_vulnerable`; it can only be elevated with an explicit validation policy and supporting evidence.
