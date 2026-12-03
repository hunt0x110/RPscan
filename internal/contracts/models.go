// Package contracts defines the versioned data model shared by every RPscan
// engine, provider, validator and reporter.
package contracts

import "time"

// Mode is the scan mode. RPscan only implements passive remote scans and
// local audits.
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

// FindingStatus separates what was observed from what was proven.
type FindingStatus string

const (
	StatusConfirmedBehavior FindingStatus = "confirmed_behavior"
	StatusAffectedVersion   FindingStatus = "affected_version_match"
	StatusLikely            FindingStatus = "likely_vulnerable"
	StatusPotential         FindingStatus = "potentially_vulnerable"
	StatusInconclusive      FindingStatus = "inconclusive"
	StatusNotDetected       FindingStatus = "not_detected"
	StatusNotTested         FindingStatus = "not_tested"
	StatusNotApplicable     FindingStatus = "not_applicable"
	StatusBlocked           FindingStatus = "blocked_by_control"
)

type Severity string

// String returns the stable lowercase wire value used by reports and tables.
func (s Severity) String() string {
	if s == "" {
		return string(SeverityUnknown)
	}
	return string(s)
}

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
	EvidenceHTTPObservation  EvidenceKind = "http_observation"
	EvidenceComponent        EvidenceKind = "component_observation"
	EvidenceProviderAdvisory EvidenceKind = "provider_advisory"
	EvidenceStaticAnalysis   EvidenceKind = "static_analysis"
	EvidenceLocalFileHash    EvidenceKind = "local_file_hash"
	EvidenceConfigCheck      EvidenceKind = "configuration_check"
)

// Component is an observable piece of software on the target.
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

// Evidence is a scrubbed, attributable observation.
type Evidence struct {
	ID               string       `json:"id"`
	Kind             EvidenceKind `json:"kind"`
	Source           string       `json:"source"`
	ObservedAt       time.Time    `json:"observed_at"`
	Method           string       `json:"method"`
	Excerpt          string       `json:"excerpt,omitempty"`
	ExcerptSHA256    string       `json:"excerpt_sha256,omitempty"`
	RedactionApplied bool         `json:"redaction_applied"`
	IntegrityHash    string       `json:"integrity_hash,omitempty"`
	Limitations      []string     `json:"limitations,omitempty"`
}

// EvidenceSeed is an evidence draft that the caller records to obtain an id.
type EvidenceSeed struct {
	Kind        EvidenceKind
	Source      string
	Method      string
	Excerpt     string
	Limitations []string
	Metadata    map[string]string
}

// FindingCandidate is produced by engines and providers. It is not a finding
// until the validator assigns a status.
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
	Limitations        []string       `json:"-"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

type ReportTarget struct {
	Kind           string `json:"kind"`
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
	// AIAssistance is optional and strictly additive. It records what an
	// operator-enabled AI provider said; it never changes finding status,
	// severity or confidence.
	AIAssistance *AIAssistance `json:"ai_assistance,omitempty"`
}

// AIAssistance records optional AI annotations attached to a report.
type AIAssistance struct {
	Provider    string          `json:"provider"`
	Model       string          `json:"model,omitempty"`
	Mode        string          `json:"mode"`
	GeneratedAt time.Time       `json:"generated_at"`
	Requests    int             `json:"requests"`
	DataShared  []string        `json:"data_shared"`
	Limitations []string        `json:"limitations,omitempty"`
	Findings    []AIFindingNote `json:"findings"`
}

// AIFindingNote is advisory prose for one existing finding.
type AIFindingNote struct {
	FindingID          string   `json:"finding_id"`
	Explanation        string   `json:"explanation"`
	Impact             string   `json:"impact,omitempty"`
	SuggestedNextSteps []string `json:"suggested_next_steps,omitempty"`
	Remediation        []string `json:"remediation,omitempty"`
	Priority           string   `json:"priority,omitempty"`
	ConfidenceNote     string   `json:"confidence_note,omitempty"`
}

type RunError struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Component   string `json:"component,omitempty"`
	Recoverable bool   `json:"recoverable"`
}

type Finding struct {
	ID          string         `json:"id"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	RuleID      string         `json:"rule_id"`
	Title       string         `json:"title"`
	Category    string         `json:"category"`
	Status      FindingStatus  `json:"status"`
	Severity    Severity       `json:"severity"`
	Confidence  Confidence     `json:"confidence"`
	ComponentID string         `json:"component_id,omitempty"`
	EvidenceIDs []string       `json:"evidence_ids"`
	AdvisoryIDs []string       `json:"advisory_ids,omitempty"`
	Description string         `json:"description"`
	Remediation []string       `json:"remediation,omitempty"`
	Limitations []string       `json:"limitations,omitempty"`
	FirstSeenAt time.Time      `json:"first_seen_at"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// ScanInfo.Status values used by the report schema.
const (
	ScanComplete  = "complete"
	ScanPartial   = "partial"
	ScanFailed    = "failed"
	ScanCancelled = "cancelled"
)

// Engine coverage statuses used by the report schema.
const (
	CoverageExecuted     = "executed"
	CoverageSkipped      = "skipped"
	CoverageNotAvailable = "not_available"
	CoverageFailed       = "failed"
	CoverageInconclusive = "inconclusive"
)
