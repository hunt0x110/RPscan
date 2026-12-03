package contracts

import (
	"context"
	"io"
	"net/http"
	"time"
)

// Budget is the hard upper bound for a scan. Providers have their own budget.
type Budget struct {
	MaxRequests      int
	MaxResponseBytes int64
	MaxRedirects     int
	RequestTimeout   time.Duration
	TotalTimeout     time.Duration
	MaxConcurrency   int
}

// Target is an authorized base URL plus the hosts/paths allowed under it.
type Target struct {
	BaseURL         string
	AllowedHosts    []string
	AllowedPrefixes []string
	LabMode         bool
}

// Emitter collects what an engine discovers. Engines produce candidates, not
// finished findings.
type Emitter interface {
	AddComponent(Component)
	AddObservation(Observation)
	AddCandidate(FindingCandidate)
}

// EngineInput is everything an engine may consume. Engines never receive a raw
// *http.Client: HTTP access goes through the scoped client only.
type EngineInput struct {
	ScanID       string
	Mode         Mode
	Target       Target
	LocalRoot    string
	Budget       Budget
	Root         *FetchResult
	Extra        map[string]*FetchResult
	Components   []Component
	Observations []Observation
	Evidence     EvidenceRecorder
	HTTP         ScopedHTTP
	Emit         Emitter
	Now          time.Time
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

// Engine executes one bounded audit capability.
type Engine interface {
	Name() string
	Version() string
	SupportedModes() []Mode
	RequiredCapabilities() []string
	Run(ctx context.Context, in EngineInput) ([]FindingCandidate, error)
}

// ScopedHTTP is the only way engines may reach the target.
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

type VersionRange struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Operator     string `json:"operator,omitempty"`
	Version      string `json:"version,omitempty"`
}

// Advisory is a normalized provider record. Provenance fields are mandatory.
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
	Description       string
	References        []string
	PublishedAt       *string
	UpdatedAt         *string
	SourceURL         string
	RetrievedAt       string
	ProviderUpdatedAt *string
	RawHash           string
}

type ProviderResult struct {
	Provider        string
	Advisories      []Advisory
	RetrievedAt     string
	ProviderUpdated string
	CacheStatus     string // fresh, stale, miss, bypassed
	Limitations     []string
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

// Fetcher performs one scoped HTTP request. Implemented by internal/netx.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string) (*FetchResult, error)
	Requests() int
	Bytes() int64
}

type FetchResult struct {
	URL       string
	Status    int
	Headers   http.Header
	Body      []byte
	Truncated bool
	BytesRead int64
	TLS       *TLSInfo
	Duration  time.Duration
}

type TLSInfo struct {
	Version   string
	Cipher    string
	Server    string
	Issuer    string
	NotAfter  time.Time
	Resumed   bool
	Verified  bool
	Protocols []string
}
