// Package jobs runs pre-approved, bounded scan jobs without a human at the
// keyboard. A job can only repeat what its spec already authorizes: it cannot
// add targets, change scope or run longer than its declared limits.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hunt0x110/rpscan/internal/redact"
)

// Job modes mirror the scan modes RPscan actually implements.
const (
	ModeRemotePassive = "remote-passive"
	ModeLocalAudit    = "local-audit"
)

// Hard limits for autonomous execution.
const (
	MinInterval = 30 * time.Second
	MaxInterval = 24 * time.Hour
	MaxRuns     = 50
	MaxDuration = 8 * time.Hour
)

// ErrInvalidSpec is returned for any spec that cannot run safely.
var ErrInvalidSpec = errors.New("jobs: invalid job spec")

// Spec is a declarative job definition. It is the complete authority of the
// job: the runner never extends it at runtime.
type Spec struct {
	JobID              string `yaml:"job_id" json:"job_id"`
	Mode               string `yaml:"mode" json:"mode"`
	URL                string `yaml:"url,omitempty" json:"url,omitempty"`
	Scope              string `yaml:"scope,omitempty" json:"scope,omitempty"`
	LocalPath          string `yaml:"local_path,omitempty" json:"local_path,omitempty"`
	IntervalSeconds    int    `yaml:"interval_seconds" json:"interval_seconds"`
	MaxRuns            int    `yaml:"max_runs" json:"max_runs"`
	MaxDurationSeconds int    `yaml:"max_duration_seconds" json:"max_duration_seconds"`
	ReportDir          string `yaml:"report_dir" json:"report_dir"`
	AITriage           bool   `yaml:"ai_triage" json:"ai_triage"`
	AuthorizedBy       string `yaml:"authorized_by" json:"authorized_by"`
	AuthorizationRef   string `yaml:"authorization_reference,omitempty" json:"authorization_reference,omitempty"`
}

// LoadSpec reads a YAML job spec.
func LoadSpec(path string) (Spec, error) {
	var spec Spec
	data, err := os.ReadFile(path)
	if err != nil {
		return spec, fmt.Errorf("jobs: read spec: %w", err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&spec); err != nil {
		return spec, fmt.Errorf("jobs: parse spec: %w", err)
	}
	return spec, spec.Validate()
}

// Validate rejects specs that would run unbounded or without stated authority.
func (s Spec) Validate() error {
	if strings.TrimSpace(s.JobID) == "" {
		return fmt.Errorf("%w: job_id is required", ErrInvalidSpec)
	}
	if strings.TrimSpace(s.AuthorizedBy) == "" {
		return fmt.Errorf("%w: authorized_by is required (a job needs named authorization)", ErrInvalidSpec)
	}
	switch s.Mode {
	case ModeRemotePassive:
		if strings.TrimSpace(s.URL) == "" || strings.TrimSpace(s.Scope) == "" {
			return fmt.Errorf("%w: remote-passive requires url and scope", ErrInvalidSpec)
		}
		if strings.TrimSpace(s.LocalPath) != "" {
			return fmt.Errorf("%w: remote-passive must not set local_path", ErrInvalidSpec)
		}
	case ModeLocalAudit:
		if strings.TrimSpace(s.LocalPath) == "" {
			return fmt.Errorf("%w: local-audit requires local_path", ErrInvalidSpec)
		}
		if strings.TrimSpace(s.URL) != "" || strings.TrimSpace(s.Scope) != "" {
			return fmt.Errorf("%w: local-audit must not set url or scope", ErrInvalidSpec)
		}
	default:
		return fmt.Errorf("%w: mode must be %s or %s", ErrInvalidSpec, ModeRemotePassive, ModeLocalAudit)
	}
	if strings.TrimSpace(s.ReportDir) == "" {
		return fmt.Errorf("%w: report_dir is required", ErrInvalidSpec)
	}
	if s.MaxRuns < 1 || s.MaxRuns > MaxRuns {
		return fmt.Errorf("%w: max_runs must be between 1 and %d", ErrInvalidSpec, MaxRuns)
	}
	interval := s.Interval()
	if interval < MinInterval || interval > MaxInterval {
		return fmt.Errorf("%w: interval_seconds must be between %d and %d", ErrInvalidSpec, int(MinInterval.Seconds()), int(MaxInterval.Seconds()))
	}
	duration := s.Duration()
	if duration < interval || duration > MaxDuration {
		return fmt.Errorf("%w: max_duration_seconds must be at least one interval and at most %d", ErrInvalidSpec, int(MaxDuration.Seconds()))
	}
	return nil
}

// Interval is the pause between runs.
func (s Spec) Interval() time.Duration { return time.Duration(s.IntervalSeconds) * time.Second }

// Duration is the wall-clock budget for the whole job.
func (s Spec) Duration() time.Duration { return time.Duration(s.MaxDurationSeconds) * time.Second }

// Result is the outcome of one run.
type Result struct {
	Run        int    `json:"run"`
	Status     string `json:"status"`
	ReportPath string `json:"report_path,omitempty"`
	Findings   int    `json:"findings"`
	Error      string `json:"error,omitempty"`
}

// Executor performs one run. It receives a copy of the spec and must validate
// scope on every call: the runner never widens authority.
type Executor func(ctx context.Context, spec Spec, run int) (Result, error)

// Event is one audit record. Every autonomous action produces exactly one.
type Event struct {
	Time      time.Time `json:"time"`
	JobID     string    `json:"job_id"`
	Run       int       `json:"run,omitempty"`
	Event     string    `json:"event"`
	Status    string    `json:"status,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Report    string    `json:"report_path,omitempty"`
	Findings  int       `json:"findings,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	MaxRuns   int       `json:"max_runs"`
	IntervalS int       `json:"interval_seconds"`
	TimeoutS  int       `json:"max_duration_seconds"`
}

// Runner executes specs and writes an append-only audit trail.
type Runner struct {
	Audit  io.Writer
	Now    func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) bool
	MaxErr int
}

// NewRunner builds a runner with production defaults.
func NewRunner(audit io.Writer) *Runner {
	return &Runner{
		Audit:  audit,
		Now:    func() time.Time { return time.Now().UTC() },
		Sleep:  sleepCtx,
		MaxErr: 2,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Run executes the job until it completes its run budget, its time budget ends
// or the context is cancelled, whichever comes first.
func (r *Runner) Run(ctx context.Context, spec Spec, exec Executor) ([]Result, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if exec == nil {
		return nil, fmt.Errorf("%w: no executor", ErrInvalidSpec)
	}
	if r == nil {
		return nil, errors.New("jobs: nil runner")
	}
	if r.Now == nil {
		r.Now = func() time.Time { return time.Now().UTC() }
	}
	if r.Sleep == nil {
		r.Sleep = sleepCtx
	}
	maxErr := r.MaxErr
	if maxErr <= 0 {
		maxErr = 2
	}
	deadline := r.Now().Add(spec.Duration())
	jobCtx, cancel := context.WithTimeout(ctx, spec.Duration())
	defer cancel()

	r.emit(Event{JobID: spec.JobID, Event: "job_start", Status: "running",
		Detail: "bounded job accepted", MaxRuns: spec.MaxRuns,
		IntervalS: spec.IntervalSeconds, TimeoutS: spec.MaxDurationSeconds})
	results := make([]Result, 0, spec.MaxRuns)
	consecutiveErrors := 0
	stopReason := "completed_max_runs"

	for run := 1; run <= spec.MaxRuns; run++ {
		if jobCtx.Err() != nil {
			stopReason = stopReasonFor(ctx, jobCtx)
			break
		}
		if !r.Now().Before(deadline) {
			stopReason = "duration_budget_reached"
			break
		}
		r.emit(Event{JobID: spec.JobID, Run: run, Event: "run_start", Status: "running", MaxRuns: spec.MaxRuns})
		res, err := exec(jobCtx, spec, run)
		res.Run = run
		if err != nil {
			message, _ := redact.String(err.Error())
			res.Status = "failed"
			res.Error = message
			consecutiveErrors++
			r.emit(Event{JobID: spec.JobID, Run: run, Event: "run_error", Status: "failed", Detail: message, MaxRuns: spec.MaxRuns})
		} else {
			consecutiveErrors = 0
			if res.Status == "" {
				res.Status = "complete"
			}
			r.emit(Event{JobID: spec.JobID, Run: run, Event: "run_end", Status: res.Status,
				Report: res.ReportPath, Findings: res.Findings, MaxRuns: spec.MaxRuns})
		}
		results = append(results, res)
		if consecutiveErrors >= maxErr {
			stopReason = "repeated_failures"
			break
		}
		if run == spec.MaxRuns {
			break
		}
		if !r.Sleep(jobCtx, spec.Interval()) {
			stopReason = stopReasonFor(ctx, jobCtx)
			break
		}
	}
	r.emit(Event{JobID: spec.JobID, Event: "job_stop", Status: "stopped", Reason: stopReason, MaxRuns: spec.MaxRuns})
	if stopReason == "cancelled" {
		return results, context.Canceled
	}
	return results, nil
}

func stopReasonFor(parent, job context.Context) string {
	if parent.Err() != nil {
		return "cancelled"
	}
	if errors.Is(job.Err(), context.DeadlineExceeded) {
		return "duration_budget_reached"
	}
	return "cancelled"
}

func (r *Runner) emit(ev Event) {
	if r.Audit == nil {
		return
	}
	ev.Time = r.Now().UTC()
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = r.Audit.Write(append(data, '\n'))
}

// AuditPath resolves the default audit log location.
func AuditPath(env func(string) string) string {
	if p := strings.TrimSpace(env("RPSCAN_AUDIT_LOG")); p != "" {
		return p
	}
	if xdg := strings.TrimSpace(env("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "rpscan", "audit.jsonl")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "state", "rpscan", "audit.jsonl")
	}
	return "rpscan-audit.jsonl"
}

// OpenAudit opens (creating directories as needed) an append-only audit file
// with owner-only permissions.
func OpenAudit(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("jobs: create audit dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("jobs: open audit log: %w", err)
	}
	return f, nil
}
