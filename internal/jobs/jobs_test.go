package jobs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func remoteSpec() Spec {
	return Spec{
		JobID: "nightly-lab", Mode: ModeRemotePassive,
		URL: "https://lab.example.test", Scope: "scope.yaml",
		IntervalSeconds: 60, MaxRuns: 3, MaxDurationSeconds: 600,
		ReportDir: "reports", AuthorizedBy: "operator@example.test",
	}
}

func TestSpecValidation(t *testing.T) {
	cases := []struct {
		name  string
		mut   func(*Spec)
		valid bool
	}{
		{"remote ok", func(s *Spec) {}, true},
		{"local ok", func(s *Spec) { s.Mode = ModeLocalAudit; s.URL = ""; s.Scope = ""; s.LocalPath = "/var/www/wp" }, true},
		{"no authorized_by", func(s *Spec) { s.AuthorizedBy = " " }, false},
		{"remote without scope", func(s *Spec) { s.Scope = "" }, false},
		{"local with url", func(s *Spec) { s.Mode = ModeLocalAudit; s.LocalPath = "/var/www/wp" }, false},
		{"unknown mode", func(s *Spec) { s.Mode = "active" }, false},
		{"interval too small", func(s *Spec) { s.IntervalSeconds = 5 }, false},
		{"max runs too high", func(s *Spec) { s.MaxRuns = MaxRuns + 1 }, false},
		{"duration under one interval", func(s *Spec) { s.MaxDurationSeconds = 30 }, false},
		{"no report dir", func(s *Spec) { s.ReportDir = "" }, false},
	}
	for _, tc := range cases {
		spec := remoteSpec()
		tc.mut(&spec)
		err := spec.Validate()
		if tc.valid && err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if !tc.valid && err == nil {
			t.Fatalf("%s: expected validation error", tc.name)
		}
	}
}

func TestRunnerHonoursRunBudgetAndWritesAudit(t *testing.T) {
	var audit bytes.Buffer
	var seen []int
	runner := NewRunner(&audit)
	runner.Sleep = func(context.Context, time.Duration) bool { return true }
	results, err := runner.Run(context.Background(), remoteSpec(), func(ctx context.Context, spec Spec, run int) (Result, error) {
		seen = append(seen, run)
		return Result{Status: "complete", ReportPath: "reports/r.json", Findings: run}, nil
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(results) != 3 || len(seen) != 3 {
		t.Fatalf("expected 3 runs, got %d", len(seen))
	}
	events := readEvents(t, audit.Bytes())
	if events[0].Event != "job_start" {
		t.Fatalf("first event = %s", events[0].Event)
	}
	last := events[len(events)-1]
	if last.Event != "job_stop" || last.Reason != "completed_max_runs" {
		t.Fatalf("last event = %+v", last)
	}
	starts, ends := 0, 0
	for _, ev := range events {
		switch ev.Event {
		case "run_start":
			starts++
		case "run_end":
			ends++
		}
		if ev.JobID != "nightly-lab" {
			t.Fatalf("audit event lost job id: %+v", ev)
		}
	}
	if starts != 3 || ends != 3 {
		t.Fatalf("run events = %d/%d", starts, ends)
	}
}

func TestRunnerStopsOnCancellation(t *testing.T) {
	var audit bytes.Buffer
	runner := NewRunner(&audit)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	runner.Sleep = func(c context.Context, d time.Duration) bool {
		cancel()
		return false
	}
	results, err := runner.Run(ctx, remoteSpec(), func(context.Context, Spec, int) (Result, error) {
		calls++
		return Result{Status: "complete"}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if calls != 1 || len(results) != 1 {
		t.Fatalf("cancellation must stop after the running iteration, calls=%d", calls)
	}
	events := readEvents(t, audit.Bytes())
	if got := events[len(events)-1]; got.Event != "job_stop" || got.Reason != "cancelled" {
		t.Fatalf("stop event = %+v", got)
	}
}

func TestRunnerStopsAfterRepeatedFailures(t *testing.T) {
	var audit bytes.Buffer
	runner := NewRunner(&audit)
	runner.Sleep = func(context.Context, time.Duration) bool { return true }
	calls := 0
	_, err := runner.Run(context.Background(), remoteSpec(), func(context.Context, Spec, int) (Result, error) {
		calls++
		return Result{}, errors.New(`provider failed with token=supersecretvalue`)
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected stop after 2 failures, got %d calls", calls)
	}
	if strings.Contains(audit.String(), "supersecretvalue") {
		t.Fatalf("audit log leaked a secret: %s", audit.String())
	}
	events := readEvents(t, audit.Bytes())
	if events[len(events)-1].Reason != "repeated_failures" {
		t.Fatalf("reason = %s", events[len(events)-1].Reason)
	}
}

func TestRunnerStopsAtDurationBudget(t *testing.T) {
	var audit bytes.Buffer
	runner := NewRunner(&audit)
	now := time.Unix(0, 0)
	runner.Now = func() time.Time { return now }
	runner.Sleep = func(context.Context, time.Duration) bool { now = now.Add(2 * time.Minute); return true }
	spec := remoteSpec()
	spec.MaxRuns = 10
	spec.MaxDurationSeconds = 180
	results, err := runner.Run(context.Background(), spec, func(context.Context, Spec, int) (Result, error) {
		return Result{Status: "complete"}, nil
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(results) == 0 || len(results) >= spec.MaxRuns {
		t.Fatalf("duration budget did not stop the job: %d runs", len(results))
	}
	events := readEvents(t, audit.Bytes())
	if events[len(events)-1].Reason != "duration_budget_reached" {
		t.Fatalf("reason = %s", events[len(events)-1].Reason)
	}
}

func TestRunnerRequiresExecutorAndAuditIsOptional(t *testing.T) {
	runner := NewRunner(nil)
	if _, err := runner.Run(context.Background(), remoteSpec(), nil); err == nil {
		t.Fatalf("missing executor must fail")
	}
	runner.Sleep = func(context.Context, time.Duration) bool { return true }
	spec := remoteSpec()
	spec.MaxRuns = 1
	if _, err := runner.Run(context.Background(), spec, func(context.Context, Spec, int) (Result, error) {
		return Result{Status: "complete"}, nil
	}); err != nil {
		t.Fatalf("nil audit writer must be allowed: %v", err)
	}
}

func readEvents(t *testing.T, data []byte) []Event {
	t.Helper()
	var out []Event
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("audit line is not JSON: %v (%s)", err, sc.Text())
		}
		out = append(out, ev)
	}
	if len(out) == 0 {
		t.Fatalf("no audit events written")
	}
	return out
}
