package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/ai"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/jobs"
	"github.com/hunt0x110/rpscan/internal/orchestrator"
	"github.com/hunt0x110/rpscan/internal/scope"
)

func (a *app) cmdJobs(args []string) int {
	if len(args) == 0 {
		a.jobsUsage()
		return ExitConfig
	}
	switch args[0] {
	case "run":
		return a.cmdJobsRun(args[1:])
	case "--help", "-h", "help":
		a.jobsUsage()
		return ExitOK
	default:
		a.jobsUsage()
		return ExitConfig
	}
}

func (a *app) jobsUsage() {
	w := a.out
	s := a.style
	fmt.Fprintln(w, s.Bold("rpscan jobs")+" — bounded autonomous runs inside a pre-approved spec")
	fmt.Fprintln(w, "  rpscan jobs run --spec jobs.yaml [--once] [--audit FILE]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "A job repeats only what its spec declares: target, scope file, interval,")
	fmt.Fprintln(w, "run budget and total duration. Every run re-validates scope in code before")
	fmt.Fprintln(w, "any request is made, and every action is appended to the audit log.")
	fmt.Fprintln(w, "AI triage runs only when the spec sets ai_triage: true and AI is enabled.")
}

func (a *app) cmdJobsRun(args []string) int {
	fs := flag.NewFlagSet("jobs run", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	specPath := fs.String("spec", "", "job spec YAML")
	auditPath := fs.String("audit", jobs.AuditPath(a.env), "append-only audit log")
	once := fs.Bool("once", false, "run a single iteration")
	dbPath := fs.String("db", defaultDBPath(a.env), "SQLite history path; 'none' disables history")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if strings.TrimSpace(*specPath) == "" {
		a.errorf("--spec is required\n")
		return ExitConfig
	}
	spec, err := jobs.LoadSpec(*specPath)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	if *once {
		spec.MaxRuns = 1
	}
	auditFile, err := jobs.OpenAudit(*auditPath)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	defer auditFile.Close()

	store, err := a.openOptionalStore(*dbPath)
	if err != nil {
		a.errorf("cannot open persistence database: %v\n", err)
		return ExitReport
	}
	if store != nil {
		defer store.Close()
	}
	exec := a.jobExecutor(spec, store)
	runner := jobs.NewRunner(auditFile)
	results, err := runner.Run(a.ctx, spec, exec)
	if a.json {
		a.printJSON(map[string]any{"job_id": spec.JobID, "runs": results, "audit_log": *auditPath, "error": errString(err)})
	} else {
		fmt.Fprintf(a.out, "\n%s job %s · %d run(s) · audit %s\n", a.style.Bold("JOB"), spec.JobID, len(results), *auditPath)
		for _, r := range results {
			line := fmt.Sprintf("  run %-2d %-8s %2d finding(s)  %s", r.Run, r.Status, r.Findings, r.ReportPath)
			if r.Error != "" {
				line += "  " + a.style.Orange(r.Error)
			}
			fmt.Fprintln(a.out, line)
		}
	}
	if err != nil {
		if errors.Is(err, context.Canceled) {
			if !a.json {
				fmt.Fprintln(a.out, a.style.Orange("job cancelled; the audit log records where it stopped"))
			}
			return ExitError
		}
		a.errorf("job stopped: %v\n", err)
		return ExitError
	}
	return ExitOK
}

// jobExecutor builds the per-run function. Scope is re-checked on every run so a
// later scope edit cannot silently expand a running job.
func (a *app) jobExecutor(spec jobs.Spec, store contracts.Store) jobs.Executor {
	return func(ctx context.Context, s jobs.Spec, run int) (jobs.Result, error) {
		if err := s.Validate(); err != nil {
			return jobs.Result{}, err
		}
		if err := os.MkdirAll(s.ReportDir, 0o700); err != nil {
			return jobs.Result{}, fmt.Errorf("cannot create report dir: %w", err)
		}
		stamp := time.Now().UTC().Format("20060102T150405")
		reportPath := filepath.Join(s.ReportDir, fmt.Sprintf("%s-%s-run%d.json", s.JobID, stamp, run))

		var rep contracts.Report
		var runErr error
		switch s.Mode {
		case jobs.ModeRemotePassive:
			scopeFile, err := scope.Load(s.Scope)
			if err != nil {
				return jobs.Result{}, fmt.Errorf("scope rejected: %w", err)
			}
			if err := scopeFile.Validate(time.Now().UTC()); err != nil {
				return jobs.Result{}, fmt.Errorf("scope expired or invalid: %w", err)
			}
			target, parsedURL, err := scopeFile.Match(s.URL, string(contracts.ModeRemotePassive))
			if err != nil {
				return jobs.Result{}, fmt.Errorf("scope rejected target: %w", err)
			}
			if !target.AllowPassiveScan {
				return jobs.Result{}, errors.New("scope does not allow passive scans for this target")
			}
			rep, runErr = orchestrator.RunRemote(ctx, orchestrator.RemoteOptions{
				Scope: scopeFile, Target: target, URL: parsedURL,
				MaxRequests: target.MaxRequests, MaxResponseBytes: target.MaxResponseBytes,
				Timeout: 10 * time.Second, TotalTimeout: 2 * time.Minute, Concurrency: 4,
				Store: store,
			})
		case jobs.ModeLocalAudit:
			rep, runErr = orchestrator.RunLocal(ctx, orchestrator.LocalOptions{
				Root: s.LocalPath, Store: store,
			})
		default:
			return jobs.Result{}, jobs.ErrInvalidSpec
		}
		res := jobs.Result{Status: "complete", ReportPath: reportPath, Findings: len(rep.Findings)}
		if runErr != nil {
			res.Status = "partial"
			res.Error = runErr.Error()
		}
		if s.AITriage {
			if err := a.triageInto(ctx, &rep); err != nil {
				if res.Error == "" {
					res.Error = "ai triage: " + err.Error()
				} else {
					res.Error += "; ai triage: " + err.Error()
				}
				res.Status = "partial"
			}
		}
		if err := a.writeReportFile(reportPath, rep); err != nil {
			return res, fmt.Errorf("cannot write report: %w", err)
		}
		return res, nil
	}
}

func (a *app) triageInto(ctx context.Context, rep *contracts.Report) error {
	cfg, err := ai.Load(ai.ConfigPath(a.env))
	if err != nil {
		return err
	}
	if !cfg.Enabled() {
		return errors.New("ai_triage requested but AI is disabled")
	}
	key, err := cfg.APIKey()
	if err != nil {
		return err
	}
	provider, err := ai.NewProvider(cfg, key, nil)
	if err != nil {
		return err
	}
	assistance, err := ai.TriageReport(ctx, ai.TriageOptions{Config: cfg, Provider: provider}, *rep)
	if err != nil {
		return err
	}
	rep.AIAssistance = &assistance
	return nil
}
