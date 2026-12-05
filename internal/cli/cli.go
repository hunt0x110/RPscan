// Package cli implements the rpscan command line interface and menu.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hunt0x110/rpscan/internal/buildinfo"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/orchestrator"
	"github.com/hunt0x110/rpscan/internal/report"
	"github.com/hunt0x110/rpscan/internal/scope"
	"github.com/hunt0x110/rpscan/internal/ui"
)

// Exit codes from MVP-SPEC section 15.
const (
	ExitOK      = 0
	ExitError   = 1
	ExitConfig  = 2
	ExitPolicy  = 3
	ExitReport  = 4
	ExitPartial = 5
)

// App carries process-level dependencies so tests can drive the CLI in memory.
type App struct {
	Ctx   context.Context
	In    io.Reader
	Out   io.Writer
	Err   io.Writer
	IsTTY bool
	Now   func() interface{ UTC() }
}

type app struct {
	ctx   context.Context
	in    io.Reader
	out   io.Writer
	errw  io.Writer
	style ui.Style
	json  bool
	quiet bool
	lang  ui.Lang
	isTTY bool
	env   func(string) string
}

// Globals extracted from anywhere on the command line.
type globals struct {
	noColor bool
	json    bool
	quiet   bool
	lang    string
	version bool
	help    bool
}

func parseGlobals(args []string) ([]string, globals) {
	var g globals
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-color" || a == "--no-colour":
			g.noColor = true
		case a == "--json":
			g.json = true
		case a == "--quiet" || a == "-q":
			g.quiet = true
		case a == "--version" || a == "-v":
			g.version = true
			rest = append(rest, a)
		case a == "--help" || a == "-h":
			g.help = true
			rest = append(rest, a)
		case strings.HasPrefix(a, "--lang="):
			g.lang = strings.TrimPrefix(a, "--lang=")
		case a == "--lang" && i+1 < len(args):
			i++
			g.lang = args[i]
		default:
			rest = append(rest, a)
		}
	}
	return rest, g
}

// Main runs the CLI and returns the process exit code.
func Main(ctx context.Context, args []string, in io.Reader, out, errw io.Writer, isTTY bool) int {
	rest, g := parseGlobals(args)
	color := isTTY && !g.noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	lang := g.lang
	if lang == "" {
		lang = os.Getenv("RPSCAN_LANG")
	}
	a := &app{
		ctx:   ctx,
		in:    in,
		out:   out,
		errw:  errw,
		style: ui.Style{Enabled: color},
		json:  g.json,
		quiet: g.quiet || g.json,
		lang:  ui.NormalizeLang(lang),
		isTTY: isTTY,
		env:   os.Getenv,
	}
	if len(rest) == 0 {
		if g.version {
			return a.cmdVersion(nil)
		}
		if g.help {
			a.printHelp()
			return ExitOK
		}
		return a.defaultAction()
	}
	if rest[0] == "--help" || rest[0] == "-h" {
		a.printHelp()
		return ExitOK
	}
	if rest[0] == "--version" || rest[0] == "-v" {
		return a.cmdVersion(nil)
	}
	cmd := rest[0]
	cmdArgs := rest[1:]
	switch cmd {
	case "version":
		return a.cmdVersion(cmdArgs)
	case "help":
		a.printHelp()
		return ExitOK
	case "scan":
		return a.cmdScan(cmdArgs)
	case "audit-local":
		return a.cmdAuditLocal(cmdArgs)
	case "sources":
		return a.cmdSources(cmdArgs)
	case "validate-report":
		return a.cmdValidateReport(cmdArgs)
	case "history":
		return a.cmdHistory(cmdArgs)
	case "compare":
		return a.cmdCompare(cmdArgs)
	case "scope":
		return a.cmdScope(cmdArgs)
	case "ai":
		return a.cmdAI(cmdArgs)
	case "connector":
		return a.cmdConnector(cmdArgs)
	case "jobs":
		return a.cmdJobs(cmdArgs)
	case "owasp":
		return a.cmdOWASP(cmdArgs)
	case "menu":
		return a.cmdMenu(cmdArgs)
	default:
		fmt.Fprintf(a.errw, "unknown command %q\n\n", cmd)
		a.printHelp()
		return ExitConfig
	}
}

func (a *app) defaultAction() int {
	if a.json {
		a.printJSON(map[string]any{
			"error":   "no command specified",
			"usage":   "rpscan <command> [flags]",
			"version": buildinfo.Version,
		})
		return ExitConfig
	}
	if a.isTTY && a.env("RPSCAN_NO_MENU") == "" {
		return a.cmdMenu(nil)
	}
	a.printHelp()
	return ExitOK
}

func (a *app) printf(format string, args ...any) {
	fmt.Fprintf(a.out, format, args...)
}

func (a *app) errorf(format string, args ...any) {
	fmt.Fprintf(a.errw, format, args...)
}

func (a *app) progress(msg string) {
	if a.quiet {
		return
	}
	fmt.Fprintln(a.errw, a.style.Cyan("  │ ")+a.style.Dim(msg))
}

func (a *app) printHelp() {
	w := a.out
	s := a.style
	fmt.Fprintln(w, s.Bold("RPscan")+" — "+buildinfo.Tagline)
	fmt.Fprintln(w, s.Dim("WordPress security auditor for authorized penetration testing and bug bounty work."))
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("USAGE"))
	fmt.Fprintln(w, "  rpscan                          Interactive menu (TTY only)")
	fmt.Fprintln(w, "  rpscan scan --url URL --scope FILE [flags]")
	fmt.Fprintln(w, "  rpscan audit-local --path DIR [flags]")
	fmt.Fprintln(w, "  rpscan audit-local --zip BUNDLE.zip [flags]")
	fmt.Fprintln(w, "  rpscan sources status [--check]")
	fmt.Fprintln(w, "  rpscan history [--id SCAN_ID]")
	fmt.Fprintln(w, "  rpscan compare --base BASE.json --current CURRENT.json [--json]")
	fmt.Fprintln(w, "  rpscan scope validate --scope FILE")
	fmt.Fprintln(w, "  rpscan validate-report --input REPORT.json")
	fmt.Fprintln(w, "  rpscan connector pair --site https://blog.example")
	fmt.Fprintln(w, "  rpscan connector inventory --site https://blog.example [--out FILE]")
	fmt.Fprintln(w, "  rpscan connector scan --site https://blog.example [--fail-on warn|fail]")
	fmt.Fprintln(w, "  rpscan ai status [--check]")
	fmt.Fprintln(w, "  rpscan ai triage --input REPORT.json [--out FILE]")
	fmt.Fprintln(w, "  rpscan jobs run --spec jobs.yaml [--once]")
	fmt.Fprintln(w, "  rpscan owasp coverage [--json]")
	fmt.Fprintln(w, "  rpscan version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("GLOBAL FLAGS"))
	fmt.Fprintln(w, "  --no-color     Disable ANSI colors (also honors NO_COLOR)")
	fmt.Fprintln(w, "  --json         Machine-readable output on stdout")
	fmt.Fprintln(w, "  --quiet, -q    Suppress progress messages")
	fmt.Fprintln(w, "  --lang en|fa|ru  Menu language")
	fmt.Fprintln(w, "  --version      Print version and exit")
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("SCAN FLAGS (passive only)"))
	fmt.Fprintln(w, "  --url URL                  Authorized target URL (must be inside scope)")
	fmt.Fprintln(w, "  --scope FILE               Scope YAML (required)")
	fmt.Fprintln(w, "  --out FILE                 Report path (default rpscan-report.json)")
	fmt.Fprintln(w, "  --mode passive             Only passive mode exists; other values are rejected")
	fmt.Fprintln(w, "  --max-requests N           Lower the scope request cap (hard maximum 100)")
	fmt.Fprintln(w, "  --max-response-bytes N     Lower the scope response cap (hard maximum 8 MiB)")
	fmt.Fprintln(w, "  --timeout DURATION         Per-request timeout (default 10s)")
	fmt.Fprintln(w, "  --total-timeout DURATION   Whole-scan timeout (default 120s)")
	fmt.Fprintln(w, "  --concurrency N            Parallel requests (default 4, maximum 8)")
	fmt.Fprintln(w, "  --offline                  Skip advisory provider network calls")
	fmt.Fprintln(w, "  --allow-private-targets    Only valid with lab_mode + allow_private_targets in scope")
	fmt.Fprintln(w, "  --db FILE                  SQLite history path (\":memory:\" or empty to disable)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("LOCAL AUDIT FLAGS"))
	fmt.Fprintln(w, "  --path DIR                 WordPress root to inspect")
	fmt.Fprintln(w, "  --zip FILE                 Plugin/theme/site ZIP to extract and audit (safe extraction)")
	fmt.Fprintln(w, "                             --path and --zip are mutually exclusive")
	fmt.Fprintln(w, "  --out FILE                 Report path (default rpscan-local-report.json)")
	fmt.Fprintln(w, "  --allow-provider-network   Enable core checksum verification (network)")
	fmt.Fprintln(w, "  --no-semgrep               Skip static analysis even if Semgrep is installed")
	fmt.Fprintln(w, "  --rules FILE               Use a specific Semgrep rule file")
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("OPTIONAL MODULES"))
	fmt.Fprintln(w, "  AI is disabled by default. `rpscan ai configure` enables a local Ollama")
	fmt.Fprintln(w, "  model or an OpenAI-compatible API; `rpscan ai triage` adds explanations only.")
	fmt.Fprintln(w, "  The WordPress connector plugin is optional and read-only; pairing tokens")
	fmt.Fprintln(w, "  are stored with 0600 permissions and never appear in reports.")
	fmt.Fprintln(w, "  `rpscan jobs run` repeats a pre-approved spec with an audit log; it cannot")
	fmt.Fprintln(w, "  add targets or widen scope.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("EXIT CODES"))
	fmt.Fprintln(w, "  0 success · 1 runtime error · 2 invalid configuration/scope · 3 policy violation")
	fmt.Fprintln(w, "  4 invalid/unwritable report or persistence failure · 5 partial run")
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Bold("LINKS"))
	fmt.Fprintln(w, "  https://github.com/hunt0x110")
	fmt.Fprintln(w, "  https://www.linkedin.com/in/rezhunting")
	fmt.Fprintln(w, "  https://x.com/rezhunting")
}

// defaultDBPath resolves the local history database.
func defaultDBPath(env func(string) string) string {
	if p := env("RPSCAN_DB"); p != "" {
		return p
	}
	if xdg := env("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "rpscan", "rpscan.db")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "share", "rpscan", "rpscan.db")
	}
	return "rpscan.db"
}

// writeReportFile writes JSON and validates it before and after encoding.
func (a *app) writeReportFile(path string, rep contracts.Report) error {
	if err := report.ValidateReport(rep); err != nil {
		return err
	}
	return a.writeJSON(path, rep)
}

func (a *app) writeJSON(path string, rep contracts.Report) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".rpscan-report-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := (report.JSONReporter{}).Write(a.ctx, rep, f); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *app) printReportSummary(rep contracts.Report, outPath string) {
	s := a.style
	target := rep.Scan.Target.Origin + rep.Scan.Target.BasePath
	if rep.Scan.Target.Kind == "local" {
		target = "local:" + rep.Scan.Target.LocalRootLabel
	}
	duration := "unknown"
	if rep.Scan.FinishedAt != nil {
		duration = ui.FormatDuration(rep.Scan.FinishedAt.Sub(rep.Scan.StartedAt).Seconds())
	}
	severity := map[string]int{}
	for key, value := range rep.Summary.BySeverity {
		severity[key] = value
	}
	if len(severity) == 0 {
		for _, finding := range rep.Findings {
			severity[finding.Severity.String()]++
		}
	}
	linked := 0
	for _, finding := range rep.Findings {
		if len(finding.EvidenceIDs) > 0 {
			linked++
		}
	}
	evidence := fmt.Sprintf("%d records · %d/%d findings linked", len(rep.Evidence), linked, len(rep.Findings))
	warnings := []string{}
	if rep.Scan.Status != contracts.ScanComplete {
		warnings = append(warnings, "Scan status is "+rep.Scan.Status+"; some checks or persistence may be incomplete.")
	}
	for _, runErr := range rep.Errors {
		warnings = append(warnings, runErr.Code+": "+runErr.Message)
	}
	for _, cov := range rep.Coverage {
		if cov.ErrorMessage != "" {
			warnings = append(warnings, cov.EngineName+": "+cov.ErrorMessage)
		}
	}
	if len(rep.Findings) > 0 {
		warnings = append(warnings, "Version and static-analysis matches are exposure candidates, not proof of exploitability.")
	} else {
		warnings = append(warnings, "NOT_DETECTED is not proof of safety; coverage and limitations still apply.")
	}
	findings := make([]ui.SummaryFinding, 0, len(rep.Findings))
	for _, finding := range rep.Findings {
		findings = append(findings, ui.SummaryFinding{
			Severity: finding.Severity.String(), Confidence: string(finding.Confidence),
			Status: string(finding.Status), Rule: finding.RuleID, Title: finding.Title,
		})
	}
	coverage := make([]ui.SummaryCoverage, 0, len(rep.Coverage))
	for _, cov := range rep.Coverage {
		coverage = append(coverage, ui.SummaryCoverage{Engine: cov.EngineName, Status: cov.Status, Findings: cov.Findings})
	}
	ui.Summary(a.out, s, ui.TerminalWidth(a.env), ui.SummaryInfo{
		Title: "OPERATIONS SUMMARY", Status: rep.Scan.Status, Target: target,
		Mode: string(rep.Scan.Mode), Duration: duration,
		Requests: rep.Summary.RequestsToTarget, Components: rep.Summary.Components,
		Findings: len(rep.Findings), Schema: report.SchemaVersion,
		Evidence: evidence, Severity: severity, FindingRows: findings,
		Coverage: coverage, Warnings: warnings, ReportPath: outPath,
	})
}

func (a *app) printJSON(v any) {
	enc := json.NewEncoder(a.out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// exitFor maps a scan report and error to an exit code.
func exitFor(rep contracts.Report, err error) int {
	if err != nil {
		if errors.Is(err, orchestrator.ErrPersistence) {
			return ExitReport
		}
		var v *scope.Violation
		if errors.As(err, &v) {
			return ExitPolicy
		}
		return ExitError
	}
	switch rep.Scan.Status {
	case contracts.ScanPartial:
		return ExitPartial
	case contracts.ScanCancelled:
		return ExitError
	case contracts.ScanFailed:
		return ExitError
	}
	return ExitOK
}
