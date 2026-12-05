package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/analysis/semgrep"
	"github.com/hunt0x110/rpscan/internal/buildinfo"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/report"
	"github.com/hunt0x110/rpscan/internal/scope"
	"github.com/hunt0x110/rpscan/internal/store/sqlite"
	"github.com/hunt0x110/rpscan/internal/ui"
)

func (a *app) cmdVersion(args []string) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitConfig
	}
	if a.json {
		a.printJSON(map[string]any{
			"name":           buildinfo.Name,
			"product":        buildinfo.Product,
			"version":        buildinfo.Version,
			"schema_version": report.SchemaVersion,
			"build_commit":   buildinfo.Commit,
			"go_version":     runtime.Version(),
			"tagline":        buildinfo.Tagline,
			"network_free":   true,
		})
		return ExitOK
	}
	fmt.Fprintf(a.out, "%s %s\n", buildinfo.Product, buildinfo.Version)
	fmt.Fprintf(a.out, "binary        %s\n", buildinfo.Name)
	fmt.Fprintf(a.out, "report schema %s\n", report.SchemaVersion)
	fmt.Fprintf(a.out, "go            %s\n", runtime.Version())
	if buildinfo.Commit != "" {
		fmt.Fprintf(a.out, "commit        %s\n", buildinfo.Commit)
	}
	fmt.Fprintf(a.out, "tagline       %s\n", buildinfo.Tagline)
	return ExitOK
}

func (a *app) cmdSources(args []string) int {
	fs := flag.NewFlagSet("sources", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	check := fs.Bool("check", false, "perform a live reachability check")
	subName := "status"
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subName = args[0]
		parseArgs = args[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitConfig
	}
	if fs.NArg() > 0 {
		if subName == "status" && fs.NArg() == 1 && fs.Arg(0) == "status" {
			// Allow the flag-before-subcommand form: sources --check status.
		} else {
			fmt.Fprintf(a.errw, "unexpected sources arguments: %s\n", strings.Join(fs.Args(), " "))
			return ExitConfig
		}
	}
	if subName != "status" {
		fmt.Fprintf(a.errw, "unknown sources subcommand %q (expected: status)\n", subName)
		return ExitConfig
	}

	type sourceRow struct {
		Name        string `json:"name"`
		Role        string `json:"role"`
		Status      string `json:"status"`
		Version     string `json:"version,omitempty"`
		Detail      string `json:"detail,omitempty"`
		EnvVariable string `json:"env_variable,omitempty"`
	}
	rows := []sourceRow{
		{Name: "wpvulnerability", Role: "primary advisory source (public, no key)", Status: "configured",
			Detail: "OpenAPI 1.13.0 captured 2026-12-01; cache TTL 24h, stale-if-error 7d"},
		{Name: "wordpress.org", Role: "plugin directory metadata only (not advisories)", Status: "configured"},
	}
	if bin, ok := semgrep.Locate(); ok {
		ver := ""
		ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
		r := &semgrep.Runner{Binary: bin}
		ver, err := r.VersionOf(ctx)
		cancel()
		if err != nil {
			rows = append(rows, sourceRow{Name: "semgrep", Role: "local static analysis", Status: "failed", Detail: err.Error()})
		} else {
			rows = append(rows, sourceRow{Name: "semgrep", Role: "local static analysis", Status: "configured", Version: ver})
		}
	} else {
		rows = append(rows, sourceRow{Name: "semgrep", Role: "local static analysis", Status: "not_available",
			Detail: "install with: pipx install semgrep (optional)"})
	}
	optional := []sourceRow{
		{Name: "wpscan", Role: "optional enrichment", Status: "not_configured", EnvVariable: "WPSCAN_API_TOKEN"},
		{Name: "patchstack", Role: "optional enrichment", Status: "not_configured", EnvVariable: "PATCHSTACK_API_KEY"},
		{Name: "nvd", Role: "optional CVE enrichment", Status: "not_configured", EnvVariable: "NVD_API_KEY"},
	}
	for i := range optional {
		if a.env(optional[i].EnvVariable) != "" {
			optional[i].Status = "configured"
		}
	}
	if *check {
		ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
		defer cancel()
		client := wpvulnerabilityStatus(ctx)
		if err := client; err != nil {
			rows[0].Status = "unreachable"
			rows[0].Detail = err.Error()
			rows[0].Detail = ui.Truncate(rows[0].Detail, 120)
		} else {
			rows[0].Status = "reachable"
		}
	}

	if a.json {
		a.printJSON(map[string]any{"sources": rows, "optional": optional, "checked": *check})
		return ExitOK
	}
	fmt.Fprintln(a.out, a.style.Bold("Data sources"))
	table := make([][]string, 0, len(rows))
	for _, r := range rows {
		det := r.Detail
		if r.Version != "" {
			det = "version " + r.Version
		}
		table = append(table, []string{r.Name, r.Status, r.Role, ui.Truncate(det, 60)})
	}
	ui.Table(a.out, []string{"SOURCE", "STATUS", "ROLE", "DETAIL"}, table)
	fmt.Fprintln(a.out)
	fmt.Fprintln(a.out, a.style.Bold("Optional services (credentials are read from the environment)"))
	optTable := make([][]string, 0, len(optional))
	for _, r := range optional {
		optTable = append(optTable, []string{r.Name, r.Status, r.EnvVariable})
	}
	ui.Table(a.out, []string{"SERVICE", "STATUS", "ENV VARIABLE"}, optTable)
	fmt.Fprintln(a.out)
	fmt.Fprintln(a.out, a.style.Dim("No key is required for the base scan path. Values are never printed."))
	return ExitOK
}

func (a *app) cmdValidateReport(args []string) int {
	fs := flag.NewFlagSet("validate-report", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	input := fs.String("input", "", "report JSON file to validate")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitConfig
	}
	if *input == "" {
		fmt.Fprintln(a.errw, "--input is required")
		return ExitConfig
	}
	data, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintf(a.errw, "cannot read %s: %v\n", *input, err)
		return ExitReport
	}
	if err := report.ValidateReportJSON(data); err != nil {
		if a.json {
			a.printJSON(map[string]any{"valid": false, "input": *input, "error": err.Error()})
			return ExitReport
		}
		fmt.Fprintf(a.errw, "INVALID %s\n%v\n", *input, err)
		return ExitReport
	}
	if a.json {
		a.printJSON(map[string]any{"valid": true, "input": *input, "schema_version": report.SchemaVersion})
		return ExitOK
	}
	fmt.Fprintf(a.out, "VALID %s (schema %s)\n", *input, report.SchemaVersion)
	return ExitOK
}

func (a *app) cmdHistory(args []string) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	db := fs.String("db", defaultDBPath(a.env), "SQLite database path")
	limit := fs.Int("limit", 20, "number of scans to list")
	id := fs.String("id", "", "show one scan id")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitConfig
	}
	if *db == "" {
		fmt.Fprintln(a.errw, "history requires a database (--db)")
		return ExitConfig
	}
	store, err := openStore(*db)
	if err != nil {
		fmt.Fprintf(a.errw, "%v\n", err)
		return ExitReport
	}
	defer store.Close()
	ctx := a.ctx
	if *id != "" {
		rep, err := store.LoadScan(ctx, *id)
		if err != nil {
			fmt.Fprintf(a.errw, "cannot load scan %s: %v\n", *id, err)
			return ExitError
		}
		if a.json {
			a.printJSON(rep)
			return ExitOK
		}
		a.printReportSummary(rep, "")
		return a.exitForReport(rep)
	}
	records, err := store.ListScans(ctx, *limit)
	if err != nil {
		fmt.Fprintf(a.errw, "%v\n", err)
		return ExitReport
	}
	if a.json {
		a.printJSON(records)
		return ExitOK
	}
	if len(records) == 0 {
		fmt.Fprintln(a.out, "No stored scans yet.")
		return ExitOK
	}
	rows := make([][]string, 0, len(records))
	for _, r := range records {
		rows = append(rows, []string{
			ui.Truncate(r.ID, 20), r.Mode, r.Status,
			ui.Truncate(r.Target, 40), r.StartedAt,
			fmt.Sprintf("%d", r.Findings), fmt.Sprintf("%d", r.Components),
		})
	}
	ui.Table(a.out, []string{"SCAN", "MODE", "STATUS", "TARGET", "STARTED", "FINDINGS", "COMPONENTS"}, rows)
	fmt.Fprintln(a.out)
	fmt.Fprintln(a.out, a.style.Dim("Use --id SCAN_ID for the full stored report."))
	return ExitOK
}

func (a *app) cmdCompare(args []string) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	basePath := fs.String("base", "", "baseline report JSON")
	currentPath := fs.String("current", "", "current report JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitConfig
	}
	if *basePath == "" || *currentPath == "" {
		fmt.Fprintln(a.errw, "--base and --current are required")
		return ExitConfig
	}
	base, err := loadReportFile(*basePath)
	if err != nil {
		fmt.Fprintf(a.errw, "cannot read base report %s: %v\n", *basePath, err)
		return ExitReport
	}
	current, err := loadReportFile(*currentPath)
	if err != nil {
		fmt.Fprintf(a.errw, "cannot read current report %s: %v\n", *currentPath, err)
		return ExitReport
	}
	cmp := report.CompareReports(base, current)
	if a.json {
		a.printJSON(cmp)
		return ExitOK
	}
	a.printComparison(cmp, *basePath, *currentPath)
	return ExitOK
}

// loadReportFile decodes a stored or saved JSON report.
func loadReportFile(path string) (contracts.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return contracts.Report{}, err
	}
	var rep contracts.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return contracts.Report{}, fmt.Errorf("invalid report JSON: %w", err)
	}
	return rep, nil
}

func (a *app) printComparison(cmp report.Comparison, basePath, currentPath string) {
	fmt.Fprintf(a.out, "%s  base=%s  current=%s\n",
		a.style.Bold("COMPARISON"), filepath.Base(basePath), filepath.Base(currentPath))
	fmt.Fprintf(a.out, "  %s %d    %s %d    %s %d\n",
		a.style.Green("NEW"), cmp.NewCount,
		a.style.Green("RESOLVED"), cmp.ResolvedCount,
		a.style.Dim("PERSISTENT"), cmp.PersistentCount)
	a.printCompareRows("NEW FINDINGS", cmp.New)
	a.printCompareRows("RESOLVED FINDINGS", cmp.Resolved)
	fmt.Fprintln(a.out)
	fmt.Fprintln(a.out, a.style.Dim("Identity is the finding fingerprint (rule+location fallback), so an unchanged finding is never reported as new."))
}

func (a *app) printCompareRows(title string, refs []report.CompareRef) {
	if len(refs) == 0 {
		return
	}
	fmt.Fprintln(a.out)
	fmt.Fprintln(a.out, a.style.Bold(title))
	rows := make([][]string, 0, len(refs))
	for _, r := range refs {
		rows = append(rows, []string{
			strings.ToUpper(r.Severity), r.RuleID, ui.Truncate(r.Location, 60), r.Status,
		})
	}
	ui.Table(a.out, []string{"SEV", "RULE", "LOCATION", "STATUS"}, rows)
}

func (a *app) exitForReport(rep contracts.Report) int {
	switch rep.Scan.Status {
	case contracts.ScanPartial:
		return ExitPartial
	case contracts.ScanFailed, contracts.ScanCancelled:
		return ExitError
	default:
		return ExitOK
	}
}

func (a *app) cmdScope(args []string) int {
	fs := flag.NewFlagSet("scope", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	file := fs.String("scope", "", "scope YAML file")
	example := fs.Bool("example", false, "print the example scope")
	subName := ""
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subName = args[0]
		parseArgs = args[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitConfig
	}
	if fs.NArg() > 0 {
		if subName == "" && fs.NArg() == 1 && fs.Arg(0) == "validate" {
			subName = "validate"
		} else {
			fmt.Fprintf(a.errw, "unexpected scope arguments: %s\n", strings.Join(fs.Args(), " "))
			return ExitConfig
		}
	}
	if subName != "" && subName != "validate" {
		fmt.Fprintf(a.errw, "unknown scope subcommand %q (expected: validate)\n", subName)
		return ExitConfig
	}
	if *example {
		fmt.Fprint(a.out, exampleScope)
		return ExitOK
	}
	if *file == "" {
		fmt.Fprintln(a.errw, "--scope is required (or use --example)")
		return ExitConfig
	}
	f, err := scope.Load(*file)
	if err != nil {
		fmt.Fprintf(a.errw, "INVALID %s: %v\n", *file, err)
		return ExitConfig
	}
	if err := f.Validate(time.Now().UTC()); err != nil {
		fmt.Fprintf(a.errw, "INVALID %s: %v\n", *file, err)
		return ExitConfig
	}
	// Also validate the JSON shape against the scope schema.
	jsonBytes, err := json.Marshal(f)
	if err == nil {
		if err := report.ValidateScopeJSON(jsonBytes); err != nil {
			fmt.Fprintf(a.errw, "INVALID %s (schema): %v\n", *file, err)
			return ExitConfig
		}
	}
	if a.json {
		a.printJSON(map[string]any{"valid": true, "file": *file, "targets": len(f.Targets),
			"expires_at": f.Engagement.ExpiresAt, "lab_mode": f.Engagement.LabMode})
		return ExitOK
	}
	fmt.Fprintf(a.out, "VALID %s\n  engagement  %s\n  reference   %s\n  expires     %s\n  targets     %d\n  lab_mode    %v\n",
		*file, f.Engagement.Name, f.Engagement.AuthorizationReference,
		f.Engagement.ExpiresAt.Format(time.RFC3339), len(f.Targets), f.Engagement.LabMode)
	return ExitOK
}

func openStore(path string) (*sqlite.Store, error) {
	if path == "" || path == "none" {
		return nil, errors.New("store disabled")
	}
	if path != ":memory:" {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create database directory: %w", err)
			}
		}
	}
	store, err := sqlite.Open(path)
	if err != nil {
		return nil, err
	}
	if err := store.Migrate(context.Background()); err != nil {
		store.Close()
		return nil, err
	}
	if path != ":memory:" {
		if err := os.Chmod(path, 0o600); err != nil {
			store.Close()
			return nil, fmt.Errorf("secure database permissions: %w", err)
		}
	}
	return store, nil
}

const exampleScope = `version: 1
engagement:
  name: "authorized-staging-audit"
  authorization_reference: "ticket-SEC-1042"
  expires_at: "2027-01-31T23:59:59Z"
  lab_mode: false
targets:
  - base_url: "https://staging.example.test/"
    allowed_hosts:
      - "staging.example.test"
    allowed_path_prefixes:
      - "/"
    max_requests: 24
    max_response_bytes: 2097152
    allow_passive_scan: true
    allow_local_audit: false
policy:
  allow_redirects_same_host: true
  max_redirects: 3
  allow_external_asset_fetch: false
  allow_state_changing_methods: false
  allow_private_targets: false
`

// helpers used by both commands and the menu

func boolWord(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func trimLine(s string) string { return strings.TrimSpace(s) }
