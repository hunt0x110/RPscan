package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/ai"
	"github.com/hunt0x110/rpscan/internal/analysis/semgrep"
	"github.com/hunt0x110/rpscan/internal/archive"
	"github.com/hunt0x110/rpscan/internal/buildinfo"
	"github.com/hunt0x110/rpscan/internal/connector"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/netx"
	"github.com/hunt0x110/rpscan/internal/orchestrator"
	"github.com/hunt0x110/rpscan/internal/providers/wpvulnerability"
	"github.com/hunt0x110/rpscan/internal/report"
	"github.com/hunt0x110/rpscan/internal/scope"
	"github.com/hunt0x110/rpscan/internal/ui"
)

func flagParseResult(err error) (int, bool) {
	if err == nil {
		return ExitOK, true
	}
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK, false
	}
	return ExitConfig, false
}

func (a *app) cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	targetURL := fs.String("url", "", "authorized target URL")
	scopePath := fs.String("scope", "", "scope YAML file")
	outPath := fs.String("out", "rpscan-report.json", "JSON report path")
	mode := fs.String("mode", "passive", "scan mode (only passive is implemented)")
	maxRequests := fs.Int("max-requests", 0, "lower the scope request cap")
	maxBytes := fs.Int64("max-response-bytes", 0, "lower the scope response cap")
	requestTimeout := fs.Duration("timeout", netx.DefaultRequestTimeout, "per-request timeout")
	totalTimeout := fs.Duration("total-timeout", netx.DefaultTotalTimeout, "whole-scan timeout")
	concurrency := fs.Int("concurrency", netx.DefaultConcurrency, "parallel target requests")
	offline := fs.Bool("offline", false, "skip advisory provider calls")
	allowPrivate := fs.Bool("allow-private-targets", false, "allow a lab target after both lab_mode and policy opt-in")
	dbPath := fs.String("db", defaultDBPath(a.env), "SQLite history path; use 'none' to disable")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if fs.NArg() != 0 {
		a.errorf("unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitConfig
	}
	if strings.ToLower(strings.TrimSpace(*mode)) != string(contracts.ModeRemotePassive) {
		a.errorf("mode %q is not supported: RPscan is passive-only (use --mode passive)\n", *mode)
		return ExitConfig
	}
	if strings.TrimSpace(*targetURL) == "" {
		a.errorf("--url is required\n")
		return ExitConfig
	}
	if strings.TrimSpace(*scopePath) == "" {
		a.errorf("--scope is required\n")
		return ExitConfig
	}
	if *requestTimeout <= 0 || *requestTimeout > 30*time.Second {
		a.errorf("--timeout must be greater than zero and at most 30s\n")
		return ExitConfig
	}
	if *totalTimeout <= 0 || *totalTimeout > 10*time.Minute {
		a.errorf("--total-timeout must be greater than zero and at most 10m\n")
		return ExitConfig
	}
	if *concurrency < 1 || *concurrency > 8 {
		a.errorf("--concurrency must be between 1 and 8\n")
		return ExitConfig
	}

	scopeFile, err := scope.Load(*scopePath)
	if err != nil {
		a.errorf("invalid scope: %v\n", err)
		return ExitConfig
	}
	if err := scopeFile.Validate(time.Now().UTC()); err != nil {
		a.errorf("invalid scope: %v\n", err)
		return ExitConfig
	}
	target, parsedURL, err := scopeFile.Match(*targetURL, string(contracts.ModeRemotePassive))
	if err != nil {
		var violation *scope.Violation
		if errors.As(err, &violation) {
			a.errorf("%v\n", err)
			return ExitPolicy
		}
		a.errorf("invalid target URL: %v\n", err)
		return ExitConfig
	}
	if !target.AllowPassiveScan {
		a.errorf("target does not allow passive scans\n")
		return ExitPolicy
	}
	if *allowPrivate {
		if !scopeFile.Policy.AllowPrivateTargets || !scopeFile.Engagement.LabMode {
			a.errorf("--allow-private-targets requires policy.allow_private_targets=true and engagement.lab_mode=true\n")
			return ExitConfig
		}
	}

	requests := target.MaxRequests
	if *maxRequests != 0 {
		if *maxRequests < 1 || *maxRequests > target.MaxRequests {
			a.errorf("--max-requests must be between 1 and the scope value (%d)\n", target.MaxRequests)
			return ExitConfig
		}
		requests = *maxRequests
	}
	responseBytes := target.MaxResponseBytes
	if *maxBytes != 0 {
		if *maxBytes < 1024 || *maxBytes > target.MaxResponseBytes {
			a.errorf("--max-response-bytes must be between 1024 and the scope value (%d)\n", target.MaxResponseBytes)
			return ExitConfig
		}
		responseBytes = *maxBytes
	}

	store, err := a.openOptionalStore(*dbPath)
	if err != nil {
		a.errorf("cannot open persistence database: %v\n", err)
		return ExitReport
	}
	if store != nil {
		defer store.Close()
	}

	scanCtx, cancel := context.WithTimeout(a.ctx, *totalTimeout)
	defer cancel()
	rep, runErr := orchestrator.RunRemote(scanCtx, orchestrator.RemoteOptions{
		Scope:            scopeFile,
		Target:           target,
		URL:              parsedURL,
		Offline:          *offline,
		AllowPrivate:     *allowPrivate,
		MaxRequests:      requests,
		MaxResponseBytes: responseBytes,
		Timeout:          *requestTimeout,
		TotalTimeout:     *totalTimeout,
		Concurrency:      *concurrency,
		Store:            store,
		Progress:         a.progress,
	})
	if werr := a.writeReportFile(*outPath, rep); werr != nil {
		a.errorf("cannot write report: %v\n", werr)
		return ExitReport
	}
	if a.json {
		a.printJSON(rep)
	} else {
		a.printReportSummary(rep, *outPath)
	}
	return exitFor(rep, runErr)
}

func (a *app) cmdAuditLocal(args []string) int {
	fs := flag.NewFlagSet("audit-local", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	root := fs.String("path", "", "local WordPress root")
	zipPath := fs.String("zip", "", "local plugin/theme/site ZIP to extract and audit")
	outPath := fs.String("out", "rpscan-local-report.json", "JSON report path")
	allowNetwork := fs.Bool("allow-provider-network", false, "allow core checksum lookup")
	noSemgrep := fs.Bool("no-semgrep", false, "disable local Semgrep analysis")
	rules := fs.String("rules", "", "explicit Semgrep rule file")
	dbPath := fs.String("db", defaultDBPath(a.env), "SQLite history path; use 'none' to disable")
	timeout := fs.Duration("timeout", 10*time.Minute, "local audit timeout")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if fs.NArg() != 0 {
		a.errorf("unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitConfig
	}
	if strings.TrimSpace(*root) == "" && strings.TrimSpace(*zipPath) == "" {
		a.errorf("--path or --zip is required\n")
		return ExitConfig
	}
	if strings.TrimSpace(*root) != "" && strings.TrimSpace(*zipPath) != "" {
		a.errorf("--path and --zip are mutually exclusive\n")
		return ExitConfig
	}
	if *timeout <= 0 || *timeout > 30*time.Minute {
		a.errorf("--timeout must be greater than zero and at most 30m\n")
		return ExitConfig
	}
	store, err := a.openOptionalStore(*dbPath)
	if err != nil {
		a.errorf("cannot open persistence database: %v\n", err)
		return ExitReport
	}
	if store != nil {
		defer store.Close()
	}

	auditRoot := *root
	label := ""
	if strings.TrimSpace(*zipPath) != "" {
		tmp, terr := os.MkdirTemp("", "rpscan-audit-*")
		if terr != nil {
			a.errorf("cannot create extraction directory: %v\n", terr)
			return ExitError
		}
		defer os.RemoveAll(tmp)
		stats, xerr := archive.ExtractZip(*zipPath, tmp, archive.DefaultLimits())
		if xerr != nil {
			a.errorf("cannot extract %s: %v\n", *zipPath, xerr)
			return ExitConfig
		}
		a.progress(fmt.Sprintf("extracted %d files (%d bytes) from %s", stats.Files, stats.Bytes, filepath.Base(*zipPath)))
		auditRoot = tmp
		label = strings.TrimSuffix(filepath.Base(*zipPath), filepath.Ext(*zipPath))
	}

	auditCtx, cancel := context.WithTimeout(a.ctx, *timeout)
	defer cancel()
	rep, runErr := orchestrator.RunLocal(auditCtx, orchestrator.LocalOptions{
		Root:                 auditRoot,
		Label:                label,
		AllowProviderNetwork: *allowNetwork,
		SemgrepRules:         *rules,
		SkipSemgrep:          *noSemgrep,
		Store:                store,
		Progress:             a.progress,
	})
	if werr := a.writeReportFile(*outPath, rep); werr != nil {
		a.errorf("cannot write report: %v\n", werr)
		return ExitReport
	}
	if a.json {
		a.printJSON(rep)
	} else {
		a.printReportSummary(rep, *outPath)
	}
	return exitFor(rep, runErr)
}

func (a *app) openOptionalStore(path string) (contracts.Store, error) {
	if strings.TrimSpace(path) == "" || path == "none" {
		return nil, nil
	}
	return openStore(path)
}

func wpvulnerabilityStatus(ctx context.Context) error {
	return wpvulnerability.New().Status(ctx)
}

func (a *app) cmdMenu(args []string) int {
	if len(args) > 0 {
		if args[0] == "--help" || args[0] == "-h" {
			fmt.Fprintln(a.out, "Usage: rpscan menu")
			fmt.Fprintln(a.out, "Interactive operations console. Every action invokes a real CLI path.")
			return ExitOK
		}
		a.errorf("menu does not accept arguments\n")
		return ExitConfig
	}
	if a.json {
		a.printJSON(map[string]any{"error": "menu is interactive and unavailable in --json mode"})
		return ExitConfig
	}
	width := ui.TerminalWidth(a.env)
	labels := ui.LabelsFor(string(a.lang))
	a.printMenuBanner(labels, width)
	scanner := bufio.NewScanner(a.in)
	for {
		ui.Menu(a.out, a.style, width, a.menuInfo(labels))
		if !scanner.Scan() {
			return ExitOK
		}
		choice := strings.ToLower(strings.TrimSpace(scanner.Text()))
		switch choice {
		case "1":
			a.selected(labels.PassiveScan, "REMOTE")
			a.menuRemoteScan(scanner, &labels, false)
		case "2":
			a.selected(labels.OfflineScan, "OFFLINE")
			a.menuRemoteScan(scanner, &labels, true)
		case "3":
			a.selected(labels.LocalAudit, "LOCAL")
			a.menuLocalAudit(scanner, &labels, false)
		case "4":
			a.selected(labels.Integrity, "INTEGRITY")
			a.menuLocalAudit(scanner, &labels, true)
		case "5":
			a.selected(labels.Connector, "CONNECTOR")
			a.menuConnector(scanner, &labels)
		case "6":
			a.selected(labels.AIAssistant, "AI")
			a.menuAITriage(scanner, &labels)
		case "7":
			a.selected(labels.AIConfig, "AI")
			a.menuAIConfig(scanner, &labels)
		case "8":
			a.selected(labels.Jobs, "AUTOMATION")
			a.menuJobs(scanner, &labels)
		case "9":
			a.selected(labels.OWASP, "COVERAGE")
			_ = a.cmdOWASP([]string{"coverage"})
		case "10":
			a.selected(labels.Sources, "INTEL")
			_ = a.cmdSources([]string{"status"})
		case "11":
			a.selected(labels.Scope, "SCOPE")
			path := a.prompt(scanner, labels.PromptScope, "scope.yaml")
			_ = a.cmdScope([]string{"validate", "--scope", path})
		case "12":
			a.selected(labels.History, "HISTORY")
			_ = a.cmdHistory([]string{})
		case "13":
			a.selected(labels.HelpLang, "SYSTEM")
			lang := a.prompt(scanner, "Language / زبان / Язык [en|fa|ru] ("+string(a.lang)+"): ", string(a.lang))
			a.lang = ui.NormalizeLang(lang)
			labels = ui.LabelsFor(string(a.lang))
			a.printMenuBanner(labels, width)
			a.printHelp()
		case "h", "?":
			a.selected(labels.HelpLang, "SYSTEM")
			a.printHelp()
		case "0", "q", "quit", "exit":
			fmt.Fprintln(a.out, a.style.Dim(labels.Goodbye))
			return ExitOK
		default:
			fmt.Fprintln(a.out, a.style.Orange("[!] "+labels.Invalid))
		}
	}
}

func (a *app) selected(label, tag string) {
	fmt.Fprintf(a.out, "\n%s %s %s\n", a.style.Green("▸"), a.style.Bold(label), a.style.Dim("["+tag+"]"))
}

func (a *app) menuInfo(labels ui.Labels) ui.MenuInfo {
	return ui.MenuInfo{
		Title: labels.MenuTitle,
		Sections: []ui.MenuSection{
			{Title: labels.RemoteSection, Options: []ui.MenuOption{
				{Key: "1", Label: labels.PassiveScan, Description: labels.PassiveScanDesc, Tag: "REMOTE"},
				{Key: "2", Label: labels.OfflineScan, Description: labels.OfflineScanDesc, Tag: "OFFLINE"},
			}},
			{Title: labels.LocalSection, Options: []ui.MenuOption{
				{Key: "3", Label: labels.LocalAudit, Description: labels.LocalAuditDesc, Tag: "LOCAL"},
				{Key: "4", Label: labels.Integrity, Description: labels.IntegrityDesc, Tag: "INTEGRITY"},
			}},
			{Title: labels.IntelSection, Options: []ui.MenuOption{
				{Key: "5", Label: labels.Connector, Description: labels.ConnectorDesc, Tag: "CONNECTOR"},
				{Key: "6", Label: labels.AIAssistant, Description: labels.AIDesc, Tag: "AI"},
				{Key: "7", Label: labels.AIConfig, Description: labels.AIConfigDesc, Tag: "AI"},
				{Key: "8", Label: labels.Jobs, Description: labels.JobsDesc, Tag: "AUTOMATION"},
				{Key: "9", Label: labels.OWASP, Description: labels.OWASPDesc, Tag: "COVERAGE"},
				{Key: "10", Label: labels.Sources, Description: labels.SourcesDesc, Tag: "INTEL"},
				{Key: "11", Label: labels.Scope, Description: labels.ScopeDesc, Tag: "SCOPE"},
			}},
			{Title: labels.ArchiveSection, Options: []ui.MenuOption{
				{Key: "12", Label: labels.History, Description: labels.HistoryDesc, Tag: "HISTORY"},
			}},
			{Title: labels.SystemSection, Options: []ui.MenuOption{
				{Key: "13", Label: labels.HelpLang, Description: labels.HelpDesc, Tag: "SYSTEM"},
				{Key: "q", Label: labels.Exit, Description: "", Tag: "SIGN OFF"},
			}},
		},
		Warning: labels.Warning, Hint: labels.Hint, Prompt: labels.Choose,
		Links: []string{
			"https://github.com/hunt0x110",
			"https://www.linkedin.com/in/rezhunting",
			"https://x.com/rezhunting",
		},
	}
}

func (a *app) menuRemoteScan(scanner *bufio.Scanner, labels *ui.Labels, offline bool) {
	target := a.prompt(scanner, labels.PromptURL, "")
	if target == "" {
		fmt.Fprintln(a.out, a.style.Orange("[!] "+labels.Invalid))
		return
	}
	scopePath := a.prompt(scanner, labels.PromptScope, "scope.yaml")
	outPath := a.prompt(scanner, labels.PromptOut, "rpscan-report.json")
	args := []string{"--url", target, "--scope", scopePath, "--out", outPath, "--mode", "passive"}
	if offline {
		args = append(args, "--offline")
	}
	_ = a.cmdScan(args)
}

func (a *app) menuLocalAudit(scanner *bufio.Scanner, labels *ui.Labels, integrity bool) {
	path := a.prompt(scanner, labels.PromptPath, "")
	if path == "" {
		fmt.Fprintln(a.out, a.style.Orange("[!] "+labels.Invalid))
		return
	}
	outPath := a.prompt(scanner, labels.PromptOut, "rpscan-local-report.json")
	args := []string{"--path", path, "--out", outPath}
	if integrity {
		args = append(args, "--allow-provider-network")
	}
	_ = a.cmdAuditLocal(args)
}

func (a *app) prompt(scanner *bufio.Scanner, label, fallback string) string {
	fmt.Fprint(a.out, label)
	if !scanner.Scan() {
		return fallback
	}
	value := strings.TrimSpace(scanner.Text())
	if value == "" {
		return fallback
	}
	return value
}

func (a *app) printMenuBanner(labels ui.Labels, width int) {
	primary := []ui.SourceStatus{
		{Name: "wpvulnerability", Status: "configured", Detail: "primary advisory source; no key required"},
		{Name: "wordpress.org", Status: "configured", Detail: "plugin metadata only"},
	}
	optional := []ui.SourceStatus{
		{Name: "wpscan", Status: "not_configured", Detail: "optional; WPSCAN_API_TOKEN"},
		{Name: "patchstack", Status: "not_configured", Detail: "optional; PATCHSTACK_API_KEY"},
		{Name: "nvd", Status: "not_configured", Detail: "optional; NVD_API_KEY"},
	}
	if _, ok := semgrep.Locate(); ok {
		optional = append(optional, ui.SourceStatus{Name: "semgrep", Status: "configured", Detail: "installed (optional)"})
	} else {
		optional = append(optional, ui.SourceStatus{Name: "semgrep", Status: "not_available", Detail: "optional local analysis"})
	}
	ui.Banner(a.out, ui.BannerInfo{
		Version: buildinfo.Version, Tagline: buildinfo.Tagline,
		Schema: report.SchemaVersion, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Mode: "passive / read-only", Scope: a.menuScopeStatus(labels), Width: width, Style: a.style,
		Primary: primary, Optional: optional,
		Links: []string{
			"https://github.com/hunt0x110",
			"https://www.linkedin.com/in/rezhunting",
			"https://x.com/rezhunting",
		},
	})
}

func (a *app) menuScopeStatus(labels ui.Labels) string {
	const path = "scope.yaml"
	if _, err := os.Stat(path); err != nil {
		return labels.ScopeNotLoaded
	}
	f, err := scope.Load(path)
	if err != nil || f.Validate(time.Now().UTC()) != nil {
		return labels.ScopeInvalid
	}
	return labels.ScopeReady
}

// menuConnector pairs a site (printing the token once) or pulls its read-only
// inventory when a pairing already exists.
func (a *app) menuConnector(scanner *bufio.Scanner, labels *ui.Labels) {
	site := a.prompt(scanner, labels.PromptSite, "")
	if site == "" {
		fmt.Fprintln(a.out, a.style.Orange("[!] "+labels.Invalid))
		return
	}
	store, err := connector.LoadStore(connector.StorePath(a.env))
	if err == nil {
		if normalized, nerr := connector.NormalizeSite(site); nerr == nil {
			if _, ferr := store.Find(normalized); ferr == nil {
				_ = a.cmdConnector([]string{"inventory", "--site", normalized})
				return
			}
		}
	}
	_ = a.cmdConnector([]string{"pair", "--site", site})
}

// menuAITriage annotates an existing report into a new file so the original
// evidence file is never overwritten by model output.
func (a *app) menuAITriage(scanner *bufio.Scanner, labels *ui.Labels) {
	reportPath := a.prompt(scanner, labels.PromptReport, "rpscan-report.json")
	if reportPath == "" {
		fmt.Fprintln(a.out, a.style.Orange("[!] "+labels.Invalid))
		return
	}
	out := strings.TrimSuffix(reportPath, ".json") + ".ai.json"
	_ = a.cmdAI([]string{"triage", "--input", reportPath, "--out", out})
}

// menuAIConfig walks the operator through the three AI modes.
func (a *app) menuAIConfig(scanner *bufio.Scanner, labels *ui.Labels) {
	cfg, err := ai.Load(ai.ConfigPath(a.env))
	if err != nil {
		a.errorf("%v\n", err)
		return
	}
	fmt.Fprintf(a.out, "%s mode=%s provider=%s model=%s\n", a.style.Dim("current:"), cfg.Mode, cfg.Provider, cfg.Model)
	mode := a.prompt(scanner, labels.PromptMode, string(cfg.Mode))
	if mode == "" {
		return
	}
	if strings.EqualFold(mode, string(ai.ModeDisabled)) {
		_ = a.cmdAIConfigure([]string{"--mode", string(ai.ModeDisabled)})
		return
	}
	provider := a.prompt(scanner, "Provider [ollama-local|openai-compatible]: ", cfg.Provider)
	if provider == string(ai.ProviderNone) || provider == "" {
		fmt.Fprintln(a.out, a.style.Orange("[!] a provider is required for assisted mode"))
		return
	}
	model := a.prompt(scanner, "Model name: ", cfg.Model)
	baseURL := a.prompt(scanner, "Base URL: ", cfg.BaseURL)
	args := []string{"--mode", mode, "--provider", provider, "--model", model, "--base-url", baseURL}
	if keyFile := a.prompt(scanner, "API key file (empty for a local model): ", ""); keyFile != "" {
		args = append(args, "--api-key-file", keyFile)
	}
	_ = a.cmdAIConfigure(args)
}

// menuJobs starts a bounded job from a spec file.
func (a *app) menuJobs(scanner *bufio.Scanner, labels *ui.Labels) {
	spec := a.prompt(scanner, labels.PromptSpec, "jobs.yaml")
	if spec == "" {
		fmt.Fprintln(a.out, a.style.Orange("[!] "+labels.Invalid))
		return
	}
	_ = a.cmdJobs([]string{"run", "--spec", spec})
}
