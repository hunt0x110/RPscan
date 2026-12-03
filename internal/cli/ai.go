package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hunt0x110/rpscan/internal/ai"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/report"
)

func readReportFile(path string) (contracts.Report, error) {
	var rep contracts.Report
	data, err := os.ReadFile(path)
	if err != nil {
		return rep, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		return rep, fmt.Errorf("%s is not a valid JSON report: %w", path, err)
	}
	if err := report.ValidateReport(rep); err != nil {
		return rep, err
	}
	return rep, nil
}

func (a *app) cmdAI(args []string) int {
	if len(args) == 0 {
		a.aiUsage()
		return ExitConfig
	}
	switch args[0] {
	case "status":
		return a.cmdAIStatus(args[1:])
	case "configure":
		return a.cmdAIConfigure(args[1:])
	case "triage":
		return a.cmdAITriage(args[1:])
	case "--help", "-h", "help":
		a.aiUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.errw, "unknown ai subcommand %q\n", args[0])
		a.aiUsage()
		return ExitConfig
	}
}

func (a *app) aiUsage() {
	w := a.out
	fmt.Fprintln(w, a.style.Bold("rpscan ai")+" — optional AI assistance (disabled by default)")
	fmt.Fprintln(w, "  rpscan ai status [--check]")
	fmt.Fprintln(w, "  rpscan ai configure --mode assisted|bounded|disabled [flags]")
	fmt.Fprintln(w, "  rpscan ai triage --input REPORT.json [--out REPORT.json]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, a.style.Bold("CONFIGURE FLAGS"))
	fmt.Fprintln(w, "  --provider openai-compatible|ollama-local")
	fmt.Fprintln(w, "  --base-url URL            e.g. https://api.example.com/v1 or http://127.0.0.1:11434")
	fmt.Fprintln(w, "  --model NAME              model identifier served by the provider")
	fmt.Fprintln(w, "  --api-key-file PATH       file containing the key (never passed inline)")
	fmt.Fprintln(w, "  --max-requests N          provider calls per run (1-25, default 4)")
	fmt.Fprintln(w, "  --timeout SECONDS         per-request timeout (1-120, default 60)")
	fmt.Fprintln(w, "  --max-output-tokens N     completion cap (64-4096, default 1024)")
	fmt.Fprintln(w, "  --allow-source-code       include static-analysis excerpts in the prompt")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Triage is additive: explanations and remediation hints are stored under")
	fmt.Fprintln(w, "ai_assistance. Finding status, severity and confidence are never changed.")
}

func (a *app) cmdAIStatus(args []string) int {
	fs := flag.NewFlagSet("ai status", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	check := fs.Bool("check", false, "probe the configured provider (no prompt is sent)")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	path := ai.ConfigPath(a.env)
	cfg, err := ai.Load(path)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	status := map[string]any{
		"config_path": path,
		"config":      cfg.Redacted(),
		"enabled":     cfg.Enabled(),
	}
	if !cfg.Enabled() {
		status["state"] = "disabled"
		status["note"] = "manual scanning is fully available; no AI request can be made"
		if a.json {
			a.printJSON(status)
			return ExitOK
		}
		fmt.Fprintf(a.out, "%s AI %s\n", a.style.Bold("RPscan"), a.style.Dim("· disabled (default)"))
		fmt.Fprintf(a.out, "  config     %s\n", path)
		fmt.Fprintf(a.out, "  state      no provider configured; manual scans need no key\n")
		fmt.Fprintf(a.out, "  enable     rpscan ai configure --mode assisted --provider ollama-local --model <name>\n")
		return ExitOK
	}
	key, err := cfg.APIKey()
	if err != nil {
		status["key_error"] = err.Error()
	}
	provider, perr := ai.NewProvider(cfg, key, nil)
	if perr != nil {
		status["provider_error"] = perr.Error()
	}
	status["api_key_present"] = key != ""
	if *check && provider != nil {
		av, avErr := provider.Available(a.ctx)
		status["availability"] = map[string]any{
			"provider": av.Provider, "base_url": av.BaseURL, "model": av.Model,
			"reachable": av.Reachable, "model_present": av.ModelPresent,
			"detail": av.Detail, "error": errString(avErr),
		}
		status["check"] = "probe_sent_no_prompt"
	}
	if a.json {
		a.printJSON(status)
		return ExitOK
	}
	fmt.Fprintf(a.out, "%s AI %s\n", a.style.Bold("RPscan"), a.style.Red(string(cfg.Mode)))
	fmt.Fprintf(a.out, "  provider   %s\n", cfg.Provider)
	fmt.Fprintf(a.out, "  endpoint   %s\n", cfg.BaseURL)
	fmt.Fprintf(a.out, "  model      %s\n", cfg.Model)
	fmt.Fprintf(a.out, "  limits     %d requests · %ds timeout · %d output tokens\n", cfg.MaxRequests, cfg.TimeoutSeconds, cfg.MaxOutputTokens)
	fmt.Fprintf(a.out, "  data       source code %s\n", enabledWord(cfg.SendSourceCode))
	if key == "" && cfg.Provider == ai.ProviderOpenAICompatible {
		fmt.Fprintf(a.out, "  key        %s\n", a.style.Orange("not configured (requests will be rejected)"))
	}
	if av, ok := status["availability"].(map[string]any); ok {
		fmt.Fprintf(a.out, "  probe      reachable=%v model_present=%v\n", av["reachable"], av["model_present"])
		if detail, _ := av["detail"].(string); detail != "" {
			fmt.Fprintf(a.out, "             %s\n", detail)
		}
		if e, _ := av["error"].(string); e != "" {
			fmt.Fprintf(a.out, "  error      %s\n", e)
		}
	} else if *check {
		fmt.Fprintf(a.out, "  probe      %s\n", a.style.Orange("provider could not be built"))
	}
	return ExitOK
}

func enabledWord(v bool) string {
	if v {
		return "excerpts allowed (send_source_code=true)"
	}
	return "withheld (send_source_code=false)"
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (a *app) cmdAIConfigure(args []string) int {
	fs := flag.NewFlagSet("ai configure", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	mode := fs.String("mode", string(ai.ModeDisabled), "disabled, assisted or bounded")
	provider := fs.String("provider", ai.ProviderNone, "openai-compatible or ollama-local")
	baseURL := fs.String("base-url", "", "provider endpoint")
	model := fs.String("model", "", "model name")
	keyFile := fs.String("api-key-file", "", "file containing the API key")
	maxRequests := fs.Int("max-requests", ai.DefaultMaxRequests, "provider calls per run")
	timeout := fs.Int("timeout", ai.DefaultTimeoutSeconds, "per-request timeout in seconds")
	maxTokens := fs.Int("max-output-tokens", ai.DefaultMaxOutputToken, "completion cap")
	allowSource := fs.Bool("allow-source-code", false, "include static-analysis excerpts")
	path := fs.String("config", ai.ConfigPath(a.env), "configuration file to write")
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
	cfg := ai.DefaultConfig()
	cfg.Mode = ai.Mode(*mode)
	cfg.Provider = strings.TrimSpace(*provider)
	cfg.BaseURL = strings.TrimSpace(*baseURL)
	cfg.Model = strings.TrimSpace(*model)
	cfg.APIKeyFile = strings.TrimSpace(*keyFile)
	cfg.MaxRequests = *maxRequests
	cfg.TimeoutSeconds = *timeout
	cfg.MaxOutputTokens = *maxTokens
	cfg.SendSourceCode = *allowSource
	if cfg.Mode == ai.ModeDisabled {
		cfg.Provider = ai.ProviderNone
		cfg.BaseURL = ""
		cfg.Model = ""
		cfg.APIKeyFile = ""
		cfg.SendSourceCode = false
	}
	if cfg.Provider == ai.ProviderOllamaLocal && cfg.BaseURL == "" {
		cfg.BaseURL = "http://127.0.0.1:11434"
	}
	if err := ai.Save(*path, cfg); err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	if a.json {
		a.printJSON(map[string]any{"saved": *path, "config": cfg.Redacted()})
		return ExitOK
	}
	fmt.Fprintf(a.out, "%s %s\n", a.style.Green("saved"), *path)
	fmt.Fprintf(a.out, "  mode       %s\n", cfg.Mode)
	if cfg.Enabled() {
		fmt.Fprintf(a.out, "  provider   %s\n", cfg.Provider)
		fmt.Fprintf(a.out, "  endpoint   %s\n", cfg.BaseURL)
		fmt.Fprintf(a.out, "  model      %s\n", cfg.Model)
		fmt.Fprintf(a.out, "  data       %s\n", enabledWord(cfg.SendSourceCode))
		fmt.Fprintf(a.out, "  next       %s\n", "rpscan ai status --check")
	} else {
		fmt.Fprintln(a.out, "  state      AI disabled; manual scanning is unchanged")
	}
	return ExitOK
}

func (a *app) cmdAITriage(args []string) int {
	fs := flag.NewFlagSet("ai triage", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	input := fs.String("input", "", "report JSON to annotate")
	outPath := fs.String("out", "", "output path (default: annotate in place)")
	configPath := fs.String("config", ai.ConfigPath(a.env), "AI configuration file")
	if err := fs.Parse(args); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	if strings.TrimSpace(*input) == "" {
		a.errorf("--input is required\n")
		return ExitConfig
	}
	rep, err := readReportFile(*input)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitReport
	}
	cfg, err := ai.Load(*configPath)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	if !cfg.Enabled() {
		a.errorf("AI is disabled (%s). Manual scanning needs no AI; enable it explicitly with:\n", *configPath)
		a.errorf("  rpscan ai configure --mode assisted --provider ollama-local --model <name>\n")
		return ExitConfig
	}
	key, err := cfg.APIKey()
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	provider, err := ai.NewProvider(cfg, key, nil)
	if err != nil {
		a.errorf("%v\n", err)
		return ExitConfig
	}
	assistance, err := ai.TriageReport(a.ctx, ai.TriageOptions{Config: cfg, Provider: provider}, rep)
	if errors.Is(err, ai.ErrNothingToTriage) {
		if a.json {
			a.printJSON(map[string]any{"triage": "skipped", "reason": "report has no findings"})
			return ExitOK
		}
		fmt.Fprintf(a.out, "%s nothing to triage: the report has no findings\n", a.style.Dim("skip"))
		return ExitOK
	}
	if err != nil {
		a.errorf("triage failed: %v\n", err)
		if a.json {
			a.printJSON(map[string]any{"triage": "failed", "error": err.Error()})
		}
		return ExitError
	}
	rep.AIAssistance = &assistance
	dest := *outPath
	if strings.TrimSpace(dest) == "" {
		dest = *input
	}
	if err := a.writeReportFile(dest, rep); err != nil {
		a.errorf("cannot write report: %v\n", err)
		return ExitReport
	}
	if a.json {
		a.printJSON(map[string]any{
			"triage": "complete", "output": dest, "provider": assistance.Provider,
			"model": assistance.Model, "requests": assistance.Requests,
			"notes": len(assistance.Findings), "data_shared": assistance.DataShared,
			"findings_unchanged": true,
		})
		return ExitOK
	}
	fmt.Fprintf(a.out, "%s %s · %s · %d note(s) · %d request(s)\n", a.style.Green("triaged"),
		assistance.Provider, assistance.Model, len(assistance.Findings), assistance.Requests)
	fmt.Fprintf(a.out, "  output     %s\n", dest)
	for _, shared := range assistance.DataShared {
		fmt.Fprintf(a.out, "  shared     %s\n", shared)
	}
	fmt.Fprintf(a.out, "  unchanged  %s\n", "finding status, severity and confidence keep their scanner values")
	return ExitOK
}
