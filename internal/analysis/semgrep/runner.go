// Package semgrep runs the user's own Semgrep binary against local PHP files
// with the repository's pinned rules. It never downloads rules at scan time.
package semgrep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Version is the adapter version, not the Semgrep version.
const Version = "1.0.0"

// Finding is one normalized Semgrep result.
type Finding struct {
	RuleID    string
	Path      string
	StartLine int
	EndLine   int
	Message   string
	Severity  string
	CWE       []string
	Snippet   string
}

// Result is the outcome of one Semgrep invocation.
type Result struct {
	Available bool
	Version   string
	Status    string
	Findings  []Finding
	Error     string
	RulesHash string
}

type Runner struct {
	Binary    string
	RulesPath string
	Timeout   time.Duration
	RulesDir  string // where bundled rules are materialized when RulesPath is empty
}

// Locate finds the semgrep binary without installing anything.
func Locate() (string, bool) {
	p, err := exec.LookPath("semgrep")
	if err != nil {
		return "", false
	}
	return p, true
}

func (r *Runner) binary() (string, bool) {
	if r.Binary != "" {
		if _, err := os.Stat(r.Binary); err == nil {
			return r.Binary, true
		}
	}
	return Locate()
}

// VersionOf returns the installed Semgrep version string.
func (r *Runner) VersionOf(ctx context.Context) (string, error) {
	bin, ok := r.binary()
	if !ok {
		return "", errors.New("semgrep is not installed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "--version")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("semgrep --version failed: %w", err)
	}
	if version := versionFromOutput(out.String()); version != "" {
		return version, nil
	}
	return "", errors.New("semgrep --version did not report a semantic version")
}

var semverLine = regexp.MustCompile(`(?m)\b\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\b`)

func versionFromOutput(output string) string {
	return semverLine.FindString(output)
}

// EnsureRules returns a usable rules path, materializing the embedded bundle
// when the caller did not supply one.
func (r *Runner) EnsureRules() (string, string, error) {
	if r.RulesPath != "" {
		if _, err := os.Stat(r.RulesPath); err != nil {
			return "", "", fmt.Errorf("semgrep rules file not found: %s", r.RulesPath)
		}
		data, err := os.ReadFile(r.RulesPath)
		if err != nil {
			return "", "", err
		}
		return r.RulesPath, hash(data), nil
	}
	rulesHash := hash(embeddedRules)
	dir := r.RulesDir
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil || base == "" {
			base = filepath.Join(os.TempDir(), "rpscan-"+itoa(os.Getuid()))
		}
		dir = filepath.Join(base, "rpscan", "rules")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", "", err
	}
	path := filepath.Join(dir, "rpscan-"+rulesHash[:12]+".yml")
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		if err := os.Chmod(path, 0o600); err != nil {
			return "", "", err
		}
		return path, rulesHash, nil
	}
	tmp, err := os.CreateTemp(dir, ".rules-*.tmp")
	if err != nil {
		return "", "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", "", err
	}
	if _, err := tmp.Write(embeddedRules); err != nil {
		tmp.Close()
		return "", "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", "", err
	}
	if err := tmp.Close(); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", "", err
	}
	return path, rulesHash, nil
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}

// Scan runs Semgrep over root and normalizes the JSON output.
func (r *Runner) Scan(ctx context.Context, root string) Result {
	bin, ok := r.binary()
	if !ok {
		return Result{Available: false, Status: "not_available", Error: "semgrep is not installed"}
	}
	rules, rulesHash, err := r.EnsureRules()
	if err != nil {
		return Result{Available: true, Status: "failed", Error: err.Error()}
	}
	version, verr := r.VersionOf(ctx)
	if verr != nil {
		return Result{Available: true, Status: "failed", Error: verr.Error()}
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	targets, err := scanTargets(root)
	if err != nil {
		return Result{Available: true, Version: version, Status: "failed", Error: err.Error(), RulesHash: rulesHash}
	}
	if len(targets) == 0 {
		return Result{Available: true, Version: version, Status: "executed", RulesHash: rulesHash}
	}
	var findings []Finding
	for _, chunk := range chunk(targets, semgrepBatchSize) {
		batch, runErr := runSemgrep(cctx, bin, rules, chunk)
		if cctx.Err() == context.DeadlineExceeded {
			return Result{Available: true, Version: version, Status: "failed", Error: "semgrep timed out", RulesHash: rulesHash}
		}
		if runErr != nil {
			return Result{Available: true, Version: version, Status: "failed", Error: runErr.Error(), RulesHash: rulesHash}
		}
		findings = append(findings, batch...)
	}
	return Result{Available: true, Version: version, Status: "executed", Findings: dedupe(findings), RulesHash: rulesHash}
}

// semgrepBatchSize bounds the number of explicit paths passed to one Semgrep
// invocation. Explicit paths are used because Semgrep's built-in
// .semgrepignore defaults skip directories named tests/ when scanning a tree,
// which silently hides real code from an audit.
const semgrepBatchSize = 400

// maxScannedFiles is a hard ceiling so one audit cannot walk an unbounded tree.
const maxScannedFiles = 20000

// semgrepArgs builds the Semgrep command line. Timeouts are disabled on
// purpose: Semgrep's defaults (--timeout 5s, --timeout-threshold 3) make a
// complex file time out and get skipped under load, so the same tree yields
// different findings run to run. Parallel jobs (default -j) also let a complex
// file's taint analysis get skipped under load, so we force a single job. The
// parent context still bounds total runtime.
func semgrepArgs(rules string, targets []string) []string {
	args := []string{
		"--json",
		"--quiet",
		"--metrics=off",
		"--disable-version-check",
		"--timeout", "0",
		"--timeout-threshold", "0",
		"-j", "1",
		"--config", rules,
		"--no-git-ignore",
	}
	return append(args, targets...)
}

func runSemgrep(ctx context.Context, bin, rules string, targets []string) ([]Finding, error) {
	args := semgrepArgs(rules, targets)
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	// Semgrep exits 1 when it reports findings; that is not an execution error.
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode() > 1 {
			return nil, errors.New(firstLine(stderr.String()))
		}
	}
	findings, err := parse(stdout.Bytes())
	if err != nil {
		return nil, fmt.Errorf("cannot parse semgrep output: %w", err)
	}
	return findings, nil
}

// scanTargets expands a directory into explicit, regular files with a PHP
// extension. Symlinks are skipped so an audit cannot be pointed outside the
// requested root.
func scanTargets(root string) ([]string, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("scan target not accessible: %w", err)
	}
	if info.Mode().IsRegular() {
		return []string{root}, nil
	}
	if !info.IsDir() {
		return nil, errors.New("scan target must be a regular file or a directory")
	}
	var files []string
	err = filepath.Walk(root, func(path string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return nil // unreadable subdirectories are skipped, not fatal
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if fi.IsDir() {
			return nil
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		if !isPHPFile(path) {
			return nil
		}
		files = append(files, path)
		if len(files) >= maxScannedFiles {
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func isPHPFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".php", ".phtml", ".php5", ".php7", ".php8", ".inc":
		return true
	}
	return false
}

func chunk(items []string, size int) [][]string {
	var out [][]string
	for len(items) > 0 {
		n := size
		if len(items) < n {
			n = len(items)
		}
		out = append(out, items[:n])
		items = items[n:]
	}
	return out
}

func dedupe(in []Finding) []Finding {
	seen := map[string]bool{}
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		key := fmt.Sprintf("%s|%s|%d", f.RuleID, f.Path, f.StartLine)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		if out[i].StartLine != out[j].StartLine {
			return out[i].StartLine < out[j].StartLine
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

type rawOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
		Extra struct {
			Message  string         `json:"message"`
			Severity string         `json:"severity"`
			Lines    string         `json:"lines"`
			Metadata map[string]any `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func parse(data []byte) ([]Finding, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var raw rawOutput
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(raw.Results))
	for _, r := range raw.Results {
		snippet := r.Extra.Lines
		if strings.TrimSpace(strings.ToLower(snippet)) == "requires login" || strings.TrimSpace(snippet) == "" {
			snippet = fileSnippet(r.Path, r.Start.Line, r.End.Line)
		}
		f := Finding{
			RuleID:    canonicalRuleID(r.CheckID),
			Path:      r.Path,
			StartLine: r.Start.Line,
			EndLine:   r.End.Line,
			Message:   r.Extra.Message,
			Severity:  r.Extra.Severity,
			Snippet:   snippet,
		}
		if raw := r.Extra.Metadata; raw != nil {
			f.CWE = toStrings(raw["cwe"])
		}
		out = append(out, f)
	}
	return out, nil
}

func canonicalRuleID(id string) string {
	if _, ok := ruleCatalog[id]; ok {
		return id
	}
	for known := range ruleCatalog {
		if strings.HasSuffix(id, "."+known) {
			return known
		}
	}
	return id
}

func fileSnippet(path string, start, end int) string {
	data, err := os.ReadFile(path)
	if err != nil || start < 1 {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	if start > len(lines) {
		return ""
	}
	if end < start {
		end = start
	}
	if end > start+3 {
		end = start + 3
	}
	if end > len(lines) {
		end = len(lines)
	}
	snippet := strings.Join(lines[start-1:end], "\n")
	if len(snippet) > 800 {
		snippet = snippet[:800]
	}
	return snippet
}

func toStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func hash(b []byte) string {
	sum := sha256sum(b)
	return sum
}
