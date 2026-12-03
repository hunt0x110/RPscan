package cli

import (
	"flag"
	"fmt"
	"strings"

	"github.com/hunt0x110/rpscan/internal/owasp"
	"github.com/hunt0x110/rpscan/internal/ui"
)

func (a *app) cmdOWASP(args []string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(a.out, a.style.Bold("rpscan owasp")+" — documented OWASP Top 10:2025 coverage")
		fmt.Fprintln(a.out, "  rpscan owasp coverage [--json]")
		fmt.Fprintln(a.out, "  rpscan owasp coverage --category A05")
		return ExitOK
	}
	if args[0] != "coverage" {
		fmt.Fprintf(a.errw, "unknown owasp subcommand %q\n", args[0])
		return ExitConfig
	}
	fs := flag.NewFlagSet("owasp coverage", flag.ContinueOnError)
	fs.SetOutput(a.errw)
	category := fs.String("category", "", "limit output to one category, e.g. A05")
	if err := fs.Parse(args[1:]); err != nil {
		code, ok := flagParseResult(err)
		if !ok {
			return code
		}
		return code
	}
	matrix := owasp.Matrix()
	if err := owasp.Validate(matrix); err != nil {
		a.errorf("coverage matrix is inconsistent: %v\n", err)
		return ExitError
	}
	want := strings.ToUpper(strings.TrimSpace(*category))
	if want != "" {
		filtered := matrix[:0:0]
		for _, cat := range matrix {
			if cat.ID == want {
				filtered = append(filtered, cat)
			}
		}
		if len(filtered) == 0 {
			a.errorf("unknown category %q (use A01..A10)\n", *category)
			return ExitConfig
		}
		matrix = filtered
	}
	if a.json {
		a.printJSON(map[string]any{
			"standard":   owasp.Version,
			"summary":    owasp.Summary(matrix),
			"modes":      owasp.Modes(matrix),
			"categories": matrix,
			"note":       "Coverage is documented per check. No category is claimed as fully covered.",
		})
		return ExitOK
	}
	s := a.style
	fmt.Fprintf(a.out, "%s %s\n\n", s.Bold("OWASP COVERAGE"), s.Dim("· "+owasp.Version))
	for _, cat := range matrix {
		fmt.Fprintf(a.out, "%s %s\n", s.Bold(cat.ID), cat.Name)
		for _, chk := range cat.Checks {
			modes := make([]string, 0, len(chk.Modes))
			for _, m := range chk.Modes {
				modes = append(modes, string(m))
			}
			line := fmt.Sprintf("  %-21s %-32s %s", statusLabel(s, chk.Status), chk.Title, s.Dim("["+strings.Join(modes, ",")+"]"))
			fmt.Fprintln(a.out, line)
			for _, lim := range chk.Limitations {
				fmt.Fprintf(a.out, "  %-21s %s\n", "", s.Dim("↳ "+lim))
			}
		}
		for _, gap := range cat.NotCovered {
			fmt.Fprintf(a.out, "  %-21s %s\n", s.Orange("not covered"), s.Dim(gap))
		}
		fmt.Fprintln(a.out)
	}
	sum := owasp.Summary(matrix)
	fmt.Fprintf(a.out, "%s implemented=%d partial=%d human_review=%d not_implemented=%d\n",
		s.Bold("SUMMARY"), sum[owasp.StatusImplemented], sum[owasp.StatusPartial], sum[owasp.StatusHumanReview], sum[owasp.StatusNotImplemented])
	fmt.Fprintf(a.out, "%s\n", s.Dim("Automated checks produce evidence-backed candidates; they do not prove exploitability."))
	return ExitOK
}

func statusLabel(s ui.Style, status owasp.Status) string {
	switch status {
	case owasp.StatusImplemented:
		return s.Green("implemented")
	case owasp.StatusPartial:
		return s.Orange("partial")
	case owasp.StatusHumanReview:
		return "human review"
	default:
		return s.Dim("not implemented")
	}
}
