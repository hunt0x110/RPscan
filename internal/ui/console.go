package ui

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// TerminalWidth reads COLUMNS and clamps it to a layout-safe range.
func TerminalWidth(getenv func(string) string) int {
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("COLUMNS")); raw != "" {
			if value, err := strconv.Atoi(raw); err == nil && value > 0 {
				return clampWidth(value)
			}
		}
	}
	return 100
}

func clampWidth(width int) int {
	if width <= 0 {
		return 100
	}
	if width < 48 {
		return 48
	}
	if width > 110 {
		return 110
	}
	return width
}

func padRight(s string, width int) string {
	pad := width - DisplayWidth(s)
	if pad <= 0 {
		return s
	}
	return s + strings.Repeat(" ", pad)
}

func centerPlain(s string, width int) string {
	left := (width - DisplayWidth(s)) / 2
	if left < 0 {
		left = 0
	}
	return strings.Repeat(" ", left) + s
}

func contentWidth(width int) int { return width - 4 }

func titledBorder(width int, left, right string) string {
	inner := width - 2
	l := "─[ " + left + " ]"
	r := "[ " + right + " ]─"
	fill := inner - DisplayWidth(l) - DisplayWidth(r)
	if fill < 1 {
		l = "─[ " + TruncateDisplay(left, maxInt(8, inner/2-4)) + " ]"
		fill = inner - DisplayWidth(l) - DisplayWidth(r)
	}
	if fill < 1 {
		r = ""
		fill = inner - DisplayWidth(l)
	}
	if fill < 0 {
		fill = 0
	}
	return "╭" + l + strings.Repeat("─", fill) + r + "╮"
}

func plainBorder(width int) string {
	return "╰" + strings.Repeat("─", width-2) + "╯"
}

func frameLine(s Style, plain, styled string, width int) string {
	pad := contentWidth(width) - DisplayWidth(plain)
	if pad < 0 {
		pad = 0
	}
	return s.Cyan("│") + " " + styled + strings.Repeat(" ", pad) + " " + s.Cyan("│")
}

func blankLine(s Style, width int) string {
	return s.Cyan("│") + strings.Repeat(" ", width-2) + s.Cyan("│")
}

func separatorLine(s Style, width int) string {
	return s.Cyan("├" + strings.Repeat("─", width-2) + "┤")
}

func sectionLine(s Style, title string, width int) string {
	prefix := "── "
	suffix := " "
	fill := contentWidth(width) - DisplayWidth(prefix) - DisplayWidth(title) - DisplayWidth(suffix)
	if fill < 2 {
		fill = 2
	}
	plain := prefix + title + suffix + strings.Repeat("─", fill)
	styled := s.Cyan(prefix) + s.Bold(title) + s.Cyan(suffix+strings.Repeat("─", fill))
	return frameLine(s, plain, styled, width)
}

func wrapDisplay(text string, width int) []string {
	if width <= 0 {
		return nil
	}
	var lines []string
	for _, paragraph := range strings.Split(text, "\n") {
		words := strings.Fields(paragraph)
		if len(words) == 0 {
			lines = append(lines, "")
			continue
		}
		current := ""
		for _, word := range words {
			candidate := word
			if current != "" {
				candidate = current + " " + word
			}
			if DisplayWidth(candidate) <= width {
				current = candidate
				continue
			}
			if current != "" {
				lines = append(lines, current)
			}
			current = TruncateDisplay(word, width)
		}
		if current != "" {
			lines = append(lines, current)
		}
	}
	return lines
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Banner renders the startup identity banner. Narrow terminals use a compact
// wordmark; wide terminals show the framed cyber-operations header.
func Banner(w io.Writer, b BannerInfo) {
	width := clampWidth(b.Width)
	s := b.Style
	version := b.Version
	if version == "" {
		version = "dev"
	}
	tagline := b.Tagline
	mode := b.Mode
	if mode == "" {
		mode = "passive / read-only"
	}
	schema := b.Schema
	if schema == "" {
		schema = "unknown"
	}
	scope := b.Scope
	if scope == "" {
		scope = "not loaded"
	}
	if width < 76 {
		compactBanner(w, s, width, b, version, tagline, mode, schema, scope)
		return
	}

	fmt.Fprintln(w, s.Cyan(titledBorder(width, "RPSCAN // CYBER OPERATIONS TERMINAL", "v"+version+" · AUTHORIZED ONLY")))
	fmt.Fprintln(w, blankLine(s, width))
	for _, line := range logo {
		plain := centerPlain(line, contentWidth(width))
		left := strings.Repeat(" ", (contentWidth(width)-DisplayWidth(line))/2)
		styled := left + s.Green(line)
		fmt.Fprintln(w, frameLine(s, plain, styled, width))
	}
	fmt.Fprintln(w, blankLine(s, width))

	tagPlain := centerPlain(tagline, contentWidth(width))
	tagLeft := strings.Repeat(" ", (contentWidth(width)-DisplayWidth(tagline))/2)
	fmt.Fprintln(w, frameLine(s, tagPlain, tagLeft+s.Bold(tagline), width))
	subtitle := "WordPress security auditor · passive GET/HEAD · evidence-first · scope-restricted"
	subPlain := centerPlain(subtitle, contentWidth(width))
	subLeft := strings.Repeat(" ", (contentWidth(width)-DisplayWidth(subtitle))/2)
	fmt.Fprintln(w, frameLine(s, subPlain, subLeft+s.Dim(subtitle), width))

	fmt.Fprintln(w, separatorLine(s, width))
	statusPlain := "MODE " + mode + "  ·  OS " + osLabel(b) + "  ·  SCHEMA " + schema
	statusStyled := s.Green("MODE "+mode) + s.Dim("  ·  ") + s.Cyan("OS "+osLabel(b)) + s.Dim("  ·  ") + s.Cyan("SCHEMA "+schema)
	fmt.Fprintln(w, frameLine(s, statusPlain, statusStyled, width))

	scopePlain := "SCOPE " + scope
	scopeStyled := s.Dim("SCOPE ") + scopeStyle(s, scope)
	if DisplayWidth(scopePlain) > contentWidth(width) {
		scopePlain = TruncateDisplay(scopePlain, contentWidth(width))
		scopeStyled = s.Dim(scopePlain)
	}
	fmt.Fprintln(w, frameLine(s, scopePlain, scopeStyled, width))

	if len(b.Primary) > 0 {
		fmt.Fprintln(w, blankLine(s, width))
		fmt.Fprintln(w, sectionLine(s, "ADVISORY SOURCES", width))
		for _, source := range b.Primary {
			fmt.Fprintln(w, sourceLine(s, source, width))
		}
	}
	if len(b.Optional) > 0 {
		fmt.Fprintln(w, blankLine(s, width))
		fmt.Fprintln(w, sectionLine(s, "OPTIONAL ENGINES", width))
		for _, source := range b.Optional {
			fmt.Fprintln(w, sourceLine(s, source, width))
		}
	}
	if len(b.Links) > 0 {
		fmt.Fprintln(w, blankLine(s, width))
		shortLinks := make([]string, 0, len(b.Links))
		for _, link := range b.Links {
			link = strings.TrimPrefix(link, "https://")
			link = strings.TrimPrefix(link, "http://")
			shortLinks = append(shortLinks, link)
		}
		links := strings.Join(shortLinks, "  ·  ")
		if DisplayWidth(links) > contentWidth(width) {
			links = TruncateDisplay(links, contentWidth(width))
		}
		fmt.Fprintln(w, frameLine(s, links, s.Blue(links), width))
	}
	warning := "AUTHORIZED TARGETS ONLY · PASSIVE GET/HEAD · NOT_DETECTED != SAFE"
	fmt.Fprintln(w, separatorLine(s, width))
	fmt.Fprintln(w, frameLine(s, warning, s.Orange(warning), width))
	fmt.Fprintln(w, s.Cyan(plainBorder(width)))
}

func compactBanner(w io.Writer, s Style, width int, b BannerInfo, version, tagline, mode, schema, scope string) {
	fmt.Fprintln(w, s.Cyan(titledBorder(width, "RPSCAN v"+version, "OPERATIONS")))
	identity := "RPSCAN // CYBER OPERATIONS TERMINAL"
	fmt.Fprintln(w, frameLine(s, identity, s.Green(identity), width))
	if DisplayWidth(tagline) > contentWidth(width) {
		tagline = TruncateDisplay(tagline, contentWidth(width))
	}
	fmt.Fprintln(w, frameLine(s, tagline, s.Bold(tagline), width))
	status := "MODE " + mode + " · OS " + osLabel(b) + " · SCHEMA " + schema
	if DisplayWidth(status) > contentWidth(width) {
		line1 := "MODE " + mode + " · OS " + osLabel(b)
		line2 := "SCHEMA " + schema
		if DisplayWidth(line1) > contentWidth(width)-5 {
			line1 = TruncateDisplay(line1, contentWidth(width)-5)
		}
		if DisplayWidth(line2) > contentWidth(width)-5 {
			line2 = TruncateDisplay(line2, contentWidth(width)-5)
		}
		fmt.Fprintln(w, frameLine(s, line1, s.Cyan(line1), width))
		fmt.Fprintln(w, frameLine(s, line2, s.Cyan(line2), width))
	} else {
		fmt.Fprintln(w, frameLine(s, status, s.Cyan(status), width))
	}
	if DisplayWidth(scope) > contentWidth(width)-7 {
		scope = TruncateDisplay(scope, contentWidth(width)-7)
	}
	scopePlain := "SCOPE " + scope
	fmt.Fprintln(w, frameLine(s, scopePlain, s.Dim("SCOPE ")+scopeStyle(s, scope), width))
	if len(b.Primary) > 0 {
		parts := make([]string, 0, len(b.Primary))
		for _, src := range b.Primary {
			parts = append(parts, src.Name+":"+src.Status)
		}
		line := strings.Join(parts, " · ")
		if DisplayWidth(line) > contentWidth(width) {
			line = TruncateDisplay(line, contentWidth(width))
		}
		fmt.Fprintln(w, frameLine(s, line, s.Dim(line), width))
	}
	if len(b.Links) > 0 {
		links := strings.Join(b.Links, " · ")
		if DisplayWidth(links) > contentWidth(width) {
			for _, link := range b.Links {
				link = TruncateDisplay(link, contentWidth(width)-2)
				fmt.Fprintln(w, frameLine(s, link, s.Blue(link), width))
			}
		} else {
			fmt.Fprintln(w, frameLine(s, links, s.Blue(links), width))
		}
	}
	warning := "AUTHORIZED ONLY · PASSIVE · NOT_DETECTED != SAFE"
	if DisplayWidth(warning) > contentWidth(width) {
		warning = TruncateDisplay(warning, contentWidth(width))
	}
	fmt.Fprintln(w, separatorLine(s, width))
	fmt.Fprintln(w, frameLine(s, warning, s.Orange(warning), width))
	fmt.Fprintln(w, s.Cyan(plainBorder(width)))
}

func osLabel(b BannerInfo) string {
	osName := b.OS
	if osName == "" {
		osName = "unknown"
	}
	arch := b.Arch
	if arch == "" {
		arch = "unknown"
	}
	return osName + "/" + arch
}

func scopeStyle(s Style, scope string) string {
	upper := strings.ToUpper(scope)
	switch {
	case strings.Contains(upper, "READY"), strings.Contains(upper, "VALID"):
		return s.Green(scope)
	case strings.Contains(upper, "INVALID"), strings.Contains(upper, "EXPIRED"):
		return s.Red(scope)
	default:
		return s.Yellow(scope)
	}
}

func sourceLine(s Style, source SourceStatus, width int) string {
	nameWidth := 20
	statusWidth := 14
	if contentWidth(width) < 72 {
		nameWidth = 16
		statusWidth = 12
	}
	detailWidth := contentWidth(width) - nameWidth - statusWidth - 4
	if detailWidth < 8 {
		detailWidth = 8
	}
	name := padRight(TruncateDisplay(source.Name, nameWidth), nameWidth)
	status := padRight(TruncateDisplay(source.Status, statusWidth), statusWidth)
	detail := TruncateDisplay(source.Detail, detailWidth)
	plain := name + "  " + status + "  " + detail
	styled := s.Bold(name) + "  " + s.Status(source.Status) + strings.Repeat(" ", statusWidth-DisplayWidth(source.Status)) + "  " + s.Dim(detail)
	return frameLine(s, plain, styled, width)
}

// MenuOption is one real operation in the operations console.
type MenuOption struct {
	Key         string
	Label       string
	Description string
	Tag         string
}

// MenuSection groups operations by workflow.
type MenuSection struct {
	Title   string
	Options []MenuOption
}

// MenuInfo is the full rendered operations menu.
type MenuInfo struct {
	Title    string
	Sections []MenuSection
	Warning  string
	Hint     string
	Prompt   string
	Links    []string
}

// Menu renders a framed, grouped operations console. It never invents options:
// callers pass only operations that are actually wired to CLI behavior.
func Menu(w io.Writer, s Style, width int, info MenuInfo) {
	width = clampWidth(width)
	if info.Title == "" {
		info.Title = "OPERATIONS CONSOLE"
	}
	fmt.Fprintln(w, s.Cyan(titledBorder(width, info.Title, "AUTHORIZED ONLY")))
	for i, section := range info.Sections {
		if i > 0 {
			fmt.Fprintln(w, blankLine(s, width))
		}
		fmt.Fprintln(w, sectionLine(s, section.Title, width))
		for _, option := range section.Options {
			key := "[" + option.Key + "]"
			tag := option.Tag
			labelWidth := contentWidth(width) - 10 - DisplayWidth(tag)
			if labelWidth < 10 {
				labelWidth = 10
			}
			label := TruncateDisplay(option.Label, labelWidth)
			plain := "  " + key + " " + padRight(label, labelWidth) + "  " + tag
			styled := "  " + s.Cyan(key) + " " + s.Bold(padRight(label, labelWidth)) + "  " + tagStyle(s, tag)
			fmt.Fprintln(w, frameLine(s, plain, styled, width))
			if option.Description != "" {
				for _, line := range wrapDisplay(option.Description, contentWidth(width)-6) {
					descPlain := "      " + line
					fmt.Fprintln(w, frameLine(s, descPlain, s.Dim(descPlain), width))
				}
			}
		}
	}
	fmt.Fprintln(w, s.Cyan(plainBorder(width)))
	if info.Warning != "" {
		for i, line := range wrapDisplay(info.Warning, width-4) {
			prefix := "[!] "
			if i > 0 {
				prefix = "    "
			}
			fmt.Fprintln(w, s.Orange(prefix+line))
		}
	}
	if len(info.Links) > 0 {
		links := strings.Join(info.Links, "  ·  ")
		for _, line := range wrapDisplay(links, width-4) {
			fmt.Fprintln(w, s.Blue("  "+line))
		}
	}
	if info.Hint != "" {
		fmt.Fprintln(w, s.Dim("  "+info.Hint))
	}
	if info.Prompt != "" {
		fmt.Fprint(w, s.Bold(info.Prompt))
	}
}

func tagStyle(s Style, tag string) string {
	switch strings.ToUpper(tag) {
	case "REMOTE", "OFFLINE", "SCOPE":
		return s.Cyan(tag)
	case "LOCAL", "INTEGRITY":
		return s.Green(tag)
	case "INTEL", "HISTORY":
		return s.Yellow(tag)
	case "SYSTEM":
		return s.Dim(tag)
	case "SIGN OFF", "EXIT":
		return s.Red(tag)
	default:
		return s.Magenta(tag)
	}
}

// SummaryFinding is one compact finding row.
type SummaryFinding struct {
	Severity   string
	Confidence string
	Status     string
	Rule       string
	Title      string
}

// SummaryCoverage is one engine coverage row.
type SummaryCoverage struct {
	Engine   string
	Status   string
	Findings int
}

// SummaryInfo is the final scan summary card.
type SummaryInfo struct {
	Title       string
	Status      string
	Target      string
	Mode        string
	Duration    string
	Requests    int
	Components  int
	Findings    int
	Schema      string
	Evidence    string
	Severity    map[string]int
	FindingRows []SummaryFinding
	Coverage    []SummaryCoverage
	Warnings    []string
	ReportPath  string
}

// Summary renders real scan metrics, findings, coverage, limitations and the
// report path. It does not infer or embellish missing values.
func Summary(w io.Writer, s Style, width int, info SummaryInfo) {
	width = clampWidth(width)
	if info.Title == "" {
		info.Title = "OPERATIONS SUMMARY"
	}
	status := info.Status
	if status == "" {
		status = "unknown"
	}
	fmt.Fprintln(w, s.Cyan(titledBorder(width, info.Title, strings.ToUpper(status))))
	row1 := "STATUS " + status + "   ·   DURATION " + valueOr(info.Duration, "unknown") + "   ·   MODE " + valueOr(info.Mode, "unknown")
	row1 = TruncateDisplay(row1, contentWidth(width))
	row1Styled := s.Dim("STATUS ") + s.Status(status) + s.Dim("   ·   DURATION "+valueOr(info.Duration, "unknown")+"   ·   MODE "+valueOr(info.Mode, "unknown"))
	if DisplayWidth(row1) < DisplayWidth("STATUS "+status+"   ·   DURATION "+valueOr(info.Duration, "unknown")+"   ·   MODE "+valueOr(info.Mode, "unknown")) {
		row1Styled = s.Dim(row1)
	}
	fmt.Fprintln(w, frameLine(s, row1, row1Styled, width))
	targetValue := TruncateDisplay(valueOr(info.Target, "unknown"), contentWidth(width)-7)
	target := "TARGET " + targetValue
	fmt.Fprintln(w, frameLine(s, target, s.Dim("TARGET ")+s.Cyan(targetValue), width))
	row3 := fmt.Sprintf("REQUESTS %d   ·   COMPONENTS %d   ·   FINDINGS %d   ·   SCHEMA %s",
		info.Requests, info.Components, info.Findings, valueOr(info.Schema, "unknown"))
	row3 = TruncateDisplay(row3, contentWidth(width))
	fmt.Fprintln(w, frameLine(s, row3, s.Cyan(row3), width))
	if info.Evidence != "" {
		evidence := TruncateDisplay("EVIDENCE "+info.Evidence, contentWidth(width))
		fmt.Fprintln(w, frameLine(s, evidence, s.Dim("EVIDENCE ")+s.Green(info.Evidence), width))
	}
	fmt.Fprintln(w, separatorLine(s, width))
	severityPlain, severityStyled := severityLine(s, info.Severity)
	fmt.Fprintln(w, frameLine(s, severityPlain, severityStyled, width))

	if len(info.FindingRows) > 0 {
		fmt.Fprintln(w, separatorLine(s, width))
		fmt.Fprintln(w, sectionLine(s, "FINDINGS", width))
		header := findingHeader(width)
		fmt.Fprintln(w, frameLine(s, header, s.Dim(header), width))
		for _, finding := range info.FindingRows {
			fmt.Fprintln(w, findingLine(s, finding, width))
		}
	}

	if len(info.Coverage) > 0 {
		fmt.Fprintln(w, separatorLine(s, width))
		fmt.Fprintln(w, sectionLine(s, "ENGINE COVERAGE", width))
		for _, cov := range info.Coverage {
			engine := padRight(TruncateDisplay(cov.Engine, 24), 24)
			covStatus := padRight(TruncateDisplay(cov.Status, 14), 14)
			count := fmt.Sprintf("findings=%d", cov.Findings)
			plain := engine + "  " + covStatus + "  " + count
			styled := s.Bold(engine) + "  " + s.Status(cov.Status) + strings.Repeat(" ", 14-DisplayWidth(cov.Status)) + "  " + s.Dim(count)
			fmt.Fprintln(w, frameLine(s, plain, styled, width))
		}
	}

	if len(info.Warnings) > 0 {
		fmt.Fprintln(w, separatorLine(s, width))
		fmt.Fprintln(w, sectionLine(s, "CAUTION / LIMITATIONS", width))
		for _, warning := range info.Warnings {
			for _, line := range wrapDisplay(warning, contentWidth(width)-4) {
				plain := "  ! " + line
				fmt.Fprintln(w, frameLine(s, plain, s.Orange(plain), width))
			}
		}
	}
	if info.ReportPath != "" {
		fmt.Fprintln(w, separatorLine(s, width))
		report := TruncateDisplay("REPORT "+info.ReportPath, contentWidth(width))
		fmt.Fprintln(w, frameLine(s, report, s.Green(report), width))
	}
	fmt.Fprintln(w, s.Cyan(plainBorder(width)))
}

func valueOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func severityLine(s Style, counts map[string]int) (string, string) {
	order := []string{"critical", "high", "medium", "low", "info", "unknown"}
	plainParts := make([]string, 0, len(order))
	styledParts := make([]string, 0, len(order))
	for _, severity := range order {
		count, ok := counts[severity]
		if !ok && severity == "unknown" {
			continue
		}
		plain := fmt.Sprintf("%s %d", strings.ToUpper(severity), count)
		plainParts = append(plainParts, plain)
		styledParts = append(styledParts, s.Severity(severity)+fmt.Sprintf(" %d", count))
	}
	if len(plainParts) == 0 {
		plainParts = append(plainParts, "NO FINDINGS")
		styledParts = append(styledParts, s.Green("NO FINDINGS"))
	}
	return strings.Join(plainParts, "   ·   "), strings.Join(styledParts, s.Dim("   ·   "))
}

func findingHeader(width int) string {
	sevWidth, confWidth, statusWidth, ruleWidth, titleWidth := findingWidths(width)
	return padRight("SEV", sevWidth) + " " + padRight("CONF", confWidth) + " " +
		padRight("STATUS", statusWidth) + " " + padRight("RULE", ruleWidth) + " " +
		TruncateDisplay("TITLE", titleWidth)
}

func findingWidths(width int) (sev, conf, status, rule, title int) {
	sevWidth, confWidth, statusWidth := 8, 7, 24
	ruleWidth := 30
	titleWidth := contentWidth(width) - sevWidth - confWidth - statusWidth - ruleWidth - 6
	if titleWidth < 10 {
		ruleWidth = 18
		titleWidth = contentWidth(width) - sevWidth - confWidth - statusWidth - ruleWidth - 6
	}
	if titleWidth < 8 {
		titleWidth = 8
	}
	return sevWidth, confWidth, statusWidth, ruleWidth, titleWidth
}

func findingLine(s Style, finding SummaryFinding, width int) string {
	sevWidth, confWidth, statusWidth, ruleWidth, titleWidth := findingWidths(width)
	severity := padRight(TruncateDisplay(finding.Severity, sevWidth), sevWidth)
	confidence := padRight(TruncateDisplay(finding.Confidence, confWidth), confWidth)
	status := padRight(TruncateDisplay(finding.Status, statusWidth), statusWidth)
	rule := padRight(TruncateDisplay(finding.Rule, ruleWidth), ruleWidth)
	title := TruncateDisplay(finding.Title, titleWidth)
	plain := severity + " " + confidence + " " + status + " " + rule + " " + title
	styled := s.Severity(finding.Severity) + strings.Repeat(" ", sevWidth-DisplayWidth(finding.Severity)) +
		" " + s.Dim(padRight(finding.Confidence, confWidth)) +
		" " + s.Status(finding.Status) + strings.Repeat(" ", statusWidth-DisplayWidth(finding.Status)) +
		" " + s.Cyan(rule) + " " + title
	return frameLine(s, plain, styled, width)
}
