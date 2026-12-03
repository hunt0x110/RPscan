// Package ui renders the RPscan terminal identity and readable tables.
package ui

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/text/width"
)

const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	dim     = "\x1b[2m"
	cyan    = "\x1b[36m"
	green   = "\x1b[32m"
	yellow  = "\x1b[33m"
	orange  = "\x1b[38;5;208m"
	red     = "\x1b[31m"
	blue    = "\x1b[34m"
	magenta = "\x1b[35m"
)

// Style writes ANSI color only when enabled; plain text otherwise.
type Style struct{ Enabled bool }

func (s Style) wrap(code, v string) string {
	if !s.Enabled {
		return v
	}
	return code + v + reset
}

func (s Style) Bold(v string) string    { return s.wrap(bold, v) }
func (s Style) Dim(v string) string     { return s.wrap(dim, v) }
func (s Style) Cyan(v string) string    { return s.wrap(cyan, v) }
func (s Style) Green(v string) string   { return s.wrap(green, v) }
func (s Style) Yellow(v string) string  { return s.wrap(yellow, v) }
func (s Style) Orange(v string) string  { return s.wrap(orange, v) }
func (s Style) Red(v string) string     { return s.wrap(red, v) }
func (s Style) Blue(v string) string    { return s.wrap(blue, v) }
func (s Style) Magenta(v string) string { return s.wrap(magenta, v) }

// Severity colors a finding severity. Text is always included, so color is not
// the only carrier of meaning.
func (s Style) Severity(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return s.Red(strings.ToUpper(sev))
	case "medium":
		return s.Yellow(strings.ToUpper(sev))
	case "low":
		return s.Cyan(strings.ToUpper(sev))
	case "info":
		return s.Blue(strings.ToUpper(sev))
	default:
		return s.Dim(strings.ToUpper(sev))
	}
}

// Status colors a scan, coverage or engine status.
func (s Style) Status(status string) string {
	switch status {
	case "complete", "executed", "valid", "ready", "configured", "reachable":
		return s.Green(status)
	case "partial", "stale", "inconclusive", "optional":
		return s.Yellow(status)
	case "failed", "invalid", "cancelled", "blocked":
		return s.Red(status)
	case "not_available", "skipped", "not_configured":
		return s.Dim(status)
	default:
		return status
	}
}

// SeverityRank returns a deterministic ordering key for severity maps.
func SeverityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

var logo = []string{
	`██████╗ ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗`,
	`██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║`,
	`██████╔╝██████╔╝███████╗██║     ███████║██╔██╗ ██║`,
	`██╔══██╗██╔═══╝ ╚════██║██║     ██╔══██║██║╚██╗██║`,
	`██║  ██║██║     ███████║╚██████╗██║  ██║██║ ╚████║`,
	`╚═╝  ╚═╝╚═╝     ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝`,
}

// SourceStatus is one row of provider/engine availability.
type SourceStatus struct {
	Name   string
	Status string
	Detail string
}

// BannerInfo is the real runtime state shown by the startup banner.
type BannerInfo struct {
	Version  string
	Tagline  string
	Schema   string
	OS       string
	Arch     string
	Mode     string
	Scope    string
	Width    int
	Style    Style
	Primary  []SourceStatus
	Optional []SourceStatus
	Links    []string
}

// DisplayWidth returns the terminal cell width of plain text. ANSI escapes are
// not expected in the input; callers pad before applying style codes.
func DisplayWidth(s string) int {
	cells := 0
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			continue
		}
		kind := width.LookupRune(r).Kind()
		if kind == width.EastAsianWide || kind == width.EastAsianFullwidth {
			cells += 2
		} else {
			cells++
		}
	}
	return cells
}

// TruncateDisplay limits text to a terminal display width.
func TruncateDisplay(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if DisplayWidth(s) <= limit {
		return s
	}
	if limit == 1 {
		return "…"
	}
	var b strings.Builder
	used := 0
	for _, r := range s {
		w := DisplayWidth(string(r))
		if used+w > limit-1 {
			break
		}
		b.WriteRune(r)
		used += w
	}
	return b.String() + "…"
}

// Truncate shortens a string by terminal display width, not bytes.
func Truncate(s string, n int) string {
	return TruncateDisplay(s, n)
}

// Table renders rows with a header, padding columns by terminal display width.
func Table(w io.Writer, header []string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	widths := make([]int, len(header))
	for i, h := range header {
		widths[i] = DisplayWidth(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) && DisplayWidth(cell) > widths[i] {
				widths[i] = DisplayWidth(cell)
			}
		}
	}
	line := func(cells []string) {
		var b strings.Builder
		for i := range header {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			b.WriteString(cell)
			if i < len(header)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-DisplayWidth(cell)+2))
			}
		}
		fmt.Fprintln(w, b.String())
	}
	line(header)
	sep := make([]string, len(header))
	for i := range sep {
		sep[i] = strings.Repeat("-", widths[i])
	}
	line(sep)
	for _, row := range rows {
		line(row)
	}
}

// FormatBytes renders a byte count compactly.
func FormatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// FormatDuration renders a compact human duration.
func FormatDuration(seconds float64) string {
	if seconds < 0 {
		return "unknown"
	}
	if seconds < 1 {
		return fmt.Sprintf("%.0fms", seconds*1000)
	}
	if seconds < 60 {
		return fmt.Sprintf("%.2fs", seconds)
	}
	return fmt.Sprintf("%.1fm", seconds/60)
}

// SortedKeys returns map keys sorted for deterministic output.
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
