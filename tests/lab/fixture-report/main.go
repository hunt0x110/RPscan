// Command fixture-report runs the real RPscan remote orchestrator against the
// loopback documentation lab. It is a test/documentation helper, not a shipped
// product command.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/orchestrator"
	"github.com/hunt0x110/rpscan/internal/scope"
)

func main() {
	lab := flag.String("lab", "http://127.0.0.1:18080/", "loopback fixture base URL")
	flag.Parse()
	u, err := scope.Normalize(*lab)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid lab URL:", err)
		os.Exit(2)
	}
	target := &scope.Target{
		BaseURL: u.String(), AllowedHosts: []string{u.Hostname()}, AllowedPrefixes: []string{"/"},
		MaxRequests: 20, MaxResponseBytes: 2 * 1024 * 1024, AllowPassiveScan: true,
	}
	scopeFile := &scope.File{
		Version: 1,
		Engagement: scope.Engagement{
			Name: "fixture-advisory-matching", AuthorizationReference: "fixture-only",
			ExpiresAt: time.Now().Add(time.Hour), LabMode: true,
		},
		Targets: []scope.Target{*target},
		Policy: scope.Policy{
			AllowRedirectsSameHost: true, MaxRedirects: 2, AllowPrivateTargets: true,
		},
	}
	rep, err := orchestrator.RunRemote(context.Background(), orchestrator.RemoteOptions{
		Scope: scopeFile, Target: target, URL: u, AllowPrivate: true,
		MaxRequests: 20, MaxResponseBytes: 2 * 1024 * 1024,
		Timeout: 3 * time.Second, TotalTimeout: 20 * time.Second, Concurrency: 2,
		ProviderURL: u.String(), WPOrgURL: u.String(),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixture scan failed:", err)
		os.Exit(1)
	}
	fmt.Printf("RPscan fixture lab: advisory matching\n")
	fmt.Printf("target      %s\n", rep.Scan.Target.Origin)
	fmt.Printf("status      %s   requests %d   components %d   findings %d\n\n",
		rep.Scan.Status, rep.Summary.RequestsToTarget, rep.Summary.Components, rep.Summary.Findings)
	fmt.Printf("%-10s %-26s %-34s %s\n", "SEVERITY", "STATUS", "RULE", "TITLE")
	fmt.Printf("%-10s %-26s %-34s %s\n", "--------", "--------------------------", "----------------------------------", "-----")
	for _, finding := range rep.Findings {
		fmt.Printf("%-10s %-26s %-34s %s\n",
			finding.Severity.String(), string(finding.Status), truncate(finding.RuleID, 34), truncate(finding.Title, 54))
		if finding.Status == contracts.StatusAffectedVersion {
			fmt.Printf("           limitation: %s\n", firstLimitation(finding.Limitations))
		}
	}
	fmt.Printf("\ncoverage\n")
	for _, cov := range rep.Coverage {
		fmt.Printf("  %-28s %-14s findings=%d\n", cov.EngineName, cov.Status, cov.Findings)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func firstLimitation(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return truncate(items[0], 100)
}
