package semgrep

import "testing"

// TestSemgrepArgsDisableTimeouts locks the reproducibility fix. Semgrep's
// default per-file timeout (5s) and timeout threshold (3) let a complex file be
// skipped under load, so identical runs produced different findings. The runner
// must always disable both.
func TestSemgrepArgsDisableTimeouts(t *testing.T) {
	args := semgrepArgs("/tmp/rules.yml", []string{"a.php", "b.php"})
	hasPair := func(flag, val string) bool {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag && args[i+1] == val {
				return true
			}
		}
		return false
	}
	if !hasPair("--timeout", "0") {
		t.Fatalf("missing --timeout 0 in %v", args)
	}
	if !hasPair("--timeout-threshold", "0") {
		t.Fatalf("missing --timeout-threshold 0 in %v", args)
	}
	if !hasPair("-j", "1") {
		t.Fatalf("missing -j 1 (deterministic single job) in %v", args)
	}
	// Targets must survive to the end of the argument list.
	if args[len(args)-2] != "a.php" || args[len(args)-1] != "b.php" {
		t.Fatalf("targets not preserved: %v", args)
	}
}
