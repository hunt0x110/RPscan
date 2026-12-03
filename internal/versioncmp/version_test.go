package versioncmp_test

import (
	"testing"

	"github.com/hunt0x110/rpscan/internal/versioncmp"
)

func TestCompareNumericAndPrereleaseOrdering(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0.0", 0},
		{"1.0.1", "1.0.0", 1},
		{"v1.2.3", "1.2.3", 0},
		{"1.0.0-beta", "1.0.0", -1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0-beta.2", "1.0.0-beta.10", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-beta+build.7", "1.0.0-beta", 0},
		{"1.0.0-beta2", "1.0.0-beta10", -1},
	}
	for _, tc := range cases {
		got, err := versioncmp.Compare(tc.a, tc.b)
		if err != nil {
			t.Fatalf("Compare(%q,%q): %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Errorf("Compare(%q,%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareRejectsUnparseableInput(t *testing.T) {
	for _, value := range []string{"", "v", "one.two", "1..2", "1.0/2", "999999999999999999999"} {
		if _, err := versioncmp.Compare(value, "1.0.0"); err == nil {
			t.Errorf("Compare(%q) unexpectedly succeeded", value)
		}
	}
}
