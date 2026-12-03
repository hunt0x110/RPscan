package owasp

import (
	"strings"
	"testing"
)

func TestMatrixIsStructurallyHonest(t *testing.T) {
	m := Matrix()
	if err := Validate(m); err != nil {
		t.Fatalf("matrix invalid: %v", err)
	}
	sum := Summary(m)
	if sum[StatusImplemented]+sum[StatusPartial] == 0 {
		t.Fatalf("no implemented checks; the matrix would be meaningless")
	}
	if sum[StatusHumanReview] == 0 {
		t.Fatalf("A human-review entry is required for design-level risks")
	}
	// Categories with real automated coverage must reference real rule ids.
	if sum[StatusImplemented] < 5 {
		t.Fatalf("expected at least five implemented checks, got %d", sum[StatusImplemented])
	}
}

func TestEveryCategoryListsGaps(t *testing.T) {
	for _, cat := range Matrix() {
		if len(cat.NotCovered) == 0 {
			t.Fatalf("%s (%s) must list what it does not cover", cat.ID, cat.Name)
		}
	}
}

func TestNoCheckClaimsFullOwaspCoverage(t *testing.T) {
	for _, cat := range Matrix() {
		for _, chk := range cat.Checks {
			text := strings.ToLower(chk.WhatItSays + " " + chk.Title)
			for _, forbidden := range []string{"all owasp", "full coverage", "complete coverage", "detects all"} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("check %s overclaims: %q", chk.ID, text)
				}
			}
		}
	}
}

func TestModesAreKnown(t *testing.T) {
	allowed := map[Mode]bool{ModePassiveRemote: true, ModeLocal: true, ModeStatic: true, ModeConnector: true}
	for _, cat := range Matrix() {
		for _, chk := range cat.Checks {
			for _, m := range chk.Modes {
				if !allowed[m] {
					t.Fatalf("check %s uses unknown mode %q", chk.ID, m)
				}
			}
		}
	}
	modes := Modes(Matrix())
	if len(modes) == 0 {
		t.Fatalf("no modes reported")
	}
}
