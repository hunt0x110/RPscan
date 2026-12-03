// Package analyzer collects engine output into one scan result.
package analyzer

import (
	"fmt"
	"sync"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

// Emitter collects components, observations and candidates from engines.
type Emitter struct {
	mu           sync.Mutex
	components   []contracts.Component
	componentIdx map[string]int
	observations []contracts.Observation
	candidates   []contracts.FindingCandidate
	seqComponent int
	seqObs       int
	seqCand      int
}

func New() *Emitter {
	return &Emitter{componentIdx: map[string]int{}}
}

func (e *Emitter) AddComponent(c contracts.Component) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := string(c.Type) + "|" + c.Slug
	if idx, ok := e.componentIdx[key]; ok {
		e.components[idx].EvidenceIDs = merge(e.components[idx].EvidenceIDs, c.EvidenceIDs)
		e.components[idx].Limitations = merge(e.components[idx].Limitations, c.Limitations)
		if e.components[idx].Version == "" && c.Version != "" {
			e.components[idx].Version = c.Version
			e.components[idx].VersionConfidence = c.VersionConfidence
			e.components[idx].VersionEvidenceKind = c.VersionEvidenceKind
		}
		return
	}
	if c.ID == "" {
		e.seqComponent++
		c.ID = fmt.Sprintf("cmp-%04d", e.seqComponent)
	}
	if c.EvidenceIDs == nil {
		c.EvidenceIDs = []string{}
	}
	e.componentIdx[key] = len(e.components)
	e.components = append(e.components, c)
}

func (e *Emitter) AddObservation(o contracts.Observation) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seqObs++
	if o.ID == "" {
		o.ID = fmt.Sprintf("obs-%04d", e.seqObs)
	}
	e.observations = append(e.observations, o)
}

func (e *Emitter) AddCandidate(c contracts.FindingCandidate) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seqCand++
	if c.CandidateID == "" {
		c.CandidateID = fmt.Sprintf("cand-%04d", e.seqCand)
	}
	if c.EvidenceIDs == nil {
		c.EvidenceIDs = []string{}
	}
	e.candidates = append(e.candidates, c)
}

func (e *Emitter) Components() []contracts.Component {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]contracts.Component, len(e.components))
	copy(out, e.components)
	return out
}

func (e *Emitter) Observations() []contracts.Observation {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]contracts.Observation, len(e.observations))
	copy(out, e.observations)
	return out
}

func (e *Emitter) Candidates() []contracts.FindingCandidate {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]contracts.FindingCandidate, len(e.candidates))
	copy(out, e.candidates)
	return out
}

func merge(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, v := range append(append([]string{}, a...), b...) {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
