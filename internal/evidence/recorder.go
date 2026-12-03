// Package evidence records scrubbed, attributable observations.
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/redact"
)

// Recorder keeps evidence in report order with deterministic ids.
type Recorder struct {
	mu    sync.Mutex
	items []contracts.Evidence
	next  int
}

func New() *Recorder { return &Recorder{} }

func (r *Recorder) Record(_ context.Context, e contracts.Evidence) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next++
	if e.ID == "" {
		e.ID = fmt.Sprintf("ev-%04d", r.next)
	}
	if e.ObservedAt.IsZero() {
		e.ObservedAt = time.Now().UTC()
	}
	clean, changed := redact.String(e.Excerpt)
	e.Excerpt = redact.Excerpt(clean, 4096)
	if changed || e.RedactionApplied {
		e.RedactionApplied = true
	}
	e.Source = redact.URL(e.Source)
	r.items = append(r.items, e)
	return e.ID, nil
}

func (r *Recorder) Items() []contracts.Evidence {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]contracts.Evidence, len(r.items))
	copy(out, r.items)
	return out
}

func (r *Recorder) Get(id string) (contracts.Evidence, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.items {
		if e.ID == id {
			return e, true
		}
	}
	return contracts.Evidence{}, false
}

// Hash returns the SHA-256 of data, used for integrity fields.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
