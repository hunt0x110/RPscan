// Package providers contains the advisory and metadata provider adapters.
package providers

import (
	"context"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

// Cache stores normalized provider results outside the target scan budget.
// The concrete implementation is the SQLite provider_cache table.
type Cache interface {
	GetProviderCache(ctx context.Context, key string) (contracts.ProviderResult, bool, error)
	PutProviderCache(ctx context.Context, key string, result contracts.ProviderResult, expiresAt, staleUntil string) error
}

// CacheStatus values surfaced in ProviderResult.CacheStatus.
const (
	CacheFresh    = "fresh"
	CacheStale    = "stale"
	CacheMiss     = "miss"
	CacheBypassed = "bypassed"
)
