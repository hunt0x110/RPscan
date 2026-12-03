package orchestrator

import (
	"context"
	"errors"

	"github.com/hunt0x110/rpscan/internal/buildinfo"
	"github.com/hunt0x110/rpscan/internal/contracts"
)

// ErrPersistence means the scan ran but its history could not be saved. The
// report is still valid and returned to the caller.
var ErrPersistence = errors.New("persistence failed")

func toolInfo() contracts.ToolInfo {
	return contracts.ToolInfo{Name: buildinfo.Name, Version: buildinfo.Version, BuildCommit: buildinfo.Commit}
}

type atomicReportSaver interface {
	SaveReport(context.Context, contracts.Report) error
}

func persist(ctx context.Context, store contracts.Store, rep contracts.Report) error {
	if atomic, ok := store.(atomicReportSaver); ok {
		return atomic.SaveReport(ctx, rep)
	}
	if err := store.SaveScan(ctx, rep.Scan, rep.Summary); err != nil {
		return err
	}
	for _, c := range rep.Components {
		if err := store.SaveComponent(ctx, rep.Scan.ID, c); err != nil {
			return err
		}
	}
	for _, e := range rep.Evidence {
		if err := store.SaveEvidence(ctx, rep.Scan.ID, e); err != nil {
			return err
		}
	}
	for _, f := range rep.Findings {
		if err := store.SaveFinding(ctx, rep.Scan.ID, f); err != nil {
			return err
		}
	}
	for _, cov := range rep.Coverage {
		if err := store.SaveCoverage(ctx, rep.Scan.ID, cov); err != nil {
			return err
		}
	}
	return nil
}

func cancelled(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded)
}
