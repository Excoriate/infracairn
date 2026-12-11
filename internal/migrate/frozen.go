package migrate

import (
	"context"
	"fmt"

	"github.com/Excoriate/infracairn/internal/blob"
)

// FrozenInventory is returned by the coordinator that owns the publish fence.
// Fence identifies a single holding of the fence. It must change if the fence
// is released and reacquired, and carries no credential material.
type FrozenInventory struct {
	Fence     string
	Inventory Inventory
}

// FrozenReport certifies one readback within the witnessed fence interval. The
// coordinator must retain ownership before switching traffic or rolling back.
type FrozenReport struct {
	Fence  string `json:"fence,omitempty"`
	Report Report `json:"report"`
}

// VerifyFrozen reads the current catalog under a held fence before and after a
// complete destination verification. The supplied authority must reject a lost
// fence and read directly from the authoritative catalog. This function does
// not acquire the fence, change configuration or redirect traffic.
func VerifyFrozen(ctx context.Context, plan Plan, dst blob.Store, authority func(context.Context) (FrozenInventory, error)) (FrozenReport, error) {
	if err := plan.Validate(); err != nil {
		return FrozenReport{}, err
	}
	if authority == nil {
		return FrozenReport{}, ErrFence
	}
	before, err := observeFrozen(ctx, plan, authority)
	if err != nil {
		return FrozenReport{}, err
	}
	report, err := Verify(ctx, plan, dst)
	if err != nil {
		return FrozenReport{Report: report}, err
	}
	after, err := observeFrozen(ctx, plan, authority)
	if err != nil {
		return FrozenReport{Report: report}, err
	}
	if before != after {
		return FrozenReport{Report: report}, ErrFence
	}
	if err := ctx.Err(); err != nil {
		return FrozenReport{Report: report}, err
	}
	return FrozenReport{Fence: before, Report: report}, nil
}

func observeFrozen(ctx context.Context, plan Plan, authority func(context.Context) (FrozenInventory, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	observed, err := authority(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: inspect authoritative catalog: %w", ErrFence, err)
	}
	if !identifier.MatchString(observed.Fence) {
		return "", ErrFence
	}
	current, err := NewPlan(plan.SourceID, plan.DestinationID, observed.Inventory)
	if err != nil {
		return "", fmt.Errorf("%w: validate authoritative inventory: %w", ErrInventoryChanged, err)
	}
	if current.SHA256 != plan.SHA256 {
		return "", ErrInventoryChanged
	}
	return observed.Fence, nil
}
