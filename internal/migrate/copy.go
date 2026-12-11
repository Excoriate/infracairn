package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/Excoriate/infracairn/internal/blob"
)

// Report gives the verified prefix of a plan even when a transfer or check
// fails. It is an observation, not a journal or authorization to switch stores.
type Report struct {
	PlanSHA256     string `json:"plan_sha256"`
	Copied         int    `json:"copied"`
	AlreadyPresent int    `json:"already_present"`
	Reconciled     int    `json:"reconciled"`
	Verified       int    `json:"verified"`
	VerifiedBytes  int64  `json:"verified_bytes"`
}

// Copy stages every planned object in dst. On retry it verifies existing
// objects and reads the source only for a missing object. A corrupt destination
// object blocks the copy. Neither the copy nor a retry overwrites an object.
func Copy(ctx context.Context, plan Plan, src, dst blob.Store) (Report, error) {
	if src == nil || dst == nil {
		return Report{}, errors.New("storage migration requires source and destination stores")
	}
	if err := plan.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{PlanSHA256: plan.SHA256}
	for _, object := range plan.Objects {
		if err := copyObject(ctx, src, dst, object, &report); err != nil {
			return report, fmt.Errorf("migrate object %s: %w", object.Digest, err)
		}
		report.Verified++
		report.VerifiedBytes += object.Size
	}
	return report, ctx.Err()
}

func copyObject(ctx context.Context, src, dst blob.Store, object Object, report *Report) error {
	err := checkStored(ctx, dst, object)
	if err == nil {
		report.AlreadyPresent++
		return nil
	}
	if !errors.Is(err, blob.ErrNotFound) {
		return fmt.Errorf("read existing destination: %w", err)
	}

	in, err := src.Open(ctx, object.Digest)
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	putErr := dst.Put(ctx, object.Digest, in, object.Size)
	closeErr := in.Close()
	if err := checkStored(ctx, dst, object); err != nil {
		return fmt.Errorf("verify destination readback: %w", errors.Join(err, putErr, closeErr))
	}
	if closeErr != nil {
		return fmt.Errorf("close source: %w", closeErr)
	}
	if putErr == nil {
		report.Copied++
	} else {
		// A failed response may follow a committed write or another worker
		// creating the same immutable object. Exact readback decides.
		report.Reconciled++
	}
	return nil
}

// Verify independently re-reads all digests from store. It makes no writes and
// does not rely on a previous transfer report or on a backend's metadata.
func Verify(ctx context.Context, plan Plan, store blob.Store) (Report, error) {
	if store == nil {
		return Report{}, errors.New("storage migration verification requires a blob store")
	}
	if err := plan.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{PlanSHA256: plan.SHA256}
	for _, object := range plan.Objects {
		if err := checkStored(ctx, store, object); err != nil {
			return report, fmt.Errorf("verify object %s: %w", object.Digest, err)
		}
		report.Verified++
		report.VerifiedBytes += object.Size
	}
	return report, ctx.Err()
}

func checkStored(ctx context.Context, store blob.Store, object Object) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	in, err := store.Open(ctx, object.Digest)
	if err != nil {
		return err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(contextReader{ctx, in}, object.Size+1))
	if err := errors.Join(err, ctx.Err(), in.Close()); err != nil {
		return fmt.Errorf("read stored object: %w", err)
	}
	if n != object.Size {
		return fmt.Errorf("%w: inventory declares %d bytes and read returned %d", blob.ErrSize, object.Size, n)
	}
	if hex.EncodeToString(hash.Sum(nil)) != object.Digest {
		return blob.ErrIntegrity
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	in  io.Reader
}

func (r contextReader) Read(dst []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.in.Read(dst)
}
