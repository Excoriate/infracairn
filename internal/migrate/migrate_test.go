package migrate_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/migrate"
)

func TestPlanCanonicalInventory(t *testing.T) {
	a := object("module archive")
	b := object("provider archive")
	snapshot := migrate.Inventory{Generation: "catalog-17", Objects: []migrate.Object{a, b, a}}
	plan := newPlan(t, snapshot)
	shuffled := newPlan(t, migrate.Inventory{Generation: "catalog-17", Objects: []migrate.Object{b, a}})
	if plan.SHA256 != shuffled.SHA256 || len(plan.Objects) != 2 || plan.Objects[0].Digest >= plan.Objects[1].Digest {
		t.Fatalf("plans are not canonical: %+v and %+v", plan, shuffled)
	}
	snapshot.Objects[0].Size++
	if err := plan.Validate(); err != nil {
		t.Fatalf("plan shares caller's mutable inventory: %v", err)
	}
	if _, err := migrate.NewPlan("source", "destination", snapshot); !errors.Is(err, migrate.ErrPlan) {
		t.Fatalf("accepted conflicting lengths for a single digest: %v", err)
	}
	if err := plan.CheckEndpoints("destination", "source"); !errors.Is(err, migrate.ErrEndpoints) {
		t.Fatalf("accepted reversed stores: %v", err)
	}
	if err := plan.CheckEndpoints("source", "destination"); err != nil {
		t.Fatalf("refused the planned endpoints: %v", err)
	}
	encoded, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := migrate.DecodePlan(bytes.NewReader(encoded))
	if err != nil || decoded.SHA256 != plan.SHA256 {
		t.Fatalf("read plan: %+v, %v", decoded, err)
	}
	invalid := map[string]string{
		"changed generation": strings.Replace(string(encoded), "catalog-17", "catalog-18", 1),
		"duplicate field":    strings.Replace(string(encoded), `"schema": 1`, `"schema": 1, "schema": 1`, 1),
		"unknown field":      strings.Replace(string(encoded), `"schema": 1`, `"schema": 1, "credentials": null`, 1),
		"unknown schema":     strings.Replace(string(encoded), `"schema": 1`, `"schema": 2`, 1),
		"trailing value":     string(encoded) + "{}",
	}
	for name, data := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := migrate.DecodePlan(strings.NewReader(data)); !errors.Is(err, migrate.ErrPlan) {
				t.Fatalf("accepted invalid plan: %v", err)
			}
		})
	}
	if plan := newPlan(t, migrate.Inventory{Generation: "empty-generation"}); len(plan.Objects) != 0 || plan.Objects == nil {
		t.Fatalf("empty plan must have an explicit array: %+v", plan)
	}
}

func TestResumeFromVerifiedDestination(t *testing.T) {
	ctx := t.Context()
	src, dst := store(t, "source"), store(t, "destination")
	plan := seed(t, src, "module", "provider", "signature")
	first, second, third := plan.Objects[0], plan.Objects[1], plan.Objects[2]
	writeFailed := errors.New("write failed before the store committed")
	interrupted := hooks{Store: dst, put: func(ctx context.Context, digest string, data io.Reader, size int64) error {
		if digest == second.Digest {
			return writeFailed
		}
		return dst.Put(ctx, digest, data, size)
	}}
	report, err := migrate.Copy(ctx, plan, src, interrupted)
	if !errors.Is(err, writeFailed) || report.Copied != 1 || report.Verified != 1 || report.VerifiedBytes != first.Size {
		t.Fatalf("failed copy did not report its durable prefix: %+v, %v", report, err)
	}
	for _, missing := range []migrate.Object{second, third} {
		if in, err := dst.Open(ctx, missing.Digest); !errors.Is(err, blob.ErrNotFound) {
			if in != nil {
				in.Close()
			}
			t.Fatalf("object unexpectedly present after interruption: %v", err)
		}
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	plan, err = migrate.DecodePlan(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	unneededSourceRead := errors.New("another transfer tried to reopen a verified object")
	guard := hooks{Store: src, open: func(ctx context.Context, digest string) (io.ReadCloser, error) {
		if digest == first.Digest {
			return nil, unneededSourceRead
		}
		return src.Open(ctx, digest)
	}}
	report, err = migrate.Copy(ctx, plan, guard, dst)
	if err != nil || report.Copied != 2 || report.AlreadyPresent != 1 || report.Verified != 3 {
		t.Fatalf("resume did not reuse verified bytes: %+v, %v", report, err)
	}
	verified, err := migrate.Verify(ctx, plan, dst)
	if err != nil || verified.Verified != 3 || verified.VerifiedBytes != first.Size+second.Size+third.Size || verified.Copied != 0 {
		t.Fatalf("independent destination verification: %+v, %v", verified, err)
	}
}

func TestReadbackDecidesWriteAndExistingObject(t *testing.T) {
	src, dst := store(t, "source"), store(t, "destination")
	ctx := t.Context()
	plan := seed(t, src, "artifact")
	responseLost := errors.New("write committed and the response was lost")
	ambiguous := hooks{Store: dst, put: func(ctx context.Context, digest string, data io.Reader, size int64) error {
		if err := dst.Put(ctx, digest, data, size); err != nil {
			return err
		}
		return responseLost
	}}
	report, err := migrate.Copy(ctx, plan, src, ambiguous)
	if err != nil || report.Reconciled != 1 || report.Verified != 1 || report.Copied != 0 {
		t.Fatalf("did not reconcile the lost write response: %+v, %v", report, err)
	}

	t.Run("corrupt preexisting digest", func(t *testing.T) {
		wrong := hooks{Store: dst, open: func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("xrtifact")), nil
		}, put: func(context.Context, string, io.Reader, int64) error {
			t.Fatal("corrupt destination was overwritten")
			return nil
		}}
		report, err := migrate.Copy(t.Context(), plan, src, wrong)
		if !errors.Is(err, blob.ErrIntegrity) || report.Verified != 0 {
			t.Fatalf("corrupt preexisting bytes were accepted: %+v, %v", report, err)
		}
	})
	t.Run("wrong length after reported success", func(t *testing.T) {
		didWrite := false
		wrong := hooks{Store: dst, open: func(context.Context, string) (io.ReadCloser, error) {
			if !didWrite {
				return nil, blob.ErrNotFound
			}
			return io.NopCloser(strings.NewReader("artifact plus extra bytes")), nil
		}, put: func(context.Context, string, io.Reader, int64) error {
			didWrite = true
			return nil
		}}
		report, err := migrate.Copy(t.Context(), plan, src, wrong)
		if !didWrite || !errors.Is(err, blob.ErrSize) || report.Verified != 0 {
			t.Fatalf("wrong-length readback was accepted: %+v, %v", report, err)
		}
	})
}

func TestConcurrentCopiesOfSameObject(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	src, dst := store(t, "source"), store(t, "destination")
	plan := seed(t, src, "shared blob")
	var mu sync.Mutex
	var missing int
	ready := make(chan struct{})
	racingDestination := hooks{Store: dst, open: func(ctx context.Context, digest string) (io.ReadCloser, error) {
		r, err := dst.Open(ctx, digest)
		if errors.Is(err, blob.ErrNotFound) {
			mu.Lock()
			missing++
			if missing == 2 {
				close(ready)
			}
			mu.Unlock()
			select {
			case <-ready:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return r, err
	}}
	type result struct {
		report migrate.Report
		err    error
	}
	outcomes := make(chan result, 2)
	for range 2 {
		go func() {
			report, err := migrate.Copy(ctx, plan, src, racingDestination)
			outcomes <- result{report, err}
		}()
	}
	for range 2 {
		got := <-outcomes
		if got.err != nil || got.report.Verified != 1 {
			t.Errorf("concurrent worker did not verify object: %+v", got)
		}
	}
	if missing != 2 {
		t.Fatalf("test did not drive a concurrent put: %d observed absent", missing)
	}
	if report, err := migrate.Verify(ctx, plan, dst); err != nil || report.Verified != 1 {
		t.Fatalf("concurrent writes left invalid destination: %+v, %v", report, err)
	}
}

func TestFrozenVerificationRefusesDriftAndLostFence(t *testing.T) {
	ctx := t.Context()
	dst := store(t, "destination")
	plan := seed(t, dst, "artifact")
	stable := migrate.FrozenInventory{Fence: "lease-1", Inventory: migrate.Inventory{
		Generation: plan.Generation, Objects: plan.Objects,
	}}
	cases := []struct {
		name  string
		after migrate.FrozenInventory
		err   error
	}{
		{"stable", stable, nil},
		{"lease lost", migrate.FrozenInventory{Inventory: stable.Inventory}, migrate.ErrFence},
		{"lease reacquired", migrate.FrozenInventory{Fence: "lease-2", Inventory: stable.Inventory}, migrate.ErrFence},
		{"new generation with same objects", migrate.FrozenInventory{Fence: stable.Fence, Inventory: migrate.Inventory{
			Generation: "another-generation", Objects: plan.Objects}}, migrate.ErrInventoryChanged},
		{"different objects within same generation", migrate.FrozenInventory{Fence: stable.Fence, Inventory: migrate.Inventory{
			Generation: plan.Generation, Objects: []migrate.Object{object("another artifact")}}}, migrate.ErrInventoryChanged},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			observations := 0
			report, err := migrate.VerifyFrozen(ctx, plan, dst, func(context.Context) (migrate.FrozenInventory, error) {
				observations++
				if observations == 1 {
					return stable, nil
				}
				return tt.after, nil
			})
			if !errors.Is(err, tt.err) || observations != 2 || report.Report.Verified != 1 {
				t.Fatalf("wrong fenced result after %d observations: %+v, %v", observations, report, err)
			}
			if (tt.err == nil && report.Fence != stable.Fence) || (tt.err != nil && report.Fence != "") {
				t.Fatalf("incorrect fence observation: %+v", report)
			}
		})
	}
}

func object(contents string) migrate.Object {
	digest := sha256.Sum256([]byte(contents))
	return migrate.Object{Digest: hex.EncodeToString(digest[:]), Size: int64(len(contents))}
}

func newPlan(t *testing.T, inv migrate.Inventory) migrate.Plan {
	t.Helper()
	plan, err := migrate.NewPlan("source", "destination", inv)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func store(t *testing.T, name string) blob.Store {
	t.Helper()
	s, err := blob.OpenStore(t.Context(), blob.Config{Backend: "filesystem", Directory: filepath.Join(t.TempDir(), name)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func seed(t *testing.T, store blob.Store, contents ...string) migrate.Plan {
	t.Helper()
	inv := migrate.Inventory{Generation: "catalog-generation"}
	for _, body := range contents {
		o := object(body)
		if err := store.Put(t.Context(), o.Digest, strings.NewReader(body), o.Size); err != nil {
			t.Fatal(err)
		}
		inv.Objects = append(inv.Objects, o)
	}
	return newPlan(t, inv)
}

type hooks struct {
	blob.Store
	open func(context.Context, string) (io.ReadCloser, error)
	put  func(context.Context, string, io.Reader, int64) error
}

func (s hooks) Open(ctx context.Context, digest string) (io.ReadCloser, error) {
	if s.open != nil {
		return s.open(ctx, digest)
	}
	return s.Store.Open(ctx, digest)
}

func (s hooks) Put(ctx context.Context, digest string, data io.Reader, size int64) error {
	if s.put != nil {
		return s.put(ctx, digest, data, size)
	}
	return s.Store.Put(ctx, digest, data, size)
}
