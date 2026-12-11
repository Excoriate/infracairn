package catalog

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/migrate"
)

var (
	ErrMigrationInput  = errors.New("invalid storage migration input or persisted state")
	ErrMigrationStore  = errors.New("runtime storage does not match the catalog's active backend")
	ErrMigrationFrozen = errors.New("storage migration has frozen catalog publication")
	ErrMigrationFence  = errors.New("storage migration fence is absent or does not match")
)

const migrationAuditPrefix = "storage.migration."

var migrationSchema = []string{
	`CREATE TABLE IF NOT EXISTS migration_control (
		id INTEGER PRIMARY KEY CHECK(id=1), active_store_id TEXT NOT NULL,
		fence_id TEXT NOT NULL, source_store_id TEXT NOT NULL, destination_store_id TEXT NOT NULL,
		CHECK ((fence_id='' AND source_store_id='' AND destination_store_id='') OR
			(fence_id<>'' AND source_store_id<>'' AND destination_store_id<>'' AND
			 source_store_id<>destination_store_id AND (active_store_id=source_store_id OR active_store_id=destination_store_id)))
	)`,
	`INSERT INTO migration_control(id,active_store_id,fence_id,source_store_id,destination_store_id)
		VALUES(1,'','','','') ON CONFLICT(id) DO NOTHING`,
}

type migrationStoreKey struct{}

// WithMigrationStore binds a context to the runtime's actual storage ID. The
// ID must come from local effective backend configuration, never a request.
func WithMigrationStore(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, migrationStoreKey{}, id)
}

type MigrationState struct {
	ActiveStoreID      string `json:"active_store_id"`
	FenceID            string `json:"fence_id,omitempty"`
	SourceStoreID      string `json:"source_store_id,omitempty"`
	DestinationStoreID string `json:"destination_store_id,omitempty"`
}

// MigrationStatus reads the persisted authority without requiring the caller
// to be connected to the active artifact store.
func (d *DB) MigrationStatus(ctx context.Context) (MigrationState, error) {
	return readMigrationState(ctx, d.sql)
}

func readMigrationState(ctx context.Context, q queryer) (MigrationState, error) {
	var state MigrationState
	err := q.QueryRowContext(ctx, `SELECT active_store_id,fence_id,source_store_id,destination_store_id
		FROM migration_control WHERE id=1`).
		Scan(&state.ActiveStoreID, &state.FenceID, &state.SourceStoreID, &state.DestinationStoreID)
	if err != nil {
		return MigrationState{}, err
	}
	if state.ActiveStoreID != "" && !hexDigest.MatchString(state.ActiveStoreID) {
		return MigrationState{}, ErrMigrationInput
	}
	if state.FenceID != "" && (!validMigrationFence(state.FenceID) || !hexDigest.MatchString(state.SourceStoreID) ||
		!hexDigest.MatchString(state.DestinationStoreID)) {
		return MigrationState{}, ErrMigrationInput
	}
	return state, nil
}

// BindMigrationStore records the storage fingerprint on first initialization.
// Subsequent starts can confirm that fingerprint but cannot change it.
func (d *DB) BindMigrationStore(ctx context.Context, id string) error {
	if !hexDigest.MatchString(id) {
		return ErrMigrationInput
	}
	return d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		state, err := readMigrationState(ctx, tx)
		if err != nil {
			return err
		}
		switch state.ActiveStoreID {
		case id:
			return nil
		case "":
			_, err := tx.ExecContext(ctx, `UPDATE migration_control SET active_store_id=$1 WHERE id=1`, id)
			return err
		default:
			return ErrMigrationStore
		}
	})
}

// CheckMigrationStore rejects a runtime still pointed at a previous backend.
// During a freeze the currently active store can continue to serve reads.
func (d *DB) CheckMigrationStore(ctx context.Context) error {
	state, err := readMigrationState(ctx, d.sql)
	if err != nil {
		return err
	}
	return checkMigrationStore(ctx, state)
}

// guardMigrationWrite is called inside catalog write transactions, after
// lockRecovery and before the first catalog read or mutation.
func guardMigrationWrite(ctx context.Context, tx *sql.Tx) error {
	state, err := readMigrationState(ctx, tx)
	if err != nil {
		return err
	}
	if state.FenceID != "" {
		return ErrMigrationFrozen
	}
	return checkMigrationStore(ctx, state)
}

func checkMigrationStore(ctx context.Context, state MigrationState) error {
	storeID, _ := ctx.Value(migrationStoreKey{}).(string)
	if state.ActiveStoreID != "" && storeID != state.ActiveStoreID {
		return ErrMigrationStore
	}
	return nil
}

// FreezeMigration establishes an exclusive, persistent publication fence.
// An exact retry returns the existing fence. Only changing the fence's state
// (cutover, rollback or thaw) requires the fence ID.
func (d *DB) FreezeMigration(ctx context.Context, sourceID, destinationID, actor string) (MigrationState, error) {
	if !hexDigest.MatchString(sourceID) || !hexDigest.MatchString(destinationID) || sourceID == destinationID {
		return MigrationState{}, ErrMigrationInput
	}
	if err := ValidateActor(actor); err != nil {
		return MigrationState{}, err
	}
	var state MigrationState
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		current, err := readMigrationState(ctx, tx)
		if err != nil {
			return err
		}
		if current.FenceID != "" {
			if current.SourceStoreID != sourceID || current.DestinationStoreID != destinationID {
				return ErrMigrationFrozen
			}
			state = current
			return nil
		}
		if current.ActiveStoreID != sourceID {
			return ErrMigrationStore
		}
		state = MigrationState{ActiveStoreID: sourceID, FenceID: rand.Text(), SourceStoreID: sourceID, DestinationStoreID: destinationID}
		if _, err := tx.ExecContext(ctx, `UPDATE migration_control SET fence_id=$1,source_store_id=$2,destination_store_id=$3 WHERE id=1`,
			state.FenceID, sourceID, destinationID); err != nil {
			return err
		}
		return d.event(ctx, tx, "", "", actor, migrationAuditPrefix+"frozen", state.FenceID)
	})
	if err != nil {
		return MigrationState{}, err
	}
	return state, nil
}

// ThawMigration permits writes on the expected current store and closes this
// fence. A stale completion request can never thaw a replacement fence.
func (d *DB) ThawMigration(ctx context.Context, fenceID, expectedActiveStoreID, actor string) (MigrationState, error) {
	if !hexDigest.MatchString(expectedActiveStoreID) {
		return MigrationState{}, ErrMigrationInput
	}
	if err := ValidateActor(actor); err != nil {
		return MigrationState{}, err
	}
	var state MigrationState
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		current, err := readFence(ctx, tx, fenceID)
		if err != nil {
			return err
		}
		if current.ActiveStoreID != expectedActiveStoreID {
			return ErrMigrationStore
		}
		if _, err := tx.ExecContext(ctx, `UPDATE migration_control SET fence_id='',source_store_id='',destination_store_id='' WHERE id=1`); err != nil {
			return err
		}
		state = MigrationState{ActiveStoreID: current.ActiveStoreID}
		return d.event(ctx, tx, "", "", actor, migrationAuditPrefix+"thawed", fenceID)
	})
	if err != nil {
		return MigrationState{}, err
	}
	return state, nil
}

func validMigrationFence(id string) bool {
	return len(id) >= 26 && len(id) <= 128 && strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
}

func readFence(ctx context.Context, tx *sql.Tx, id string) (MigrationState, error) {
	if !validMigrationFence(id) {
		return MigrationState{}, ErrMigrationFence
	}
	state, err := readMigrationState(ctx, tx)
	if err != nil {
		return MigrationState{}, err
	}
	if state.FenceID != id {
		return MigrationState{}, ErrMigrationFence
	}
	return state, nil
}

// MigrationSnapshot captures the full catalog, including historical releases
// and the readiness sentinel when supplied. It uses the catalog writer lock
// for a consistent generation across PostgreSQL and SQLite.
func (d *DB) MigrationSnapshot(ctx context.Context, probe *migrate.Object) (migrate.Inventory, error) {
	var inventory migrate.Inventory
	err := d.withTransaction(ctx, func(tx *sql.Tx) (err error) {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		inventory, err = readMigrationInventory(ctx, tx, probe)
		return err
	})
	if err != nil {
		return migrate.Inventory{}, err
	}
	return inventory, nil
}

// MigrationFrozenInventory supplies the live catalog and fence observation
// for migrate.VerifyFrozen. It rejects a closed or different fence.
func (d *DB) MigrationFrozenInventory(ctx context.Context, fenceID string, probe *migrate.Object) (migrate.FrozenInventory, error) {
	var inventory migrate.Inventory
	err := d.withTransaction(ctx, func(tx *sql.Tx) (err error) {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		if _, err := readFence(ctx, tx, fenceID); err != nil {
			return err
		}
		inventory, err = readMigrationInventory(ctx, tx, probe)
		return err
	})
	if err != nil {
		return migrate.FrozenInventory{}, err
	}
	return migrate.FrozenInventory{Fence: fenceID, Inventory: inventory}, nil
}

// CutoverMigration records the new active backend while retaining the fence.
// Its caller must first verify the destination under this exact fence and plan.
func (d *DB) CutoverMigration(ctx context.Context, fenceID string, plan migrate.Plan, probe *migrate.Object, actor string) (MigrationState, error) {
	return d.switchMigrationStore(ctx, fenceID, plan, probe, actor, plan.DestinationID, "cutover")
}

// RollbackMigration restores the original active backend under the same
// fence. Its caller must first verify that backend against the exact plan.
func (d *DB) RollbackMigration(ctx context.Context, fenceID string, plan migrate.Plan, probe *migrate.Object, actor string) (MigrationState, error) {
	return d.switchMigrationStore(ctx, fenceID, plan, probe, actor, plan.SourceID, "rolled_back")
}

func (d *DB) switchMigrationStore(ctx context.Context, fenceID string, plan migrate.Plan, probe *migrate.Object, actor, target, action string) (MigrationState, error) {
	if err := plan.Validate(); err != nil {
		return MigrationState{}, err
	}
	if err := ValidateActor(actor); err != nil {
		return MigrationState{}, err
	}
	var state MigrationState
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		current, err := readFence(ctx, tx, fenceID)
		if err != nil {
			return err
		}
		if current.SourceStoreID != plan.SourceID || current.DestinationStoreID != plan.DestinationID {
			return migrate.ErrEndpoints
		}
		inventory, err := readMigrationInventory(ctx, tx, probe)
		if err != nil {
			return err
		}
		if inventory.Generation != plan.Generation || !slices.Equal(inventory.Objects, plan.Objects) {
			return migrate.ErrInventoryChanged
		}
		if current.ActiveStoreID == target {
			state = current
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE migration_control SET active_store_id=$1 WHERE id=1`, target); err != nil {
			return err
		}
		state = current
		state.ActiveStoreID = target
		return d.event(ctx, tx, "", "", actor, migrationAuditPrefix+action, fenceID)
	})
	if err != nil {
		return MigrationState{}, err
	}
	return state, nil
}

func readMigrationInventory(ctx context.Context, tx *sql.Tx, probe *migrate.Object) (migrate.Inventory, error) {
	hash := sha256.New()
	// Writes to hash.Hash cannot fail.
	_, _ = io.WriteString(hash, "infracairn-catalog-migration-generation-v1\x00ledger\x00")
	encoder := json.NewEncoder(hash)
	if err := hashMigrationLedger(ctx, tx, encoder); err != nil {
		return migrate.Inventory{}, err
	}
	_, _ = io.WriteString(hash, "\x00releases\x00")
	objects := make(map[string]int64)
	if err := collectMigrationReleases(ctx, tx, encoder, objects); err != nil {
		return migrate.Inventory{}, err
	}
	if probe != nil {
		if err := addMigrationObject(objects, *probe); err != nil {
			return migrate.Inventory{}, err
		}
	}
	inventory := migrate.Inventory{Generation: hex.EncodeToString(hash.Sum(nil)), Objects: make([]migrate.Object, 0, len(objects))}
	for digest, size := range objects {
		inventory.Objects = append(inventory.Objects, migrate.Object{Digest: digest, Size: size})
	}
	slices.SortFunc(inventory.Objects, func(a, b migrate.Object) int { return strings.Compare(a.Digest, b.Digest) })
	return inventory, nil
}

func hashMigrationLedger(ctx context.Context, tx *sql.Tx, encoder *json.Encoder) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,namespace,release_id,actor,action,reason,occurred_at
		FROM audit WHERE namespace<>'' OR action NOT LIKE 'storage.migration.%' ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var fields [6]string
		var occurredAt int64
		if err := rows.Scan(&fields[0], &fields[1], &fields[2], &fields[3], &fields[4], &fields[5], &occurredAt); err != nil {
			return err
		}
		if err := encoder.Encode([2]any{fields, occurredAt}); err != nil {
			return err
		}
	}
	return rows.Err()
}

func collectMigrationReleases(ctx context.Context, tx *sql.Tx, encoder *json.Encoder, objects map[string]int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,digest,manifest,state FROM releases ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, digest, body, state string
		if err := rows.Scan(&id, &digest, &body, &state); err != nil {
			return err
		}
		var manifest Manifest
		if Digest([]byte(body)) != digest || json.Unmarshal([]byte(body), &manifest) != nil || manifest.ID() != id || manifest.Validate() != nil {
			return fmt.Errorf("%w: release manifest is inconsistent", ErrMigrationInput)
		}
		if err := encoder.Encode([3]string{id, digest, state}); err != nil {
			return err
		}
		for _, art := range manifest.Artifacts() {
			if err := addMigrationObject(objects, migrate.Object{Digest: art.SHA256, Size: art.Size}); err != nil {
				return err
			}
		}
	}
	return rows.Err()
}

func addMigrationObject(objects map[string]int64, object migrate.Object) error {
	if !hexDigest.MatchString(object.Digest) || object.Size <= 0 || object.Size > blob.MaxObjectBytes {
		return fmt.Errorf("%w: invalid catalog artifact digest or size", ErrMigrationInput)
	}
	if previous, exists := objects[object.Digest]; exists {
		if previous != object.Size {
			return fmt.Errorf("%w: catalog has conflicting object lengths", ErrMigrationInput)
		}
		return nil
	}
	if len(objects) == migrate.MaxObjects {
		return fmt.Errorf("%w: storage migration inventory exceeds its object limit", ErrMigrationInput)
	}
	objects[object.Digest] = object.Size
	return nil
}
