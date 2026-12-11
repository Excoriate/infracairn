package catalog

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// AuditCheckpoint delivers an exact, database-local event prefix from named
// namespaces. The empty namespace selects system events. The callback runs
// while the catalog writer lock is held, so it must finish without waiting for
// any other database operation.
func (d *DB) AuditCheckpoint(ctx context.Context, namespaces []string,
	receive func(time.Time, func(func(Event) error) error) error) error {
	if len(namespaces) == 0 || !slices.IsSorted(namespaces) || len(slices.Compact(slices.Clone(namespaces))) != len(namespaces) ||
		receive == nil {
		return errors.New("select an explicit, sorted collection of unique audit namespaces")
	}
	for _, ns := range namespaces {
		if ns != "" && !ValidNamespace(ns) {
			return errors.New("invalid audit namespace")
		}
	}
	return d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		cutoff := d.now().UTC().Truncate(time.Millisecond)
		return receive(cutoff, func(visit func(Event) error) error {
			for _, ns := range namespaces {
				if err := d.walkAuditNamespace(ctx, tx, ns, cutoff.UnixMilli(), visit); err != nil {
					return err
				}
			}
			return ctx.Err()
		})
	})
}

func (d *DB) walkAuditNamespace(ctx context.Context, tx *sql.Tx, ns string, cutoff int64, visit func(Event) error) error {
	order := ` COLLATE BINARY`
	if d.positionFunction == "strpos" {
		order = ` COLLATE "C"`
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,release_id,actor,action,reason,occurred_at FROM audit
		WHERE namespace=$1 AND occurred_at<=$2 ORDER BY occurred_at,id`+order, ns, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		event := Event{Namespace: ns}
		var when int64
		if err := rows.Scan(&event.ID, &event.ReleaseID, &event.Actor, &event.Action, &event.Reason, &when); err != nil {
			return err
		}
		event.Time = time.UnixMilli(when).UTC()
		if err := visit(event); err != nil {
			return err
		}
	}
	return rows.Err()
}
