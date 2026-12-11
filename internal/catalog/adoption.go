package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/adoption"
)

const (
	deploymentReadLimit  = 100
	deploymentPruneLimit = 200
)

var adoptionDDL = []string{
	`CREATE TABLE IF NOT EXISTS deployment_observations (
		replay_key TEXT PRIMARY KEY, release_id TEXT NOT NULL REFERENCES releases(id),
		principal_id TEXT NOT NULL, statement_sha256 TEXT NOT NULL,
		observed_at BIGINT NOT NULL, retain_until BIGINT NOT NULL, body TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS deployment_observations_release
		ON deployment_observations(release_id, observed_at DESC, replay_key)`,
	`CREATE INDEX IF NOT EXISTS deployment_observations_principal
		ON deployment_observations(release_id, principal_id, observed_at DESC, replay_key)`,
	`CREATE INDEX IF NOT EXISTS deployment_observations_expiry
		ON deployment_observations(retain_until, replay_key)`,
}

// RecordDeployment authorizes the scoped signature against the current
// published artifact and commits the report with its audit event. The caller
// authenticates the principal and supplies the current opted-in policy.
func (d *DB) RecordDeployment(
	ctx context.Context, report adoption.Report, policy adoption.Policy, principalID, actor string,
) (adoption.Verified, bool, error) {
	if err := ValidateActor(actor); err != nil {
		return adoption.Verified{}, false, err
	}
	var stored adoption.Verified
	var created bool
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		release, err := readRelease(ctx, tx, report.Release.ReleaseID)
		if err != nil {
			return err
		}
		if release.Access != Active {
			return ErrNotFound
		}
		if err := lockNamespace(ctx, tx, release.Manifest.Namespace); err != nil {
			return err
		}
		current, err := deploymentRelease(release, report.Target)
		if err != nil {
			return err
		}
		var prior *adoption.PublishedRelease
		if report.Prior != nil {
			baseline, err := readRelease(ctx, tx, report.Prior.ReleaseID)
			if errors.Is(err, ErrNotFound) {
				return adoption.ErrBinding
			}
			if err != nil {
				return err
			}
			verified, err := deploymentRelease(baseline, report.Target)
			if err != nil {
				return err
			}
			prior = &verified
		}
		now := d.now()
		if stored, err = adoption.Verify(report, policy, principalID, current, prior, now); err != nil {
			return err
		}
		if _, err := pruneDeployments(ctx, tx, now); err != nil {
			return err
		}
		body, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO deployment_observations
			(replay_key,release_id,principal_id,statement_sha256,observed_at,retain_until,body)
			VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(replay_key) DO NOTHING`,
			stored.ReplayKey, release.ID, principalID, stored.StatementSHA256,
			stored.Report.ObservedAt.UnixMilli(), stored.RetainUntil.UnixMilli(), string(body))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return readDeploymentReplay(ctx, tx, &stored)
		}
		created = true
		return d.event(ctx, tx, release.Manifest.Namespace, release.ID, actor, "deployment.recorded", stored.StatementSHA256)
	})
	if err != nil {
		return adoption.Verified{}, false, err
	}
	return stored, created, nil
}

func deploymentRelease(r Release, target string) (adoption.PublishedRelease, error) {
	var archive Artifact
	if r.Manifest.Archive != nil {
		archive = *r.Manifest.Archive
	} else {
		os, arch, _ := strings.Cut(target, "_")
		var ok bool
		archive, ok = r.Manifest.Platform(os, arch)
		if !ok {
			return adoption.PublishedRelease{}, adoption.ErrBinding
		}
	}
	return adoption.PublishedRelease{
		Artifact:  adoption.Artifact{ReleaseID: r.ID, ManifestSHA256: r.Digest, ArchiveSHA256: archive.SHA256},
		Namespace: r.Manifest.Namespace, Coordinate: r.Manifest.Address.Key(), PublishedAt: r.PublishedAt,
		Active: r.Access == Active,
	}, nil
}

func readDeploymentReplay(ctx context.Context, tx *sql.Tx, observation *adoption.Verified) error {
	var statement, body string
	if err := tx.QueryRowContext(ctx, `SELECT statement_sha256,body FROM deployment_observations WHERE replay_key=$1`,
		observation.ReplayKey).Scan(&statement, &body); err != nil {
		return err
	}
	if statement != observation.StatementSHA256 {
		return ErrConflict
	}
	replay := observation.ReplayKey
	if err := json.Unmarshal([]byte(body), observation); err != nil {
		return err
	}
	observation.ReplayKey = replay
	return nil
}

// DeploymentObservations returns unexpired observations for an active release,
// newest first. The caller authorizes the private read. A principal filter
// limits the result to that authenticated reporter's own observations.
func (d *DB) DeploymentObservations(ctx context.Context, releaseID, principalFilter string) ([]adoption.Verified, error) {
	release, err := d.Get(ctx, releaseID)
	if err != nil {
		return nil, err
	}
	if release.Access != Active {
		return nil, ErrNotFound
	}
	query := "SELECT o.body" + releaseJoin + ` JOIN deployment_observations o ON o.release_id=r.id
		WHERE r.id=$1 AND r.state='active' AND o.retain_until>$2`
	args := []any{releaseID, d.now().UnixMilli()}
	limit := "$3"
	if principalFilter != "" {
		query += " AND o.principal_id=$3"
		args = append(args, principalFilter)
		limit = "$4"
	}
	args = append(args, deploymentReadLimit)
	rows, err := d.sql.QueryContext(ctx, query+" ORDER BY o.observed_at DESC, o.replay_key LIMIT "+limit, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []adoption.Verified{}
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var item adoption.Verified
		if err := json.Unmarshal([]byte(body), &item); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// PruneDeploymentObservations physically removes a bounded batch of expired
// observation records. Configure periodic maintenance on idle registries.
func (d *DB) PruneDeploymentObservations(ctx context.Context) (int64, error) {
	var count int64
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		var err error
		count, err = pruneDeployments(ctx, tx, d.now())
		return err
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func pruneDeployments(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	result, err := tx.ExecContext(ctx, `DELETE FROM deployment_observations WHERE replay_key IN (
		SELECT replay_key FROM deployment_observations WHERE retain_until<=$1 ORDER BY retain_until, replay_key LIMIT $2
	)`, now.UnixMilli(), deploymentPruneLimit)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
