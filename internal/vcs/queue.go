package vcs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// Job is a durable staging receipt. Release visibility is owned by the catalog.
type Job struct {
	ID           string `json:"id"`
	Delivery     string `json:"delivery"`
	BindingKey   string `json:"-"`
	Namespace    string `json:"namespace"`
	Tag          string `json:"tag"`
	Version      string `json:"version"`
	ObservedSHA  string `json:"observed_sha"`
	Commit       string `json:"commit,omitempty"`
	State        string `json:"state"`
	Reason       string `json:"reason,omitempty"`
	Attempt      int    `json:"attempt"`
	ReleaseID    string `json:"release_id,omitempty"`
	ManifestHash string `json:"manifest_sha256,omitempty"`
	EnqueuedAt   int64  `json:"enqueued_at_ms"`
}

const (
	maxAttempts  = 5
	maxPending   = 1024
	jobLease     = 3 * time.Minute
	jobRetention = 90 * 24 * time.Hour
)

var (
	errQueueFull = errors.New("GitHub App queue is full")
	errLostLease = errors.New("GitHub App job lease is no longer current")
	ErrJobAbsent = errors.New("GitHub App job not found")
)

type Queue struct{ db *sql.DB }

// OpenQueue creates the GitHub App queue in an existing or dedicated catalog database.
func OpenQueue(ctx context.Context, driver, location string) (*Queue, error) {
	if strings.TrimSpace(location) == "" {
		return nil, errors.New("GitHub App queue database location is required")
	}
	switch driver {
	case "sqlite":
	case "postgres":
		driver = "pgx"
	default:
		return nil, errors.New("GitHub App queue requires sqlite or postgres")
	}
	db, err := sql.Open(driver, location)
	if err != nil {
		return nil, err
	}
	if err := initializeQueue(ctx, db, driver); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize GitHub App queue: %w", err)
	}
	return &Queue{db}, nil
}

func initializeQueue(ctx context.Context, db *sql.DB, driver string) error {
	if driver == "sqlite" {
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout=5000"); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
			return err
		}
	} else {
		db.SetMaxOpenConns(4)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if driver == "pgx" {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(1825694, 2)"); err != nil {
			return err
		}
	}
	statements := []string{
		`CREATE TABLE IF NOT EXISTS github_jobs (
			id TEXT PRIMARY KEY, delivery TEXT NOT NULL, binding_key TEXT NOT NULL, namespace TEXT NOT NULL,
			tag TEXT NOT NULL, version TEXT NOT NULL, observed_sha TEXT NOT NULL, commit_sha TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL CHECK(state IN ('queued','working','staged','failed')), reason TEXT NOT NULL DEFAULT '',
			attempt INTEGER NOT NULL DEFAULT 0, release_id TEXT NOT NULL DEFAULT '', manifest_hash TEXT NOT NULL DEFAULT '',
			enqueued_at BIGINT NOT NULL, runnable_at BIGINT NOT NULL
		)`,
		"CREATE INDEX IF NOT EXISTS github_jobs_ready ON github_jobs(state,runnable_at)",
		"CREATE INDEX IF NOT EXISTS github_jobs_received ON github_jobs(enqueued_at,id)",
		"CREATE TABLE IF NOT EXISTS github_queue_gate (id INTEGER PRIMARY KEY, locked INTEGER NOT NULL)",
		"INSERT INTO github_queue_gate(id,locked) VALUES(1,0) ON CONFLICT(id) DO NOTHING",
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (q *Queue) Close() error { return q.db.Close() }

func (q *Queue) transaction(ctx context.Context, work func(*sql.Tx) error) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE github_queue_gate SET locked=locked WHERE id=1"); err != nil {
		return err
	}
	if err := work(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (q *Queue) enqueue(ctx context.Context, jobs []Job) error {
	return q.transaction(ctx, func(tx *sql.Tx) error {
		var pending int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM github_jobs WHERE state IN ('queued','working')").Scan(&pending); err != nil {
			return err
		}
		for _, j := range jobs {
			result, err := tx.ExecContext(ctx, `INSERT INTO github_jobs
				(id,delivery,binding_key,namespace,tag,version,observed_sha,state,enqueued_at,runnable_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$8) ON CONFLICT(id) DO NOTHING`,
				j.ID, j.Delivery, j.BindingKey, j.Namespace, j.Tag, j.Version, j.ObservedSHA, j.EnqueuedAt)
			if err != nil {
				return err
			}
			inserted, err := result.RowsAffected()
			if err != nil {
				return err
			}
			pending += int(inserted)
			if pending > maxPending {
				return errQueueFull
			}
		}
		return nil
	})
}

const jobColumns = "id,delivery,binding_key,namespace,tag,version,observed_sha,commit_sha,state,reason,attempt,release_id,manifest_hash,enqueued_at"

func scanJob(row interface{ Scan(...any) error }) (Job, error) {
	var j Job
	err := row.Scan(&j.ID, &j.Delivery, &j.BindingKey, &j.Namespace, &j.Tag, &j.Version, &j.ObservedSHA,
		&j.Commit, &j.State, &j.Reason, &j.Attempt, &j.ReleaseID, &j.ManifestHash, &j.EnqueuedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJobAbsent
	}
	return j, err
}

func (q *Queue) claim(ctx context.Context, now time.Time) (Job, error) {
	var j Job
	err := q.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE github_jobs SET state='failed', reason='lease_expired', runnable_at=$1
			WHERE state='working' AND runnable_at<=$1 AND (attempt>$2 OR (attempt=$2 AND manifest_hash=''))`, now.UnixMilli(), maxAttempts); err != nil {
			return err
		}
		next, err := scanJob(tx.QueryRowContext(ctx, "SELECT "+jobColumns+` FROM github_jobs
			WHERE runnable_at<=$1 AND state IN ('queued','working') ORDER BY runnable_at,id LIMIT 1`, now.UnixMilli()))
		if errors.Is(err, ErrJobAbsent) {
			return nil
		}
		if err != nil {
			return err
		}
		next.Attempt++
		if _, err := tx.ExecContext(ctx, "UPDATE github_jobs SET state='working',attempt=$1,runnable_at=$2 WHERE id=$3",
			next.Attempt, now.Add(jobLease).UnixMilli(), next.ID); err != nil {
			return err
		}
		next.State = "working"
		j = next
		return nil
	})
	return j, err
}

func (q *Queue) prune(ctx context.Context, now time.Time) error {
	const batch = 1024
	for {
		result, err := q.db.ExecContext(ctx, `DELETE FROM github_jobs WHERE id IN (
			SELECT id FROM github_jobs WHERE state IN ('staged','failed') AND runnable_at<$1 LIMIT $2
		)`, now.Add(-jobRetention).UnixMilli(), batch)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count < batch {
			return err
		}
	}
}

func (q *Queue) checkpoint(ctx context.Context, j Job, commit, releaseID, hash string) error {
	result, err := q.db.ExecContext(ctx, `UPDATE github_jobs SET commit_sha=$1,release_id=$2,manifest_hash=$3
		WHERE id=$4 AND attempt=$5 AND state='working'`, commit, releaseID, hash, j.ID, j.Attempt)
	return checkLease(result, err)
}

func (q *Queue) finish(ctx context.Context, j Job, state, reason string, next time.Time) error {
	result, err := q.db.ExecContext(ctx, `UPDATE github_jobs SET state=$1,reason=$2,runnable_at=$3
		WHERE id=$4 AND attempt=$5 AND state='working'`, state, reason, next.UnixMilli(), j.ID, j.Attempt)
	return checkLease(result, err)
}

func checkLease(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		err = errLostLease
	}
	return err
}

func (q *Queue) Status(ctx context.Context, id string) (Job, error) {
	return scanJob(q.db.QueryRowContext(ctx, "SELECT "+jobColumns+" FROM github_jobs WHERE id=$1", id))
}

func (q *Queue) Jobs(ctx context.Context, limit int) ([]Job, error) {
	if limit < 1 || limit > 100 {
		limit = 100
	}
	rows, err := q.db.QueryContext(ctx, "SELECT "+jobColumns+" FROM github_jobs ORDER BY enqueued_at DESC,id LIMIT $1", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	jobs := []Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}
