package catalog

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type DB struct {
	sql              *sql.DB
	now              func() time.Time
	positionFunction string
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS namespaces (
		name TEXT PRIMARY KEY, public BOOLEAN NOT NULL, profiles TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS releases (
		id TEXT PRIMARY KEY, coordinate TEXT NOT NULL, version TEXT NOT NULL,
		namespace TEXT NOT NULL REFERENCES namespaces(name), digest TEXT NOT NULL,
		manifest TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('candidate','active','revoked')),
		created_at BIGINT NOT NULL, published_at BIGINT NOT NULL,
		deprecation TEXT NOT NULL, revocation TEXT NOT NULL, publisher TEXT NOT NULL,
		UNIQUE(coordinate, version)
	)`,
	`CREATE INDEX IF NOT EXISTS releases_coordinate ON releases(coordinate, state)`,
	`CREATE INDEX IF NOT EXISTS releases_namespace ON releases(namespace, state)`,
	`CREATE TABLE IF NOT EXISTS evidence (
		release_id TEXT NOT NULL REFERENCES releases(id), actor TEXT NOT NULL,
		run_id TEXT NOT NULL, profile TEXT NOT NULL,
		observed_at BIGINT NOT NULL, body TEXT NOT NULL,
		PRIMARY KEY(release_id, actor, run_id, profile)
	)`,
	`CREATE INDEX IF NOT EXISTS evidence_by_profile ON evidence(release_id, profile, observed_at DESC)`,
	`CREATE TABLE IF NOT EXISTS audit (
		id TEXT PRIMARY KEY, namespace TEXT NOT NULL,
		release_id TEXT NOT NULL, actor TEXT NOT NULL,
		action TEXT NOT NULL, reason TEXT NOT NULL, occurred_at BIGINT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS audit_namespace ON audit(namespace, occurred_at DESC)`,
}

func Open(ctx context.Context, driver, location string) (*DB, error) {
	if location == "" {
		return nil, errors.New("database location is required")
	}
	switch driver {
	case "sqlite":
	case "postgres":
		driver = "pgx"
	default:
		return nil, errors.New("database driver must be sqlite or postgres")
	}
	conn, err := sql.Open(driver, location)
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		conn.SetMaxOpenConns(1)
		conn.SetMaxIdleConns(1)
		for _, pragma := range []string{"PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000", "PRAGMA journal_mode=WAL"} {
			if _, err := conn.ExecContext(ctx, pragma); err != nil {
				conn.Close()
				return nil, fmt.Errorf("initialize sqlite: %w", err)
			}
		}
	} else {
		conn.SetMaxOpenConns(12)
	}
	positionFunction := "strpos"
	if driver == "sqlite" {
		positionFunction = "instr"
	}
	d := &DB{sql: conn, now: func() time.Time { return time.Now().UTC() }, positionFunction: positionFunction}
	if err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if driver == "pgx" {
			if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(1825694, 1)"); err != nil {
				return err
			}
		}
		for _, group := range [][]string{schema, recoverySchema, migrationSchema, providerSchemaDDL, searchSchema, attestationDDL, adoptionDDL} {
			for _, statement := range group {
				if _, err := tx.ExecContext(ctx, statement); err != nil {
					return err
				}
			}
		}
		if err := initializeProviderSymbols(ctx, tx, driver == "sqlite"); err != nil {
			return err
		}
		return initializeSearch(ctx, tx, driver == "sqlite")
	}); err != nil {
		conn.Close()
		return nil, fmt.Errorf("initialize catalog schema: %w", err)
	}
	return d, nil
}

func (d *DB) Close() error                    { return d.sql.Close() }
func (d *DB) Ready(ctx context.Context) error { return d.sql.PingContext(ctx) }

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type scanner interface {
	Scan(...any) error
}

func (d *DB) withTransaction(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func ValidateActor(actor string) error {
	if strings.TrimSpace(actor) == "" || len(actor) > 256 || strings.ContainsAny(actor, "\r\n") {
		return errors.New("invalid actor")
	}
	return nil
}

func (d *DB) ConfigureNamespace(ctx context.Context, n Namespace, actor string) error {
	return d.configureNamespace(ctx, n, actor, true)
}

func (d *DB) ConfigureExistingNamespacePolicy(ctx context.Context, n Namespace, actor string) error {
	return d.configureNamespace(ctx, n, actor, false)
}

func (d *DB) configureNamespace(ctx context.Context, n Namespace, actor string, manageVisibility bool) error {
	if err := n.Validate(); err != nil {
		return err
	}
	if err := ValidateActor(actor); err != nil {
		return err
	}
	profiles, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		if !manageVisibility {
			previous, err := readNamespace(ctx, tx, n.Name)
			if err != nil {
				return err
			}
			if previous.Public != n.Public {
				return ErrState
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO namespaces(name, public, profiles) VALUES($1,$2,$3)
			ON CONFLICT(name) DO UPDATE SET public=excluded.public, profiles=excluded.profiles`, n.Name, n.Public, string(profiles))
		if err != nil {
			return err
		}
		return d.event(ctx, tx, n.Name, "", actor, "namespace.configured", "")
	})
}

func (d *DB) GetNamespace(ctx context.Context, name string) (Namespace, error) {
	return readNamespace(ctx, d.sql, name)
}

func readNamespace(ctx context.Context, q queryer, name string) (Namespace, error) {
	n := Namespace{Name: name}
	var profiles string
	if err := q.QueryRowContext(ctx, "SELECT n.public,n.profiles FROM namespaces n"+recoveryNamespaceJoin+" WHERE n.name=$1", name).
		Scan(&n.Public, &profiles); err != nil {
		return Namespace{}, mapNotFound(err)
	}
	if strings.HasPrefix(profiles, "[") || profiles == "null" {
		if err := json.Unmarshal([]byte(profiles), &n.RequiredProfiles); err != nil {
			return Namespace{}, err
		}
		return n, nil
	}
	var saved Namespace
	if err := json.Unmarshal([]byte(profiles), &saved); err != nil {
		return Namespace{}, err
	}
	n.RequiredProfiles, n.EvidencePolicies = saved.RequiredProfiles, saved.EvidencePolicies
	return n, nil
}

func (d *DB) Stage(ctx context.Context, manifest Manifest, actor string) (Release, bool, error) {
	if err := manifest.Validate(); err != nil {
		return Release{}, false, err
	}
	if err := ValidateActor(actor); err != nil {
		return Release{}, false, err
	}
	manifest = manifest.Normalize()
	body, err := json.Marshal(manifest)
	if err != nil {
		return Release{}, false, err
	}
	id, digest := manifest.ID(), Digest(body)
	var release Release
	var created bool

	err = d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		if _, err := readNamespace(ctx, tx, manifest.Namespace); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO releases
			(id, coordinate, version, namespace, digest, manifest, state, created_at, published_at, deprecation, revocation, publisher)
			VALUES($1,$2,$3,$4,$5,$6,'candidate',$7,0,'','',$8) ON CONFLICT(coordinate,version) DO NOTHING`,
			id, manifest.Address.Key(), manifest.Version, manifest.Namespace, digest, string(body), d.now().UnixMilli(), actor)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		release, err = readRelease(ctx, tx, id)
		if err != nil {
			return err
		}
		if release.Digest != digest {
			return ErrConflict
		}
		created = affected == 1
		if !created {
			return nil
		}
		return d.event(ctx, tx, manifest.Namespace, id, actor, "release.staged", "")
	})
	return release, created, err
}

const releaseColumns = `r.id,r.digest,r.manifest,r.state,r.created_at,r.published_at,r.deprecation,r.revocation,r.publisher,n.public`
const releaseJoin = ` FROM releases r JOIN namespaces n ON n.name=r.namespace` + recoveryReleaseJoin

func scanRelease(s scanner) (Release, error) {
	var r Release
	var manifest string
	var created, published int64
	if err := s.Scan(&r.ID, &r.Digest, &manifest, &r.Access, &created, &published, &r.Annotation, &r.Revocation, &r.Publisher, &r.NamespaceOpen); err != nil {
		return Release{}, mapNotFound(err)
	}
	if err := json.Unmarshal([]byte(manifest), &r.Manifest); err != nil {
		return Release{}, err
	}
	r.CreatedAt = time.UnixMilli(created).UTC()
	if published != 0 {
		r.PublishedAt = time.UnixMilli(published).UTC()
	}
	return r, nil
}

func readRelease(ctx context.Context, q queryer, id string) (Release, error) {
	return scanRelease(q.QueryRowContext(ctx, "SELECT "+releaseColumns+releaseJoin+" WHERE r.id=$1", id))
}

func (d *DB) Get(ctx context.Context, id string) (Release, error) {
	return readRelease(ctx, d.sql, id)
}

func (d *DB) AtVersion(ctx context.Context, p Address, releaseVersion string) (Release, error) {
	return scanRelease(d.sql.QueryRowContext(ctx, "SELECT "+releaseColumns+releaseJoin+
		" WHERE r.coordinate=$1 AND r.version=$2", p.Key(), releaseVersion))
}

func (d *DB) Versions(ctx context.Context, p Address, candidateID string) ([]Release, error) {
	rows, err := d.sql.QueryContext(ctx, "SELECT "+releaseColumns+releaseJoin+
		" WHERE r.coordinate=$1 AND (r.state='active' OR (r.state='candidate' AND r.id=$2))",
		p.Key(), candidateID)
	if err != nil {
		return nil, err
	}
	return scanReleases(rows)
}

// Browse returns one matching release per authorized address before applying
// the result limit. A nil namespace list grants anonymous public reads.
func (d *DB) Browse(ctx context.Context, namespaces []string, all bool, search string, limit int) ([]PackageMatch, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var b strings.Builder
	collation := "BINARY"
	term := searchText(search)
	projection := "release_search r"
	phrase := ""
	if d.positionFunction == "strpos" {
		collation = `"C"`
	} else if phrase = sqliteSearchPhrase(term); phrase != "" {
		projection += " INDEXED BY release_search_match"
	}
	// The space sorts before any character in version_order so a short
	// prerelease identifier stays below a longer one with the same prefix.
	// Aggregate version keys first so broad terms only materialize one card
	// per coordinate. The fixed digest suffix picks a deterministic tie.
	fmt.Fprintf(&b, `WITH matches AS (
		SELECT r.coordinate,MAX((r.version_order || ' ' || r.id) COLLATE %s) AS winner
		FROM %s JOIN namespaces n ON n.name=r.namespace`+recoveryReleaseJoin+`
		WHERE EXISTS (SELECT 1 FROM releases active WHERE active.id=r.id AND active.state='active')`,
		collation, projection)
	args := []any{term, limit}
	if phrase != "" {
		args = append(args, phrase)
		b.WriteString(` AND r.id IN (
			SELECT m.id FROM release_search_terms
			JOIN release_search_term_id m ON m.index_id=release_search_terms.rowid
			WHERE release_search_terms MATCH $3)`)
	} else {
		fmt.Fprintf(&b, " AND ($1='' OR %s(r.document,$1)>0)", d.positionFunction)
	}
	if !all {
		b.WriteString(" AND (n.public=TRUE")
		for _, namespace := range namespaces {
			args = append(args, namespace)
			fmt.Fprintf(&b, " OR n.name=$%d", len(args))
		}
		b.WriteString(")")
	}
	fmt.Fprintf(&b, ` GROUP BY r.coordinate
	) SELECT r.id,r.kind,r.origin,r.namespace,r.name,r.system,r.version,r.title,r.summary,n.public
		FROM matches m JOIN release_search r ON r.id=substr(m.winner,length(m.winner)-63)
		JOIN namespaces n ON n.name=r.namespace
		ORDER BY CASE WHEN r.address_search=$1 THEN 0 WHEN r.name_search=$1 THEN 1
			WHEN %s(r.name_search,$1)=1 THEN 2 ELSE 3 END,
			r.published_at DESC,r.coordinate,r.id LIMIT $2`, d.positionFunction)
	rows, err := d.sql.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	matches := []PackageMatch{}
	for rows.Next() {
		var m PackageMatch
		if err := rows.Scan(&m.ID, &m.Address.Kind, &m.Address.Origin, &m.Address.Namespace, &m.Address.Name,
			&m.Address.System, &m.Version, &m.Title, &m.Summary, &m.Public); err != nil {
			return nil, err
		}
		matches = append(matches, m)
	}
	return matches, rows.Err()
}

func scanReleases(rows *sql.Rows) ([]Release, error) {
	defer rows.Close()
	result := []Release{}
	for rows.Next() {
		release, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, release)
	}
	return result, rows.Err()
}

func mapNotFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (d *DB) event(ctx context.Context, tx *sql.Tx, ns, id, actor, action, reason string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit(id,namespace,release_id,actor,action,reason,occurred_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, rand.Text(), ns, id, actor, action, reason, d.now().UnixMilli())
	return err
}

func (d *DB) Audit(ctx context.Context, namespace string, limit int) ([]Event, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	rows, err := d.sql.QueryContext(ctx, `SELECT id,namespace,release_id,actor,action,reason,occurred_at
		FROM audit WHERE namespace=$1 ORDER BY occurred_at DESC,id LIMIT $2`, namespace, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []Event{}
	for rows.Next() {
		var event Event
		var when int64
		if err := rows.Scan(&event.ID, &event.Namespace, &event.ReleaseID, &event.Actor, &event.Action, &event.Reason, &when); err != nil {
			return nil, err
		}
		event.Time = time.UnixMilli(when).UTC()
		events = append(events, event)
	}
	return events, rows.Err()
}

// History is the management view. Authentication and namespace authorization
// must be applied by its caller before exposing any returned release.
func (d *DB) History(ctx context.Context, address Address) ([]Release, error) {
	rows, err := d.sql.QueryContext(ctx, "SELECT "+releaseColumns+releaseJoin+
		" WHERE r.coordinate=$1 ORDER BY r.created_at DESC,r.id LIMIT 200", address.Key())
	if err != nil {
		return nil, err
	}
	return scanReleases(rows)
}
