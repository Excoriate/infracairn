package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	version "github.com/hashicorp/go-version"
)

var providerSchemaDDL = []string{
	`CREATE TABLE IF NOT EXISTS provider_schemas (
		release_id TEXT NOT NULL REFERENCES releases(id), os TEXT NOT NULL, arch TEXT NOT NULL,
		engine TEXT NOT NULL, engine_version TEXT NOT NULL, archive_digest TEXT NOT NULL,
		schema_digest TEXT NOT NULL, source TEXT NOT NULL, format_version TEXT NOT NULL, symbols TEXT NOT NULL,
		projection TEXT NOT NULL, actor TEXT NOT NULL, observed_at BIGINT NOT NULL,
		PRIMARY KEY(release_id,os,arch,engine,engine_version)
	)`,
}

type ProviderSchemaScope struct {
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Engine        string `json:"engine"`
	EngineVersion string `json:"engine_version"`
}

func (s ProviderSchemaScope) Validate() bool {
	return part.MatchString(s.OS) && part.MatchString(s.Arch) &&
		ValidProviderSchemaEngine(s.Engine, s.EngineVersion)
}

var schemaEngineVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$`)

func ValidProviderSchemaEngine(engine, value string) bool {
	if (engine != "terraform" && engine != "opentofu") || len(value) > 80 || !schemaEngineVersion.MatchString(value) {
		return false
	}
	_, err := version.NewSemver(value)
	return err == nil
}

type ProviderSchemaSummary struct {
	ProviderSchemaScope
	ReleaseID     string    `json:"release_id"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	SchemaSHA256  string    `json:"schema_sha256"`
	Source        string    `json:"source"`
	FormatVersion string    `json:"format_version"`
	Actor         string    `json:"actor"`
	ObservedAt    time.Time `json:"observed_at"`
	Symbols       string    `json:"-"`
}

func (d *DB) PutProviderSchema(ctx context.Context, s ProviderSchemaSummary, projection json.RawMessage, actor string) (bool, error) {
	if !s.ProviderSchemaScope.Validate() || !hexDigest.MatchString(s.ReleaseID) || !hexDigest.MatchString(s.ArchiveSHA256) ||
		!hexDigest.MatchString(s.SchemaSHA256) || len(s.Source) == 0 || len(s.Source) > 400 ||
		len(s.FormatVersion) == 0 || len(s.FormatVersion) > 32 || len(s.Symbols) > 64<<10 || len(projection) > 40<<20 ||
		!json.Valid(projection) || ValidateActor(actor) != nil {
		return false, ErrState
	}
	created := false
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		release, err := readRelease(ctx, tx, s.ReleaseID)
		if err != nil {
			return err
		}
		pkg, ok := release.Manifest.Platform(s.OS, s.Arch)
		if release.Access == Revoked || !ok || pkg.SHA256 != s.ArchiveSHA256 {
			return ErrState
		}
		q := s.ProviderSchemaScope
		var existing string
		err = tx.QueryRowContext(ctx, `SELECT schema_digest FROM provider_schemas
			WHERE release_id=$1 AND os=$2 AND arch=$3 AND engine=$4 AND engine_version=$5`,
			s.ReleaseID, q.OS, q.Arch, q.Engine, q.EngineVersion).Scan(&existing)
		if err == nil {
			if existing != s.SchemaSHA256 {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM provider_schemas WHERE release_id=$1", s.ReleaseID).Scan(&count); err != nil {
			return err
		}
		if count >= 64 {
			return ErrState
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO provider_schemas
			(release_id,os,arch,engine,engine_version,archive_digest,schema_digest,source,format_version,symbols,projection,actor,observed_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			s.ReleaseID, s.OS, s.Arch, s.Engine, s.EngineVersion, s.ArchiveSHA256, s.SchemaSHA256,
			s.Source, s.FormatVersion, s.Symbols, string(projection), actor, d.now().UnixMilli())
		if err != nil {
			return err
		}
		if release.Access == Active {
			if err := putSearchRelease(ctx, tx, release); err != nil {
				return err
			}
		}
		created = true
		return d.event(ctx, tx, release.Manifest.Namespace, s.ReleaseID, actor, "provider.schema_recorded", s.SchemaSHA256)
	})
	return created && err == nil, err
}

func (d *DB) ProviderSchemas(ctx context.Context, id string) ([]ProviderSchemaSummary, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT os,arch,engine,engine_version,archive_digest,schema_digest,
		source,format_version,actor,observed_at FROM provider_schemas WHERE release_id=$1
		ORDER BY os,arch,engine,engine_version`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	summaries := []ProviderSchemaSummary{}
	for rows.Next() {
		entry := ProviderSchemaSummary{ReleaseID: id}
		var observed int64
		if err := rows.Scan(&entry.OS, &entry.Arch, &entry.Engine, &entry.EngineVersion, &entry.ArchiveSHA256, &entry.SchemaSHA256,
			&entry.Source, &entry.FormatVersion, &entry.Actor, &observed); err != nil {
			return nil, err
		}
		entry.ObservedAt = time.UnixMilli(observed).UTC()
		summaries = append(summaries, entry)
	}
	return summaries, rows.Err()
}

func (d *DB) ProviderSchema(ctx context.Context, id string, scope ProviderSchemaScope) (json.RawMessage, error) {
	var data string
	err := d.sql.QueryRowContext(ctx, `SELECT projection FROM provider_schemas
		WHERE release_id=$1 AND os=$2 AND arch=$3 AND engine=$4 AND engine_version=$5`,
		id, scope.OS, scope.Arch, scope.Engine, scope.EngineVersion).Scan(&data)
	return json.RawMessage(data), mapNotFound(err)
}
