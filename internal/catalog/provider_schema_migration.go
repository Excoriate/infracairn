package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

const providerSymbolLimit = 64 << 10

// CompactProviderSymbols sorts and deduplicates symbol names without retaining
// partial names at the projection limit. The caller owns the names slice.
func CompactProviderSymbols(names []string) string {
	slices.Sort(names)
	var symbols strings.Builder
	for _, name := range slices.Compact(names) {
		if name == "" || strings.ContainsRune(name, 0) || strings.ContainsFunc(name, unicode.IsSpace) {
			continue
		}
		separator := 0
		if symbols.Len() != 0 {
			separator = 1
		}
		if symbols.Len()+separator+len(name) > providerSymbolLimit {
			break
		}
		if separator != 0 {
			symbols.WriteByte(' ')
		}
		symbols.WriteString(name)
	}
	return symbols.String()
}

func initializeProviderSymbols(ctx context.Context, tx *sql.Tx, sqlite bool) error {
	probe := `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
		WHERE attrelid=to_regclass('provider_schemas') AND attname='symbols' AND attnum>0 AND NOT attisdropped)`
	if sqlite {
		probe = `SELECT EXISTS(SELECT 1 FROM pragma_table_info('provider_schemas') WHERE name='symbols')`
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, probe).Scan(&exists); err != nil {
		return fmt.Errorf("inspect provider schema symbol column: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE provider_schemas ADD COLUMN symbols TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("add provider schema symbol column: %w", err)
	}
	return backfillProviderSymbols(ctx, tx)
}

type providerSchemaKey struct {
	releaseID string
	scope     ProviderSchemaScope
}

func (k providerSchemaKey) args() []any {
	return []any{k.releaseID, k.scope.OS, k.scope.Arch, k.scope.Engine, k.scope.EngineVersion}
}

func backfillProviderSymbols(ctx context.Context, tx *sql.Tx) error {
	var after providerSchemaKey
	for {
		batch, err := providerSchemaKeys(ctx, tx, after)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		for _, k := range batch {
			if err := backfillProviderSchema(ctx, tx, k); err != nil {
				return fmt.Errorf("backfill provider symbols for %s: %w", k.releaseID, err)
			}
		}
		after = batch[len(batch)-1]
	}
}

const providerSchemaKeyFilter = `(release_id,os,arch,engine,engine_version)`

func providerSchemaKeys(ctx context.Context, tx *sql.Tx, after providerSchemaKey) ([]providerSchemaKey, error) {
	rows, err := tx.QueryContext(ctx, `SELECT release_id,os,arch,engine,engine_version FROM provider_schemas
		WHERE `+providerSchemaKeyFilter+`>($1,$2,$3,$4,$5)
		ORDER BY release_id,os,arch,engine,engine_version LIMIT 64`, after.args()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	batch := make([]providerSchemaKey, 0, 64)
	for rows.Next() {
		var k providerSchemaKey
		if err := rows.Scan(&k.releaseID, &k.scope.OS, &k.scope.Arch, &k.scope.Engine, &k.scope.EngineVersion); err != nil {
			return nil, err
		}
		batch = append(batch, k)
	}
	return batch, rows.Err()
}

func backfillProviderSchema(ctx context.Context, tx *sql.Tx, key providerSchemaKey) error {
	const matching = ` WHERE ` + providerSchemaKeyFilter + `=($1,$2,$3,$4,$5)`
	var projection []byte
	if err := tx.QueryRowContext(ctx, `SELECT projection FROM provider_schemas`+matching, key.args()...).Scan(&projection); err != nil {
		return err
	}
	var sections struct {
		Resources          map[string]struct{} `json:"resource_schemas"`
		DataSources        map[string]struct{} `json:"data_source_schemas"`
		EphemeralResources map[string]struct{} `json:"ephemeral_resource_schemas"`
	}
	if err := json.Unmarshal(projection, &sections); err != nil {
		return fmt.Errorf("read stored provider projection: %w", err)
	}
	var names []string
	for _, section := range []map[string]struct{}{sections.Resources, sections.DataSources, sections.EphemeralResources} {
		for name := range section {
			names = append(names, name)
		}
	}
	symbols := CompactProviderSymbols(names)
	if symbols == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE provider_schemas SET symbols=$6`+matching, append(key.args(), symbols)...)
	return err
}
