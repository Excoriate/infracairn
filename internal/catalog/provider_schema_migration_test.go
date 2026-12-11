package catalog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProviderSymbolMigrationReopensCatalog(t *testing.T) {
	ctx := t.Context()
	driver, location := "sqlite", filepath.Join(t.TempDir(), "catalog.db")
	if dsn := os.Getenv("INFRACAIRN_TEST_PROVIDER_MIGRATION_POSTGRES"); dsn != "" {
		driver, location = "postgres", dsn
	}
	db, err := Open(ctx, driver, location)
	if err != nil {
		t.Fatal(err)
	}
	mustNamespace(t, db, Namespace{Name: "symbol-migration", Public: true})
	var releases []Release
	for index := range 2 {
		m := Manifest{
			Address: Address{Kind: Provider, Namespace: "symbol-migration", Name: fmt.Sprintf("legacy-%d", index)},
			Version: "1.0.0", Title: "Existing provider card",
			Platforms: []Platform{{OS: "linux", Arch: "amd64", Archive: migrationArtifact("legacy_linux_amd64.zip", "fixture")}},
			Protocols: []string{"5.0"},
			Key:       &SigningKey{ID: "test", Fingerprint: "test"},
			Checksums: artifactPointer(migrationArtifact("sums", "sums")),
			Signature: artifactPointer(migrationArtifact("signature", "signature")),
		}
		staged := mustStage(t, db, m)
		release, err := db.Promote(ctx, staged.ID, "approver", "Legacy fixture.")
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	if _, err := db.sql.ExecContext(ctx, `ALTER TABLE provider_schemas DROP COLUMN symbols`); err != nil {
		t.Fatal(err)
	}
	const observationsPerRelease = 33
	for index, release := range releases {
		for observation := range observationsPerRelease {
			projection := fmt.Sprintf(`{"resource_schemas":{"legacy_resource_%d_%d":{"block":{"description":"not_a_symbol"}},"duplicate":{}},
				"data_source_schemas":{"legacy_data":{},"duplicate":{}},
				"ephemeral_resource_schemas":{"legacy_ephemeral":{}},"unknown":{"excluded_section":{}}}`, index, observation)
			if _, err := db.sql.ExecContext(ctx, `INSERT INTO provider_schemas
				(release_id,os,arch,engine,engine_version,archive_digest,schema_digest,source,format_version,projection,actor,observed_at)
				VALUES($1,'linux','amd64','terraform',$2,$3,$4,'symbol-migration/fixture','1.0',$5,'legacy-attester',1)`,
				release.ID, fmt.Sprintf("1.0.%d", observation), release.Manifest.Platforms[0].Archive.SHA256,
				Digest([]byte(projection)), projection); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	verify := func(d *DB) {
		t.Helper()
		var count, filled int
		if err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*),SUM(CASE WHEN symbols<>'' THEN 1 ELSE 0 END)
			FROM provider_schemas`).Scan(&count, &filled); err != nil || count != 2*observationsPerRelease || filled != count {
			t.Fatalf("legacy rows=%d populated=%d: %v", count, filled, err)
		}
		for index, release := range releases {
			var compact, projection, digest string
			if err := d.sql.QueryRowContext(ctx, `SELECT symbols,projection,schema_digest FROM provider_schemas
				WHERE release_id=$1 AND engine_version='1.0.32'`, release.ID).Scan(&compact, &projection, &digest); err != nil {
				t.Fatal(err)
			}
			term := fmt.Sprintf("legacy_resource_%d_32", index)
			if compact != "duplicate legacy_data legacy_ephemeral "+term || digest != Digest([]byte(projection)) {
				t.Fatalf("legacy observation changed or symbols were inexact: %q, projection preserved=%t", compact, digest == Digest([]byte(projection)))
			}
			got, err := d.Browse(ctx, nil, false, term, 10)
			if err != nil || len(got) != 1 || got[0].ID != release.ID {
				t.Fatalf("migrated resource %q not reachable in actual search: %+v, %v", term, got, err)
			}
		}
		for _, incidental := range []string{"not_a_symbol", "excluded_section"} {
			if got, err := d.Browse(ctx, nil, false, incidental, 10); err != nil || len(got) != 0 {
				t.Fatalf("migration indexed the wrong schema section: %q, %+v, %v", incidental, got, err)
			}
		}
	}
	// A second startup must preserve the migrated observations and index.
	for range 2 {
		db, err := Open(ctx, driver, location)
		if err != nil {
			t.Fatal(err)
		}
		verify(db)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompactProviderSymbols(t *testing.T) {
	names := []string{"zeta", "with spaces", "alpha", "zeta", "null\x00name", "", "alpha_beta"}
	if got := CompactProviderSymbols(names); got != "alpha alpha_beta zeta" {
		t.Fatalf("compact provider symbols=%q", got)
	}
	longName := strings.Repeat("x", providerSymbolLimit-2)
	if got := CompactProviderSymbols([]string{longName, "zeta"}); got != longName {
		t.Fatal("provider symbol projection split a name at the size limit")
	}
}
