package catalog

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func publishSearchFixture(t *testing.T, db *DB, ns, name, version, title string) Release {
	t.Helper()
	m := testModule(ns, version, title)
	m.Name, m.Title = name, title
	m.Contract = json.RawMessage(`{"inputs":[{"name":"consumer_private_subnet","description":"CIDR address", "type":{"kind":"string"}}],"outputs":[{"name":"provisioned_route"}]}`)
	release := mustStage(t, db, m)
	promoted, err := db.Promote(t.Context(), release.ID, "approver", "")
	if err != nil {
		t.Fatal(err)
	}
	return promoted
}

func TestSearchRanksExactAndDeduplicatesWithinScope(t *testing.T) {
	db, _ := testCatalog(t)
	mustNamespace(t, db, Namespace{Name: "scope-a", Public: true})
	mustNamespace(t, db, Namespace{Name: "scope-b", Public: true})
	mustNamespace(t, db, Namespace{Name: "scope-private"})
	exact := publishSearchFixture(t, db, "scope-a", "network", "1.10.0", "Primary network")
	for _, v := range []string{"1.0.0", "1.2.0", "1.10.0-beta.11", "1.10.0-beta.2"} {
		publishSearchFixture(t, db, "scope-a", "network", v, "Historical network")
	}
	second := publishSearchFixture(t, db, "scope-b", "edge-network", "2.0.0", "Alternative for scope-a/network/aws")
	private := publishSearchFixture(t, db, "scope-private", "network", "9.0.0", "Private competing ranking")
	candidate := testModule("scope-a", "1.0.0", "Candidate title")
	candidate.Name = "candidate-network"
	mustStage(t, db, candidate)

	t.Run("canonical exact match wins over newer descriptive match", func(t *testing.T) {
		got, err := db.Browse(t.Context(), nil, false, "Scope-A/NETWORK/aws", 1)
		if err != nil || len(got) != 1 || got[0].ID != exact.ID {
			t.Fatalf("canonical exact ranking violated: %+v, %v", got, err)
		}
	})
	t.Run("multiple versions occupy one slot", func(t *testing.T) {
		got, err := db.Browse(t.Context(), nil, false, "network", 2)
		if err != nil || len(got) != 2 || got[0].ID != exact.ID || got[1].ID != second.ID {
			t.Fatalf("dedupe or SemVer preceded authorization incorrectly: %+v, %v", got, err)
		}
	})
	t.Run("contract and historical terms", func(t *testing.T) {
		for _, term := range []string{"consumer_private_subnet", "provisioned_route", "cidr address", "historical network"} {
			got, err := db.Browse(t.Context(), nil, false, term, 10)
			if err != nil || len(got) == 0 || !slices.ContainsFunc(got, func(m PackageMatch) bool { return m.Address.Namespace == "scope-a" }) {
				t.Fatalf("term %q did not find the matching package: %+v, %v", term, got, err)
			}
		}
	})
	t.Run("scope before limit and private permit", func(t *testing.T) {
		if got, err := db.Browse(t.Context(), nil, false, "scope-private/network/aws", 10); err != nil || len(got) != 0 {
			t.Fatalf("private package leaked: %+v, %v", got, err)
		}
		got, err := db.Browse(t.Context(), []string{"scope-private"}, false, "scope-private/network/aws", 1)
		if err != nil || len(got) != 1 || got[0].ID != private.ID || got[0].Public {
			t.Fatalf("authorized private package missing: %+v, %v", got, err)
		}
	})
	if _, err := db.Revoke(t.Context(), exact.ID, "approver", "Withdraw exact fixture."); err != nil {
		t.Fatal(err)
	}
	if got, err := db.Browse(t.Context(), nil, false, "Primary network", 10); err != nil || len(got) != 0 {
		t.Fatalf("revoked projection remained visible: %+v, %v", got, err)
	}
	if got, err := db.Browse(t.Context(), nil, false, candidate.Name, 10); err != nil || len(got) != 0 {
		t.Fatalf("candidate entered public search: %+v, %v", got, err)
	}
}

func TestSearchBackfillsAndHonorsCatalogState(t *testing.T) {
	file := filepath.Join(t.TempDir(), "catalog.db")
	db, err := Open(t.Context(), "sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	mustNamespace(t, db, Namespace{Name: "legacy", Public: true})
	const legacyRows = 130
	var release Release
	for patch := range legacyRows {
		release = publishSearchFixture(t, db, "legacy", "backfilled", fmt.Sprintf("1.0.%d", patch), "Legacy projected text")
	}
	for _, table := range []string{"release_search_terms", "release_search_term_id", "release_search"} {
		if _, err := db.sql.ExecContext(t.Context(), "DROP TABLE "+table); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(t.Context(), "sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	var projected int
	if err := restored.sql.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM release_search").Scan(&projected); err != nil || projected != legacyRows {
		t.Fatalf("multi-batch backfill projected %d rows, expected %d: %v", projected, legacyRows, err)
	}
	got, err := restored.Browse(t.Context(), nil, false, "legacy projected text", 10)
	if err != nil || len(got) != 1 || got[0].ID != release.ID {
		t.Fatalf("pre-projection catalog did not backfill: %+v, %v", got, err)
	}
	if _, err := restored.sql.ExecContext(t.Context(), "UPDATE releases SET state='revoked' WHERE namespace='legacy'"); err != nil {
		t.Fatal(err)
	}
	if got, err := restored.Browse(t.Context(), nil, false, "backfilled", 10); err != nil || len(got) != 0 {
		t.Fatalf("stale projection overrode catalog denial: %+v, %v", got, err)
	}
}

func TestSearchVersionPrecedence(t *testing.T) {
	ordered := []string{
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
		"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
		"1.0.9", "1.0.10", "1.9.9", "1.10.0", "2.0.0", "10.0.0",
	}
	reversed := slices.Clone(ordered)
	slices.Reverse(reversed)
	slices.SortFunc(reversed, func(a, b string) int { return strings.Compare(semverOrder(a), semverOrder(b)) })
	if !slices.Equal(reversed, ordered) {
		t.Fatalf("search version ordering differs from SemVer: %v", reversed)
	}
}

func TestSearchTracksVerifiedProviderAndMirrorSymbols(t *testing.T) {
	db, _ := testCatalog(t)
	mustNamespace(t, db, Namespace{Name: "symbol-search", Public: true})
	for _, kind := range []Kind{Provider, Mirror} {
		t.Run(string(kind), func(t *testing.T) {
			platform := Platform{OS: "linux", Arch: "amd64", Archive: migrationArtifact("package_linux_amd64.zip", "fixture")}
			m := Manifest{
				Address: Address{Kind: kind, Namespace: "symbol-search", Name: "fixture-" + string(kind)},
				Version: "1.0.0", Title: "Catalog card",
				Platforms: []Platform{platform}, Protocols: []string{"5.0"},
				Key:       &SigningKey{ID: "test", Fingerprint: "test"},
				Checksums: artifactPointer(migrationArtifact("sums", "sums")),
				Signature: artifactPointer(migrationArtifact("signature", "signature")),
			}
			if kind == Mirror {
				m.Origin = "registry.example.com"
			}
			candidate := mustStage(t, db, m)
			firstSymbol := string(kind) + "_first_schema_symbol"
			secondSymbol := string(kind) + "_second_schema_symbol"
			attach := func(engine, symbols string) {
				t.Helper()
				s := ProviderSchemaSummary{
					ProviderSchemaScope: ProviderSchemaScope{OS: "linux", Arch: "amd64", Engine: engine, EngineVersion: "1.0.0"},
					ReleaseID:           candidate.ID, ArchiveSHA256: platform.Archive.SHA256, SchemaSHA256: Digest([]byte(symbols)),
					Source: "example/fixture", FormatVersion: "1.0", Symbols: symbols,
				}
				ok, err := db.PutProviderSchema(t.Context(), s, json.RawMessage(`{}`), "attester")
				if err != nil || !ok {
					t.Fatalf("record schema observation: %v, %v", ok, err)
				}
			}
			expect := func(term string, visible bool) {
				t.Helper()
				got, err := db.Browse(t.Context(), nil, false, term, 10)
				if err != nil || visible && (len(got) != 1 || got[0].ID != candidate.ID || got[0].Title != m.Title) ||
					!visible && len(got) != 0 {
					t.Fatalf("symbol %q should be visible=%t, got %+v: %v", term, visible, got, err)
				}
			}
			attach("terraform", firstSymbol)
			expect(firstSymbol, false)
			if _, err := db.Promote(t.Context(), candidate.ID, "approver", "Verified symbol fixture."); err != nil {
				t.Fatal(err)
			}
			expect(firstSymbol, true)
			attach("opentofu", firstSymbol+" "+secondSymbol)
			expect(firstSymbol, true)
			expect(secondSymbol, true)
			if _, err := db.sql.ExecContext(t.Context(), "UPDATE release_search SET document=$1 WHERE id=$2", searchDocument(m), candidate.ID); err != nil {
				t.Fatal(err)
			}
			expect(secondSymbol, false)
			if err := db.withTransaction(t.Context(), func(tx *sql.Tx) error {
				return refreshProviderSearch(t.Context(), tx)
			}); err != nil {
				t.Fatal(err)
			}
			expect(secondSymbol, true)
			if _, err := db.Revoke(t.Context(), candidate.ID, "approver", "Withdraw symbol fixture."); err != nil {
				t.Fatal(err)
			}
			expect(firstSymbol, false)
			expect(secondSymbol, false)
		})
	}
}

func TestSQLiteSearchIndexRebuildAndLiteralQueries(t *testing.T) {
	file := filepath.Join(t.TempDir(), "catalog.db")
	db, err := Open(t.Context(), "sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	mustNamespace(t, db, Namespace{Name: "indexed", Public: true})
	release := publishSearchFixture(t, db, "indexed", "unicode-module", "1.0.0", `日本語 subnet "blue tier"`)
	for _, table := range []string{"release_search_terms", "release_search_term_id"} {
		if _, err := db.sql.ExecContext(t.Context(), "DROP TABLE "+table); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(t.Context(), "sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, term := range []string{`"blue tier"`, `subnet "blue tier"`, "日本語", "日本"} {
		got, err := db.Browse(t.Context(), nil, false, term, 10)
		if err != nil || len(got) != 1 || got[0].ID != release.ID {
			t.Fatalf("literal query %q lost the rebuilt posting: %+v, %v", term, got, err)
		}
	}
	if got, err := db.Browse(t.Context(), nil, false, `日本語 "blue tier"`, 10); err != nil || len(got) != 0 {
		t.Fatalf("indexed query matched nonadjacent literals: %+v, %v", got, err)
	}
	if _, err := db.sql.ExecContext(t.Context(), "VACUUM"); err != nil {
		t.Fatal(err)
	}
	got, err := db.Browse(t.Context(), nil, false, "日本語", 10)
	if err != nil || len(got) != 1 || got[0].ID != release.ID {
		t.Fatalf("vacuum changed the stable search identity: %+v, %v", got, err)
	}
	if _, err := db.Revoke(t.Context(), release.ID, "approver", "Withdraw indexed fixture."); err != nil {
		t.Fatal(err)
	}
	var postings int
	if err := db.sql.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM release_search_terms
		WHERE release_search_terms MATCH $1`, sqliteSearchPhrase("日本語")).Scan(&postings); err != nil || postings != 0 {
		t.Fatalf("revocation retained FTS postings: %d, %v", postings, err)
	}
}

func TestSearchDocumentBounds(t *testing.T) {
	m := testModule("bounded", "1.0.0", "Summary marker")
	m.Summary = strings.Repeat("é", 4000)
	m.Readme = strings.Repeat("é", 4000) + " after-cutoff"
	document := searchDocument(m)
	if len(document) > searchDocumentLimit || !utf8.ValidString(document) ||
		strings.Contains(document, "after-cutoff") {
		t.Fatal("search projection is invalid or holds unbounded README text")
	}
}
