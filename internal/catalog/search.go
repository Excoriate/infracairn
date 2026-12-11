package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Excoriate/infracairn/internal/contracts"
)

var searchSchema = []string{
	`CREATE TABLE IF NOT EXISTS release_search (
		id TEXT PRIMARY KEY REFERENCES releases(id) ON DELETE CASCADE,
		coordinate TEXT NOT NULL, kind TEXT NOT NULL, origin TEXT NOT NULL, namespace TEXT NOT NULL,
		name TEXT NOT NULL, system TEXT NOT NULL, version TEXT NOT NULL, version_order TEXT NOT NULL,
		title TEXT NOT NULL, summary TEXT NOT NULL, address_search TEXT NOT NULL, name_search TEXT NOT NULL,
		document TEXT NOT NULL, published_at BIGINT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS releases_search_visibility ON releases(id,state)`,
}

// The stable integer keys keep FTS row identities valid across SQLite VACUUM.
// The index stores normalized trigrams. Search applies the current catalog
// visibility to the matching release IDs.
var sqliteSearchSchema = []string{
	`CREATE INDEX IF NOT EXISTS release_search_match ON release_search(id,coordinate,namespace,version_order)`,
	`CREATE TABLE IF NOT EXISTS release_search_term_id (
		index_id INTEGER PRIMARY KEY,
		id TEXT NOT NULL UNIQUE REFERENCES release_search(id) ON DELETE CASCADE
	)`,
	`CREATE VIRTUAL TABLE IF NOT EXISTS release_search_terms USING fts5(
		document, content='', contentless_delete=1, tokenize='trigram case_sensitive 1'
	)`,
	`CREATE TRIGGER IF NOT EXISTS release_search_term_insert AFTER INSERT ON release_search BEGIN
		INSERT INTO release_search_term_id(id) VALUES(new.id);
		INSERT INTO release_search_terms(rowid,document)
			SELECT index_id,new.document FROM release_search_term_id WHERE id=new.id;
	END`,
	`CREATE TRIGGER IF NOT EXISTS release_search_term_delete BEFORE DELETE ON release_search BEGIN
		DELETE FROM release_search_terms WHERE rowid=(SELECT index_id FROM release_search_term_id WHERE id=old.id);
	END`,
	`CREATE TRIGGER IF NOT EXISTS release_search_term_update AFTER UPDATE OF document ON release_search BEGIN
		UPDATE release_search_terms SET document=new.document
			WHERE rowid=(SELECT index_id FROM release_search_term_id WHERE id=new.id);
	END`,
}

func initializeSearch(ctx context.Context, tx *sql.Tx, sqlite bool) error {
	if sqlite {
		var existing bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master
			WHERE type='table' AND name='release_search_terms')`).Scan(&existing); err != nil {
			return err
		}
		for _, ddl := range sqliteSearchSchema {
			if _, err := tx.ExecContext(ctx, ddl); err != nil {
				return err
			}
		}
		if !existing {
			if _, err := tx.ExecContext(ctx, `INSERT INTO release_search_term_id(id)
				SELECT id FROM release_search ORDER BY id`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO release_search_terms(rowid,document)
				SELECT m.index_id,r.document FROM release_search r JOIN release_search_term_id m USING(id)`); err != nil {
				return err
			}
		}
	}
	if err := backfillSearch(ctx, tx); err != nil {
		return err
	}
	return refreshProviderSearch(ctx, tx)
}

// FTS5 needs at least three Unicode characters. Quoting the entire normalized
// term makes its punctuation literal instead of interpreting FTS operators.
func sqliteSearchPhrase(text string) string {
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) || utf8.RuneCountInString(text) < 3 {
		return ""
	}
	return `"` + strings.ReplaceAll(text, `"`, `""`) + `"`
}

// PackageMatch holds only the fields needed to render a catalog card.
type PackageMatch struct {
	ID      string
	Address Address
	Version string
	Title   string
	Summary string
	Public  bool
}

func searchText(text string) string {
	return strings.Join(strings.Fields(strings.ToLower(text)), " ")
}

func displayAddress(a Address) string {
	switch a.Kind {
	case Module:
		return strings.Join([]string{a.Namespace, a.Name, a.System}, "/")
	case Mirror:
		return strings.Join([]string{a.Origin, a.Namespace, a.Name}, "/")
	default:
		return strings.Join([]string{a.Namespace, a.Name}, "/")
	}
}

const (
	searchDocumentLimit = 12 << 10
	searchReadmeLimit   = 2 << 10
	searchSymbolsLimit  = 64 << 10
)

func trimUTF8(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	end := limit
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end]
}

func searchDocument(m Manifest) string {
	var doc strings.Builder
	seen := map[string]bool{}
	add := func(values ...string) {
		for _, raw := range values {
			space := searchDocumentLimit - doc.Len()
			if space <= 1 {
				break
			}
			value := searchText(trimUTF8(raw, space-1))
			value = trimUTF8(value, space-1)
			if value == "" || seen[value] {
				continue
			}
			seen[value] = true
			doc.WriteString(value)
			doc.WriteByte('\n')
		}
	}
	add(m.Address.Key(), displayAddress(m.Address), m.Title, m.Summary, m.Version, m.Repository, m.Commit, m.ModuleSubdir)
	if len(m.Contract) != 0 {
		var contract contracts.Contract
		if json.Unmarshal(m.Contract, &contract) == nil {
			for _, input := range contract.Inputs {
				add(input.Name, input.Description, input.Type.Kind)
			}
			for _, output := range contract.Outputs {
				add(output.Name, output.Description)
				if output.Type != nil {
					add(output.Type.Kind)
				}
			}
			for _, provider := range contract.Providers {
				add(provider.Name, provider.Address, provider.TerraformAddress, provider.OpenTofuAddress)
			}
			for _, resource := range contract.Resources {
				add(resource.Address, resource.Type, resource.Name)
			}
			for _, call := range contract.ModuleCalls {
				add(call.Name)
			}
		}
	}
	for _, platform := range m.Platforms {
		add(platform.OS, platform.Arch, platform.OS+"_"+platform.Arch)
	}
	add(trimUTF8(m.Readme, searchReadmeLimit))
	return doc.String()
}

// semverOrder encodes SemVer precedence for bytewise SQL collation. Numeric
// components order by length first, and a release sorts after its prereleases.
func semverOrder(v string) string {
	var key strings.Builder
	core, prerelease, hasPrerelease := strings.Cut(v, "-")
	for component := range strings.SplitSeq(core, ".") {
		fmt.Fprintf(&key, "%02d%s", len(component), component)
	}
	if !hasPrerelease {
		key.WriteByte('1')
		return key.String()
	}
	key.WriteByte('0')
	for component := range strings.SplitSeq(prerelease, ".") {
		if strings.IndexFunc(component, func(r rune) bool { return r < '0' || r > '9' }) == -1 {
			fmt.Fprintf(&key, "0%02d%s", len(component), component)
		} else {
			key.WriteByte('1')
			key.WriteString(component)
		}
		key.WriteByte('!')
	}
	return key.String()
}

func putSearchRelease(ctx context.Context, tx *sql.Tx, release Release) error {
	if release.Access != Active {
		_, err := tx.ExecContext(ctx, `DELETE FROM release_search WHERE id=$1`, release.ID)
		return err
	}
	m := release.Manifest
	document := searchDocument(m)
	if m.Kind == Provider || m.Kind == Mirror {
		symbols, err := providerSearchSymbols(ctx, tx, release.ID)
		if err != nil {
			return err
		}
		document += symbols
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO release_search
		(id,coordinate,kind,origin,namespace,name,system,version,version_order,title,summary,address_search,name_search,document,published_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT(id)
		DO UPDATE SET document=excluded.document WHERE release_search.document<>excluded.document`,
		release.ID, m.Address.Key(), m.Kind, m.Origin, m.Namespace, m.Name, m.System, m.Version,
		semverOrder(m.Version), m.Title, m.Summary, searchText(displayAddress(m.Address)),
		searchText(m.Name), document, release.PublishedAt.UnixMilli())
	return err
}

func providerSearchSymbols(ctx context.Context, tx *sql.Tx, releaseID string) (string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(symbols,'') FROM provider_schemas
		WHERE release_id=$1 AND symbols<>'' ORDER BY os,arch,engine,engine_version LIMIT 64`, releaseID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var document strings.Builder
	seen := map[string]bool{}
	for rows.Next() {
		var observed string
		if err := rows.Scan(&observed); err != nil {
			return "", err
		}
		for _, raw := range strings.Fields(observed) {
			symbol := strings.ToLower(raw)
			if seen[symbol] {
				continue
			}
			if document.Len()+len(symbol)+1 > searchSymbolsLimit {
				return document.String(), nil
			}
			seen[symbol] = true
			document.WriteString(symbol)
			document.WriteByte('\n')
		}
	}
	return document.String(), rows.Err()
}

func backfillSearch(ctx context.Context, tx *sql.Tx) error {
	return syncSearchBatch(ctx, tx, `SELECT r.id,r.manifest,r.published_at FROM releases r
		LEFT JOIN release_search s ON s.id=r.id WHERE r.id>$1 AND r.state='active' AND s.id IS NULL
		ORDER BY r.id LIMIT 64`)
}

func refreshProviderSearch(ctx context.Context, tx *sql.Tx) error {
	// A catalog may already have observations when first upgrading to symbol
	// indexing. A matching document avoids writing the card again.
	return syncSearchBatch(ctx, tx, `SELECT r.id,r.manifest,r.published_at FROM releases r
		WHERE r.id>$1 AND r.state='active' AND EXISTS (SELECT 1 FROM provider_schemas p
			WHERE p.release_id=r.id AND p.symbols<>'')
		ORDER BY r.id LIMIT 64`)
}

func syncSearchBatch(ctx context.Context, tx *sql.Tx, query string) error {
	after := ""
	for {
		rows, err := tx.QueryContext(ctx, query, after)
		if err != nil {
			return err
		}
		batch, err := readSearchBatch(rows)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		for _, r := range batch {
			if err := putSearchRelease(ctx, tx, r); err != nil {
				return err
			}
		}
		after = batch[len(batch)-1].ID
	}
}

func readSearchBatch(rows *sql.Rows) ([]Release, error) {
	defer rows.Close()
	batch := make([]Release, 0, 64)
	for rows.Next() {
		var raw string
		var published int64
		r := Release{Access: Active}
		if err := rows.Scan(&r.ID, &raw, &published); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &r.Manifest); err != nil {
			return nil, err
		}
		r.PublishedAt = time.UnixMilli(published).UTC()
		batch = append(batch, r)
	}
	return batch, rows.Err()
}
