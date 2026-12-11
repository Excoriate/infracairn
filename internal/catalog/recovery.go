package catalog

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

var (
	ErrRecoveryTrust   = errors.New("independent recovery trust does not authorize the catalog")
	ErrRecoveryLease   = errors.New("recovery policy lease is outside its validity window")
	ErrRecoverySealed  = errors.New("catalog is sealed by a recovery projection")
	ErrRecoveryReplace = errors.New("recovery cannot replace an ordinary initialized catalog")
	ErrRecoveryReplay  = errors.New("recovery projection conflicts with the persisted epoch, digest or denial")
	ErrRecoveryInput   = errors.New("invalid recovery projection")
)

var recoverySchema = []string{
	`CREATE TABLE IF NOT EXISTS recovery_control (
		id INTEGER PRIMARY KEY CHECK(id=1), sealed BOOLEAN NOT NULL,
		registry TEXT NOT NULL, scope TEXT NOT NULL, origin TEXT NOT NULL, epoch BIGINT NOT NULL,
		checkpoint TEXT NOT NULL, snapshot TEXT NOT NULL, cutoff TEXT NOT NULL, expiry TEXT NOT NULL,
		signer_key_id TEXT NOT NULL, signer_key_sha256 TEXT NOT NULL,
		install_set BOOLEAN NOT NULL
	)`,
	`INSERT INTO recovery_control(id,sealed,registry,scope,origin,epoch,checkpoint,snapshot,cutoff,expiry,
		signer_key_id,signer_key_sha256,install_set)
		VALUES(1,FALSE,'','','',0,'','','','','','',FALSE) ON CONFLICT(id) DO NOTHING`,
	`CREATE TABLE IF NOT EXISTS recovery_projection (
		release_id TEXT PRIMARY KEY REFERENCES releases(id)
	)`,
	`CREATE TABLE IF NOT EXISTS recovery_denial (release_id TEXT PRIMARY KEY)`,
	`CREATE TABLE IF NOT EXISTS recovery_namespace_projection (
		namespace TEXT PRIMARY KEY REFERENCES namespaces(name)
	)`,
	`CREATE TABLE IF NOT EXISTS recovery_evidence_projection (
		release_id TEXT NOT NULL, actor TEXT NOT NULL, run_id TEXT NOT NULL, profile TEXT NOT NULL,
		PRIMARY KEY(release_id,actor,run_id,profile),
		FOREIGN KEY(release_id,actor,run_id,profile) REFERENCES evidence(release_id,actor,run_id,profile)
	)`,
}

// recoveryReleaseJoin applies the same exact projection to every release read.
const recoveryReleaseJoin = ` JOIN recovery_control rc ON rc.id=1 AND
	(rc.sealed=FALSE OR EXISTS (SELECT 1 FROM recovery_projection rp WHERE rp.release_id=r.id))`

const recoveryNamespaceJoin = ` JOIN recovery_control rc ON rc.id=1 AND
	(rc.sealed=FALSE OR EXISTS (SELECT 1 FROM recovery_namespace_projection np WHERE np.namespace=n.name))`

const recoveryEvidenceJoin = ` JOIN recovery_control rc ON rc.id=1 AND
	(rc.sealed=FALSE OR EXISTS (SELECT 1 FROM recovery_evidence_projection ep WHERE
	  ep.release_id=e.release_id AND ep.actor=e.actor AND ep.run_id=e.run_id AND ep.profile=e.profile))`

// guardCatalogWrite must be the first SQL operation of an ordinary write
// transaction. Admission takes the same lock before deciding the catalog mode.
func guardCatalogWrite(ctx context.Context, tx *sql.Tx) error {
	if err := lockRecovery(ctx, tx); err != nil {
		return err
	}
	if err := guardMigrationWrite(ctx, tx); err != nil {
		return err
	}
	var sealed bool
	if err := tx.QueryRowContext(ctx, `SELECT sealed FROM recovery_control WHERE id=1`).Scan(&sealed); err != nil {
		return err
	}
	if sealed {
		return ErrRecoverySealed
	}
	return nil
}

func lockRecovery(ctx context.Context, tx *sql.Tx) error {
	result, err := tx.ExecContext(ctx, `UPDATE recovery_control SET sealed=sealed WHERE id=1`)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return fmt.Errorf("%w: control row is absent", ErrRecoveryInput)
	}
	return nil
}

// RecoveryTrust carries the independently configured checkpoint pin and
// monotonic external floor. MaxPolicyAge is the configured positive ceiling.
type RecoveryTrust struct {
	Registry         string
	Scope            string
	Origin           string
	CheckpointSHA256 string
	MinimumEpoch     uint64
	MaxPolicyAge     time.Duration
	KeySHA256        map[string]string
}

type RecoveryState struct {
	Sealed           bool      `json:"sealed"`
	Registry         string    `json:"registry"`
	Scope            string    `json:"scope"`
	Origin           string    `json:"origin"`
	Epoch            uint64    `json:"epoch"`
	CheckpointSHA256 string    `json:"checkpoint_sha256"`
	SnapshotSHA256   string    `json:"snapshot_sha256"`
	SignerKeyID      string    `json:"signer_key_id"`
	SignerKeySHA256  string    `json:"signer_key_sha256"`
	Cutoff           time.Time `json:"cutoff"`
	ExpiresAt        time.Time `json:"expires_at"`
	InstallSet       bool      `json:"install_set"`
}

type RecoveryEvidence struct {
	ReleaseID string
	Records   []Evidence
}

// RecoveryInput comes from a successfully verified signed bundle, with
// artifacts already staged in the destination blob store.
type RecoveryInput struct {
	State       RecoveryState
	Namespaces  []Namespace
	Releases    []Release
	Evidence    []RecoveryEvidence
	Revocations []string
}

func (d *DB) Recovery(ctx context.Context) (RecoveryState, error) {
	return readRecovery(ctx, d.sql)
}

func readRecovery(ctx context.Context, q queryer) (RecoveryState, error) {
	var state RecoveryState
	var cutoff, expiry string
	err := q.QueryRowContext(ctx, `SELECT sealed,registry,scope,origin,epoch,checkpoint,snapshot,cutoff,expiry,signer_key_id,
		signer_key_sha256,install_set
		FROM recovery_control WHERE id=1`).Scan(&state.Sealed, &state.Registry, &state.Scope, &state.Origin, &state.Epoch,
		&state.CheckpointSHA256, &state.SnapshotSHA256, &cutoff, &expiry, &state.SignerKeyID, &state.SignerKeySHA256,
		&state.InstallSet)
	if err != nil {
		return RecoveryState{}, err
	}
	if state.Sealed {
		if state.Cutoff, err = time.Parse(time.RFC3339Nano, cutoff); err != nil {
			return RecoveryState{}, fmt.Errorf("%w: invalid persisted cutoff", ErrRecoveryInput)
		}
		if state.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiry); err != nil {
			return RecoveryState{}, fmt.Errorf("%w: invalid persisted expiry", ErrRecoveryInput)
		}
	}
	return state, nil
}

// CheckRecovery validates the current mode, lineage and live policy lease.
// For native downloads, check again at redemption using the configured origin.
func (d *DB) CheckRecovery(ctx context.Context, origin string, trust *RecoveryTrust) (RecoveryState, error) {
	state, err := readRecovery(ctx, d.sql)
	if err != nil {
		return RecoveryState{}, err
	}
	if !state.Sealed && trust == nil {
		return state, nil
	}
	if trust == nil || !state.Sealed || origin != state.Origin {
		return state, ErrRecoveryTrust
	}
	return state, checkRecoveryState(state, *trust, d.now())
}

func checkRecoveryState(state RecoveryState, trust RecoveryTrust, now time.Time) error {
	switch {
	case !state.Sealed, state.Registry == "", state.Scope == "", state.Origin == "",
		!hexDigest.MatchString(trust.CheckpointSHA256), !hexDigest.MatchString(state.SnapshotSHA256),
		state.SignerKeyID == "", !hexDigest.MatchString(state.SignerKeySHA256),
		trust.KeySHA256[state.SignerKeyID] != state.SignerKeySHA256,
		state.Registry != trust.Registry, state.Scope != trust.Scope, state.Origin != trust.Origin,
		state.CheckpointSHA256 != trust.CheckpointSHA256, trust.MinimumEpoch == 0,
		state.Epoch < trust.MinimumEpoch, state.Epoch > math.MaxInt64:
		return ErrRecoveryTrust
	case state.Cutoff.IsZero(), !state.ExpiresAt.After(state.Cutoff), now.Before(state.Cutoff),
		!now.Before(state.ExpiresAt), trust.MaxPolicyAge <= 0, now.Sub(state.Cutoff) >= trust.MaxPolicyAge:
		return ErrRecoveryLease
	default:
		return nil
	}
}

func (input RecoveryInput) validate(now time.Time, trust RecoveryTrust) error {
	if err := checkRecoveryState(input.State, trust, now); err != nil {
		return err
	}
	if len(input.Namespaces) == 0 || len(input.Releases) == 0 {
		return fmt.Errorf("%w: namespace and release inventories are required", ErrRecoveryInput)
	}
	namespaces := make(map[string]Namespace, len(input.Namespaces))
	for _, ns := range input.Namespaces {
		if _, ok := namespaces[ns.Name]; ok || ns.Validate() != nil {
			return fmt.Errorf("%w: invalid or duplicate namespace", ErrRecoveryInput)
		}
		namespaces[ns.Name] = ns
	}
	denials := make(map[string]bool, len(input.Revocations))
	for _, id := range input.Revocations {
		if !hexDigest.MatchString(id) || denials[id] {
			return fmt.Errorf("%w: invalid or duplicate denial", ErrRecoveryInput)
		}
		denials[id] = true
	}
	releaseByID := make(map[string]Release, len(input.Releases))
	for _, r := range input.Releases {
		n, ok := namespaces[r.Manifest.Namespace]
		if _, repeated := releaseByID[r.ID]; repeated || !ok || denials[r.ID] || n.Public != r.NamespaceOpen ||
			r.Access != Active || r.Revocation != "" || r.ID != r.Manifest.ID() || r.CreatedAt.IsZero() ||
			r.PublishedAt.IsZero() || r.PublishedAt.Before(r.CreatedAt) || r.PublishedAt.After(input.State.Cutoff) ||
			r.Manifest.Validate() != nil || len(r.Annotation) > 2000 || ValidateActor(r.Publisher) != nil {
			return fmt.Errorf("%w: invalid, denied or duplicate release", ErrRecoveryInput)
		}
		body, err := json.Marshal(r.Manifest.Normalize())
		if err != nil || Digest(body) != r.Digest {
			return fmt.Errorf("%w: invalid immutable release digest", ErrRecoveryInput)
		}
		releaseByID[r.ID] = r
	}
	evidenceByID := make(map[string]bool, len(input.Evidence))
	for _, e := range input.Evidence {
		r, ok := releaseByID[e.ReleaseID]
		if !ok || evidenceByID[e.ReleaseID] || len(e.Records) > 200 {
			return fmt.Errorf("%w: invalid release evidence", ErrRecoveryInput)
		}
		evidenceByID[e.ReleaseID] = true
		seen := map[[3]string]bool{}
		for _, record := range e.Records {
			run := [3]string{record.Actor, record.Profile, record.RunID}
			if seen[run] || record.Candidate != r.EvidenceDigest() || record.ObservedAt.After(input.State.Cutoff) ||
				record.Validate(record.ObservedAt) != nil || ValidateActor(record.Actor) != nil {
				return fmt.Errorf("%w: malformed or substituted evidence", ErrRecoveryInput)
			}
			seen[run] = true
		}
	}
	return nil
}

// ApplyRecovery activates the full projection in one transaction. Historical
// release identities and committed denials survive changes of projection.
func (d *DB) ApplyRecovery(ctx context.Context, input RecoveryInput, trust RecoveryTrust, actor string) (bool, error) {
	if err := ValidateActor(actor); err != nil {
		return false, err
	}
	if err := input.validate(d.now(), trust); err != nil {
		return false, err
	}
	applied := false
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := lockRecovery(ctx, tx); err != nil {
			return err
		}
		if err := guardMigrationWrite(ctx, tx); err != nil {
			return err
		}
		previous, err := readRecovery(ctx, tx)
		if err != nil {
			return err
		}
		next := input.State
		if previous.Sealed {
			if previous.Registry != next.Registry || previous.Scope != next.Scope || previous.Origin != next.Origin ||
				next.Epoch < previous.Epoch || next.Cutoff.Before(previous.Cutoff) {
				return ErrRecoveryReplay
			}
			if next.Epoch == previous.Epoch {
				if next.CheckpointSHA256 == previous.CheckpointSHA256 && next.SnapshotSHA256 == previous.SnapshotSHA256 &&
					next.SignerKeyID == previous.SignerKeyID && next.SignerKeySHA256 == previous.SignerKeySHA256 &&
					next.Cutoff.Equal(previous.Cutoff) && next.ExpiresAt.Equal(previous.ExpiresAt) && next.InstallSet == previous.InstallSet {
					return checkRecoveryState(previous, trust, d.now())
				}
				return ErrRecoveryReplay
			}
		} else {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM namespaces) OR
				EXISTS(SELECT 1 FROM releases) OR EXISTS(SELECT 1 FROM audit) OR
				EXISTS(SELECT 1 FROM recovery_denial) OR EXISTS(SELECT 1 FROM recovery_projection) OR
				EXISTS(SELECT 1 FROM recovery_namespace_projection) OR EXISTS(SELECT 1 FROM recovery_evidence_projection)`).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrRecoveryReplace
			}
		}

		for _, id := range input.Revocations {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_denial(release_id) VALUES($1) ON CONFLICT(release_id) DO NOTHING`, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM recovery_namespace_projection"); err != nil {
			return err
		}
		for _, n := range input.Namespaces {
			body, err := json.Marshal(n)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO namespaces(name,public,profiles) VALUES($1,$2,$3)
				ON CONFLICT(name) DO UPDATE SET public=excluded.public, profiles=excluded.profiles`, n.Name, n.Public, string(body)); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO recovery_namespace_projection(namespace) VALUES($1)", n.Name); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM recovery_projection"); err != nil {
			return err
		}
		for _, release := range input.Releases {
			if err := putRecoveredRelease(ctx, tx, release); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM recovery_evidence_projection"); err != nil {
			return err
		}
		for _, e := range input.Evidence {
			for _, record := range e.Records {
				if err := putRecoveredEvidence(ctx, tx, e.ReleaseID, record); err != nil {
					return err
				}
			}
		}
		if err := checkRecoveryState(next, trust, d.now()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE recovery_control SET sealed=TRUE,registry=$1,scope=$2,origin=$3,
			epoch=$4,checkpoint=$5,snapshot=$6,cutoff=$7,expiry=$8,install_set=$9,
			signer_key_id=$10,signer_key_sha256=$11 WHERE id=1`,
			next.Registry, next.Scope, next.Origin, next.Epoch, next.CheckpointSHA256, next.SnapshotSHA256,
			next.Cutoff.UTC().Format(time.RFC3339Nano), next.ExpiresAt.UTC().Format(time.RFC3339Nano), next.InstallSet,
			next.SignerKeyID, next.SignerKeySHA256); err != nil {
			return err
		}
		for _, n := range input.Namespaces {
			if err := d.event(ctx, tx, n.Name, "", actor, "recovery.activated", next.SnapshotSHA256); err != nil {
				return err
			}
		}
		applied = true
		return checkRecoveryState(next, trust, d.now())
	})
	return applied && err == nil, err
}

func putRecoveredRelease(ctx context.Context, tx *sql.Tx, r Release) error {
	var denied bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM recovery_denial WHERE release_id=$1)", r.ID).Scan(&denied); err != nil {
		return err
	}
	if denied {
		return ErrRecoveryReplay
	}
	body, err := json.Marshal(r.Manifest.Normalize())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO releases
		(id,coordinate,version,namespace,digest,manifest,state,created_at,published_at,deprecation,revocation,publisher)
		VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,'',$10) ON CONFLICT(id) DO NOTHING`,
		r.ID, r.Manifest.Address.Key(), r.Manifest.Version, r.Manifest.Namespace, r.Digest, string(body),
		r.CreatedAt.UnixMilli(), r.PublishedAt.UnixMilli(), r.Annotation, r.Publisher)
	if err != nil {
		return err
	}
	var priorDigest, priorState, priorPublisher string
	var created, published int64
	if err := tx.QueryRowContext(ctx, "SELECT digest,state,publisher,created_at,published_at FROM releases WHERE id=$1", r.ID).
		Scan(&priorDigest, &priorState, &priorPublisher, &created, &published); err != nil {
		return err
	}
	if priorDigest != r.Digest || State(priorState) != Active || priorPublisher != r.Publisher ||
		created != r.CreatedAt.UnixMilli() || published != r.PublishedAt.UnixMilli() {
		return ErrRecoveryReplay
	}
	if _, err := tx.ExecContext(ctx, "UPDATE releases SET deprecation=$1 WHERE id=$2", r.Annotation, r.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO recovery_projection(release_id) VALUES($1)", r.ID); err != nil {
		return err
	}
	return putSearchRelease(ctx, tx, r)
}

func putRecoveredEvidence(ctx context.Context, tx *sql.Tx, id string, e Evidence) error {
	e.ObservedAt, e.ExpiresAt = e.ObservedAt.UTC(), e.ExpiresAt.UTC()
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO evidence(release_id,actor,run_id,profile,observed_at,body)
		VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(release_id,actor,run_id,profile) DO NOTHING`,
		id, e.Actor, e.RunID, e.Profile, e.ObservedAt.UnixMilli(), string(body))
	if err != nil {
		return err
	}
	var prior string
	if err := tx.QueryRowContext(ctx, `SELECT body FROM evidence WHERE release_id=$1 AND actor=$2 AND run_id=$3 AND profile=$4`,
		id, e.Actor, e.RunID, e.Profile).Scan(&prior); err != nil {
		return err
	}
	if prior != string(body) {
		return ErrRecoveryReplay
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO recovery_evidence_projection(release_id,actor,run_id,profile)
		VALUES($1,$2,$3,$4)`, id, e.Actor, e.RunID, e.Profile)
	return err
}

// RecoverySelection scopes the ordinary source catalog query. Empty release
// IDs select all active releases in the explicitly named namespaces.
type RecoverySelection struct {
	Namespaces []string
	ReleaseIDs []string
}

type RecoveryInventory struct {
	Cutoff      time.Time
	Namespaces  []Namespace
	Releases    []Release
	Evidence    []RecoveryEvidence
	Revocations []string
	AuditSHA256 string
}

// SnapshotRecovery captures a consistent, read-only view of selected data.
// A sealed receiver cannot mint a fresh policy lease for its historic data.
func (d *DB) SnapshotRecovery(ctx context.Context, selected RecoverySelection) (RecoveryInventory, error) {
	if len(selected.Namespaces) == 0 || len(selected.Namespaces) > 1024 || len(selected.ReleaseIDs) > 4096 {
		return RecoveryInventory{}, fmt.Errorf("%w: select explicit namespaces within the format limits", ErrRecoveryInput)
	}
	names := slices.Clone(selected.Namespaces)
	slices.Sort(names)
	for i, ns := range names {
		if !part.MatchString(ns) || i > 0 && names[i-1] == ns {
			return RecoveryInventory{}, fmt.Errorf("%w: invalid or duplicate namespace selection", ErrRecoveryInput)
		}
	}
	expected := make(map[string]bool, len(selected.ReleaseIDs))
	for _, id := range selected.ReleaseIDs {
		if !hexDigest.MatchString(id) || expected[id] {
			return RecoveryInventory{}, fmt.Errorf("%w: invalid or duplicate release selection", ErrRecoveryInput)
		}
		expected[id] = true
	}
	var opt *sql.TxOptions
	if d.positionFunction == "strpos" {
		opt = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := d.sql.BeginTx(ctx, opt)
	if err != nil {
		return RecoveryInventory{}, err
	}
	defer tx.Rollback()
	state, err := readRecovery(ctx, tx)
	if err != nil {
		return RecoveryInventory{}, err
	}
	if state.Sealed {
		return RecoveryInventory{}, ErrRecoverySealed
	}
	inventory := RecoveryInventory{Cutoff: d.now()}
	audit := sha256.New()
	for _, name := range names {
		n, err := readNamespace(ctx, tx, name)
		if err != nil {
			return RecoveryInventory{}, err
		}
		inventory.Namespaces = append(inventory.Namespaces, n)
		revoked, err := snapshotDenials(ctx, tx, name)
		if err != nil {
			return RecoveryInventory{}, err
		}
		inventory.Revocations = append(inventory.Revocations, revoked...)
		if len(inventory.Revocations) > 4096 {
			return RecoveryInventory{}, fmt.Errorf("%w: denial inventory exceeds format limit", ErrRecoveryInput)
		}
		if err := snapshotAudit(ctx, tx, name, json.NewEncoder(audit)); err != nil {
			return RecoveryInventory{}, err
		}
	}
	inventory.Releases, err = snapshotReleases(ctx, tx, names, selected.ReleaseIDs)
	if err != nil {
		return RecoveryInventory{}, err
	}
	if len(inventory.Releases) > 4096 {
		return RecoveryInventory{}, fmt.Errorf("%w: selected release count exceeds format limit", ErrRecoveryInput)
	}
	if len(inventory.Releases) == 0 || len(expected) > 0 && len(inventory.Releases) != len(expected) {
		return RecoveryInventory{}, fmt.Errorf("%w: one or more requested active releases are absent", ErrRecoveryInput)
	}
	for _, release := range inventory.Releases {
		e, err := snapshotEvidence(ctx, tx, release.ID, inventory.Cutoff)
		if err != nil {
			return RecoveryInventory{}, err
		}
		if len(e) > 0 {
			inventory.Evidence = append(inventory.Evidence, RecoveryEvidence{release.ID, e})
		}
	}
	inventory.AuditSHA256 = hex.EncodeToString(audit.Sum(nil))
	slices.Sort(inventory.Revocations)
	if err := tx.Commit(); err != nil {
		return RecoveryInventory{}, err
	}
	return inventory, nil
}

func snapshotReleases(ctx context.Context, tx *sql.Tx, namespaces, releases []string) ([]Release, error) {
	var query strings.Builder
	query.WriteString("SELECT " + releaseColumns + releaseJoin + " WHERE r.state='active'")
	args := make([]any, 0, len(namespaces)+len(releases))
	addSelection := func(column string, values []string) {
		query.WriteString(" AND " + column + " IN (")
		for i, value := range values {
			if i > 0 {
				query.WriteByte(',')
			}
			args = append(args, value)
			fmt.Fprintf(&query, "$%d", len(args))
		}
		query.WriteByte(')')
	}
	addSelection("r.namespace", namespaces)
	if len(releases) > 0 {
		addSelection("r.id", releases)
	}
	query.WriteString(" ORDER BY r.id LIMIT 4097")
	rows, err := tx.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, err
	}
	return scanReleases(rows)
}

func snapshotEvidence(ctx context.Context, tx *sql.Tx, id string, cutoff time.Time) ([]Evidence, error) {
	rows, err := tx.QueryContext(ctx, `SELECT body FROM evidence WHERE release_id=$1
		AND observed_at <= $2 ORDER BY observed_at, actor, run_id, profile LIMIT 201`, id, cutoff.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Evidence{}
	for rows.Next() {
		e, err := scanEvidence(rows)
		if err != nil {
			return nil, err
		}
		if e.ObservedAt.After(cutoff) {
			continue
		}
		if len(result) == 200 {
			return nil, fmt.Errorf("%w: release evidence exceeds format limit", ErrRecoveryInput)
		}
		result = append(result, e)
	}
	return result, rows.Err()
}

func snapshotDenials(ctx context.Context, tx *sql.Tx, ns string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM releases WHERE namespace=$1 AND state='revoked' ORDER BY id LIMIT 4097`, ns)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func snapshotAudit(ctx context.Context, tx *sql.Tx, namespace string, audit *json.Encoder) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,namespace,release_id,actor,action,reason,occurred_at
		FROM audit WHERE namespace=$1 ORDER BY occurred_at,id`, namespace)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var event Event
		var when int64
		if err := rows.Scan(&event.ID, &event.Namespace, &event.ReleaseID, &event.Actor, &event.Action, &event.Reason, &when); err != nil {
			return err
		}
		event.Time = time.UnixMilli(when).UTC()
		if err := audit.Encode(event); err != nil {
			return err
		}
	}
	return rows.Err()
}
