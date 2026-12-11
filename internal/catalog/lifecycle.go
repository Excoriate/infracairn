package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

func lockNamespace(ctx context.Context, tx *sql.Tx, name string) error {
	// Take the writer lock for this namespace before examining release state or
	// policy. Approve, revoke, evidence and policy changes share this order.
	result, err := tx.ExecContext(ctx, "UPDATE namespaces SET name=name WHERE name=$1", name)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return ErrNotFound
	}
	return err
}

func (d *DB) AddEvidence(ctx context.Context, id string, e Evidence) (bool, error) {
	if err := e.Validate(d.now()); err != nil {
		return false, err
	}
	if err := ValidateActor(e.Actor); err != nil {
		return false, err
	}
	e.ObservedAt, e.ExpiresAt = e.ObservedAt.UTC(), e.ExpiresAt.UTC()
	body, err := json.Marshal(e)
	if err != nil {
		return false, err
	}
	r, err := d.Get(ctx, id)
	if err != nil {
		return false, err
	}
	created := false
	err = d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		if err := lockNamespace(ctx, tx, r.Manifest.Namespace); err != nil {
			return err
		}
		current, err := readRelease(ctx, tx, id)
		if err != nil {
			return err
		}
		if current.Access == Revoked {
			return ErrState
		}
		if current.EvidenceDigest() != e.Candidate || e.ReleaseID != "" && e.ReleaseID != current.ID {
			return ErrEvidence
		}
		ns, err := readNamespace(ctx, tx, current.Manifest.Namespace)
		if err != nil {
			return err
		}
		for _, policy := range ns.EvidencePolicies {
			if policy.Profile == e.Profile && !policy.accepts(e, current, d.now()) {
				return ErrEvidence
			}
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO evidence(release_id,actor,run_id,profile,observed_at,body)
			VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(release_id,actor,run_id,profile) DO NOTHING`,
			id, e.Actor, e.RunID, e.Profile, e.ObservedAt.UnixMilli(), string(body))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			var prior string
			err := tx.QueryRowContext(ctx, `SELECT body FROM evidence WHERE release_id=$1 AND actor=$2 AND run_id=$3 AND profile=$4`,
				id, e.Actor, e.RunID, e.Profile).Scan(&prior)
			if err != nil {
				return err
			}
			if prior != string(body) {
				return ErrConflict
			}
			return nil
		}
		created = true
		return d.event(ctx, tx, r.Manifest.Namespace, id, e.Actor, "evidence.recorded", e.Profile+"/"+e.Result)
	})
	return created && err == nil, err
}

func (d *DB) Evidence(ctx context.Context, id string) ([]Evidence, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT e.body FROM evidence e`+recoveryEvidenceJoin+
		` WHERE e.release_id=$1 ORDER BY e.observed_at DESC, e.actor, e.run_id LIMIT 200`, id)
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
		result = append(result, e)
	}
	return result, rows.Err()
}

func scanEvidence(s scanner) (Evidence, error) {
	var body string
	if err := s.Scan(&body); err != nil {
		return Evidence{}, mapNotFound(err)
	}
	var e Evidence
	err := json.Unmarshal([]byte(body), &e)
	return e, err
}

type ProfileBlock struct {
	Profile string `json:"profile"`
	Reason  string `json:"reason"`
}

type PromotionBlocked struct {
	Profiles []ProfileBlock
}

func (*PromotionBlocked) Error() string { return ErrEvidence.Error() }
func (*PromotionBlocked) Unwrap() error { return ErrEvidence }

func requireEvidence(ctx context.Context, tx *sql.Tx, current Release, policy Namespace, now time.Time) error {
	var blocked []ProfileBlock
	for _, profile := range policy.RequiredProfiles {
		row := tx.QueryRowContext(ctx, `SELECT body FROM evidence WHERE release_id=$1 AND profile=$2
			ORDER BY observed_at DESC,actor,run_id LIMIT 1`, current.ID, profile)
		e, err := scanEvidence(row)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		reason := ""
		switch {
		case errors.Is(err, ErrNotFound):
			reason = "unobserved"
		case !e.ExpiresAt.After(now):
			reason = "expired"
		case e.Candidate != current.EvidenceDigest():
			reason = "artifact_mismatch"
		case e.Result == "fail":
			reason = "observed_failure"
		case e.Result != "pass":
			reason = "inconclusive"
		}
		for _, rule := range policy.EvidencePolicies {
			if reason == "" && rule.Profile == profile && !rule.accepts(e, current, now) {
				reason = "policy_mismatch"
			}
		}
		if reason != "" {
			blocked = append(blocked, ProfileBlock{Profile: profile, Reason: reason})
		}
	}
	if len(blocked) != 0 {
		return &PromotionBlocked{Profiles: blocked}
	}
	return nil
}

func (d *DB) Promote(ctx context.Context, id, actor, reason string) (Release, error) {
	return d.transition(ctx, id, actor, reason, "release.promoted", func(ctx context.Context, tx *sql.Tx, current Release) (bool, error) {
		switch current.Access {
		case Active:
			return false, nil
		case Candidate:
		default:
			return false, ErrState
		}
		policy, err := readNamespace(ctx, tx, current.Manifest.Namespace)
		if err != nil {
			return false, err
		}
		now := d.now()
		if err := requireEvidence(ctx, tx, current, policy, now); err != nil {
			return false, err
		}
		_, err = tx.ExecContext(ctx, "UPDATE releases SET state='active', published_at=$1 WHERE id=$2", now.UnixMilli(), id)
		return err == nil, err
	})
}

func (d *DB) Revoke(ctx context.Context, id, actor, reason string) (Release, error) {
	if strings.TrimSpace(reason) == "" {
		return Release{}, errors.New("revocation requires a reason")
	}
	return d.transition(ctx, id, actor, reason, "release.revoked", func(ctx context.Context, tx *sql.Tx, current Release) (bool, error) {
		if current.Access == Revoked {
			return false, nil
		}
		_, err := tx.ExecContext(ctx, "UPDATE releases SET state='revoked', revocation=$1 WHERE id=$2", reason, id)
		return err == nil, err
	})
}

func (d *DB) Deprecate(ctx context.Context, id, actor, reason string) (Release, error) {
	return d.transition(ctx, id, actor, reason, "release.deprecation_changed", func(ctx context.Context, tx *sql.Tx, current Release) (bool, error) {
		if current.Access != Active {
			return false, ErrState
		}
		if current.Annotation == reason {
			return false, nil
		}
		_, err := tx.ExecContext(ctx, "UPDATE releases SET deprecation=$1 WHERE id=$2", reason, id)
		return err == nil, err
	})
}

type applyTransition func(context.Context, *sql.Tx, Release) (bool, error)

func (d *DB) transition(ctx context.Context, id, actor, reason, action string, apply applyTransition) (Release, error) {
	if err := ValidateActor(actor); err != nil {
		return Release{}, err
	}
	if len(reason) > 2000 {
		return Release{}, errors.New("reason exceeds limit")
	}
	r, err := d.Get(ctx, id)
	if err != nil {
		return Release{}, err
	}
	var result Release
	err = d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		if err := lockNamespace(ctx, tx, r.Manifest.Namespace); err != nil {
			return err
		}
		current, err := readRelease(ctx, tx, id)
		if err != nil {
			return err
		}
		changed, err := apply(ctx, tx, current)
		if err != nil {
			return err
		}
		if !changed {
			result = current
			return nil
		}
		if err := d.event(ctx, tx, current.Manifest.Namespace, id, actor, action, reason); err != nil {
			return err
		}
		result, err = readRelease(ctx, tx, id)
		if err != nil {
			return err
		}
		return putSearchRelease(ctx, tx, result)
	})
	return result, err
}
