// Package migrate copies a registry's catalog-referenced objects between blob
// stores. Catalog snapshots and storage cutover are owned by the caller.
package migrate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/Excoriate/infracairn/internal/blob"
)

const (
	SchemaVersion = 1
	MaxObjects    = 1_000_000
	MaxPlanBytes  = 128 << 20
)

var (
	ErrPlan             = errors.New("invalid storage migration plan")
	ErrEndpoints        = errors.New("storage migration endpoint mismatch")
	ErrFence            = errors.New("storage migration fence unavailable or changed")
	ErrInventoryChanged = errors.New("catalog inventory changed since migration planning")

	identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	digest     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Object struct {
	Digest string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Inventory must come from a consistent view of the authoritative catalog.
// Generation identifies that view. It must change when a relevant catalog
// mutation changes the snapshot used for an operational cutover.
type Inventory struct {
	Generation string   `json:"generation"`
	Objects    []Object `json:"objects"`
}

// Plan binds the complete catalog inventory to two opaque, non-secret storage
// IDs. Its checksum detects mismatches and corruption. The caller establishes
// the authority of the generation and storage IDs independently.
type Plan struct {
	Schema        int      `json:"schema"`
	SourceID      string   `json:"source_id"`
	DestinationID string   `json:"destination_id"`
	Generation    string   `json:"generation"`
	Objects       []Object `json:"objects"`
	SHA256        string   `json:"plan_sha256"`
}

// NewPlan builds the same plan for any permutation of the same inventory.
// Repeated catalog references to one digest collapse to one object.
func NewPlan(sourceID, destinationID string, snapshot Inventory) (Plan, error) {
	if len(snapshot.Objects) > MaxObjects {
		return Plan{}, fmt.Errorf("%w: catalog inventory exceeds %d references", ErrPlan, MaxObjects)
	}
	plan := Plan{
		Schema:        SchemaVersion,
		SourceID:      sourceID,
		DestinationID: destinationID,
		Generation:    snapshot.Generation,
		Objects:       append(make([]Object, 0, len(snapshot.Objects)), snapshot.Objects...),
	}
	slices.SortFunc(plan.Objects, func(a, b Object) int { return strings.Compare(a.Digest, b.Digest) })
	unique := plan.Objects[:0]
	for _, object := range plan.Objects {
		if len(unique) != 0 && unique[len(unique)-1].Digest == object.Digest {
			if unique[len(unique)-1].Size != object.Size {
				return Plan{}, fmt.Errorf("%w: one artifact digest has conflicting catalog sizes", ErrPlan)
			}
			continue
		}
		unique = append(unique, object)
	}
	plan.Objects = unique
	if err := plan.validatePayload(); err != nil {
		return Plan{}, err
	}
	plan.SHA256 = plan.checksum()
	return plan, nil
}

// DecodePlan accepts the canonical field order and exactly one plan. JSON
// whitespace is immaterial. Duplicate, missing and unknown fields are rejected.
func DecodePlan(r io.Reader) (Plan, error) {
	if r == nil {
		return Plan{}, fmt.Errorf("%w: no plan input", ErrPlan)
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxPlanBytes+1))
	if err != nil {
		return Plan{}, fmt.Errorf("%w: read plan: %w", ErrPlan, err)
	}
	if len(data) > MaxPlanBytes {
		return Plan{}, fmt.Errorf("%w: plan exceeds %d bytes", ErrPlan, MaxPlanBytes)
	}
	var plan Plan
	if err := json.Unmarshal(data, &plan); err != nil {
		return Plan{}, fmt.Errorf("%w: malformed JSON plan", ErrPlan)
	}
	if err := plan.Validate(); err != nil {
		return Plan{}, err
	}
	canonical, err := json.Marshal(plan)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: encode plan: %w", ErrPlan, err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return Plan{}, fmt.Errorf("%w: expected canonical storage plan fields", ErrPlan)
	}
	return plan, nil
}

func (p Plan) Validate() error {
	if err := p.validatePayload(); err != nil {
		return err
	}
	if p.checksum() != p.SHA256 {
		return fmt.Errorf("%w: plan checksum mismatch", ErrPlan)
	}
	return nil
}

// CheckEndpoints compares the plan's endpoint binding with the independently
// established IDs of the stores that a caller is about to use.
func (p Plan) CheckEndpoints(sourceID, destinationID string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if sourceID != p.SourceID || destinationID != p.DestinationID {
		return ErrEndpoints
	}
	return nil
}

func (p Plan) validatePayload() error {
	if p.Schema != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema version %d", ErrPlan, p.Schema)
	}
	if !identifier.MatchString(p.SourceID) || !identifier.MatchString(p.DestinationID) || p.SourceID == p.DestinationID {
		return fmt.Errorf("%w: distinct source and destination storage IDs are required", ErrPlan)
	}
	if !identifier.MatchString(p.Generation) || p.Objects == nil || len(p.Objects) > MaxObjects {
		return fmt.Errorf("%w: generation and bounded object inventory are required", ErrPlan)
	}
	for i, object := range p.Objects {
		if !digest.MatchString(object.Digest) || object.Size < 0 || object.Size > blob.MaxObjectBytes {
			return fmt.Errorf("%w: invalid digest or size at object %d", ErrPlan, i+1)
		}
		if i > 0 && p.Objects[i-1].Digest >= object.Digest {
			return fmt.Errorf("%w: object inventory must be sorted with distinct digests", ErrPlan)
		}
	}
	return nil
}

func (p Plan) checksum() string {
	p.SHA256 = ""
	// This struct consists exclusively of validated strings, integers and a
	// slice of plain objects. There are no unsupported JSON types or cycles.
	data, _ := json.Marshal(p)
	h := sha256.New()
	h.Write([]byte("infracairn-storage-migration-v1\x00"))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
