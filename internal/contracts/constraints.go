package contracts

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/apparentlymart/go-versions/versions"
	"github.com/apparentlymart/go-versions/versions/constraints"
)

const (
	MaxProviderRequirements = 64
	MaxProviderVersions     = 512
	maxConstraintBytes      = 512
	maxConstraintTerms      = 16
	maxPlatformCount        = 64
)

var (
	ErrInvalidConstraintQuery = errors.New("invalid provider constraint query")
	ErrConstraintQueryLimit   = errors.New("provider constraint query limit exceeded")
)

type ProviderRequirement struct {
	Module     string `json:"module"`
	Constraint string `json:"constraint"`
	Source     Source `json:"source"`
	Unresolved bool   `json:"unresolved,omitempty"`
}

// Requirement carries the source position of the declared constraint. An
// omitted version is an unconstrained requirement. An unavailable expression
// is unresolved instead of being silently treated as unconstrained.
func (provider Provider) Requirement(module string) ProviderRequirement {
	result := ProviderRequirement{Module: module, Source: provider.Source}
	if provider.Version != nil {
		result.Source = provider.Version.Source
		var value *string
		result.Unresolved = provider.Version.Evidence != Declared ||
			json.Unmarshal(provider.Version.Literal, &value) != nil || value == nil
		if !result.Unresolved {
			result.Constraint = *value
		}
	}
	return result
}

type ProviderVersion struct {
	Version string `json:"version"`
	// nil means that platform coverage has not been enumerated for this version.
	Platforms []string `json:"platforms"`
}

type ConstraintQuery struct {
	ProviderAddress      string                `json:"provider_address"`
	Requirements         []ProviderRequirement `json:"requirements"`
	Versions             []ProviderVersion     `json:"versions"`
	Platform             string                `json:"platform,omitempty"`
	CompleteRequirements bool                  `json:"complete_requirements"`
	CompleteCatalog      bool                  `json:"complete_catalog"`
}

type ConstraintStatus string

const (
	ConstraintMatch             ConstraintStatus = "match"
	ConstraintUnresolved        ConstraintStatus = "unresolved"
	ConstraintConflict          ConstraintStatus = "constraint_conflict"
	ConstraintNoCatalogVersions ConstraintStatus = "no_catalog_versions"
	ConstraintPlatformGap       ConstraintStatus = "platform_gap"
)

type ConstraintResult struct {
	ProviderAddress         string                `json:"provider_address"`
	Platform                string                `json:"platform,omitempty"`
	Status                  ConstraintStatus      `json:"status"`
	Message                 string                `json:"message"`
	MatchingVersions        []string              `json:"matching_versions"`
	PlatformVersions        []string              `json:"platform_versions"`
	UnknownPlatformVersions []string              `json:"unknown_platform_versions"`
	Conflict                []ProviderRequirement `json:"conflict"`
	EvaluatedVersions       int                   `json:"evaluated_versions"`
	EvaluatedRequirements   int                   `json:"evaluated_requirements"`
	UnresolvedRequirements  int                   `json:"unresolved_requirements"`
	CompleteRequirements    bool                  `json:"complete_requirements"`
	CompleteCatalog         bool                  `json:"complete_catalog"`
	Scope                   string                `json:"scope"`
}

type parsedRequirement struct {
	source ProviderRequirement
	spec   constraints.IntersectionSpec
}

type parsedProviderVersion struct {
	version  versions.Version
	metadata ProviderVersion
}

// AnalyzeProviderConstraints explains outcomes for one fully qualified provider
// over an explicitly supplied finite catalogue. It neither contacts registries
// nor reads lockfiles or executes a CLI. The constraint algebra is supplied by
// the independent go-versions library used by the provider resolvers of both
// Terraform and OpenTofu. A match is a candidate for CLI verification.
func AnalyzeProviderConstraints(query ConstraintQuery) (ConstraintResult, error) {
	if len(query.Requirements) > MaxProviderRequirements || len(query.Versions) > MaxProviderVersions {
		return ConstraintResult{}, ErrConstraintQueryLimit
	}
	if len(query.ProviderAddress) > 512 || strings.Count(query.ProviderAddress, "/") != 2 ||
		!providerAddress(query.ProviderAddress) || strings.ContainsFunc(query.ProviderAddress, unicode.IsControl) {
		return ConstraintResult{}, fmt.Errorf("%w: a fully qualified provider address is required", ErrInvalidConstraintQuery)
	}
	if query.Platform != "" && !validPlatform(query.Platform) {
		return ConstraintResult{}, fmt.Errorf("%w: platform must use os_arch form", ErrInvalidConstraintQuery)
	}

	candidates, err := parseProviderVersions(query.Versions)
	if err != nil {
		return ConstraintResult{}, err
	}
	known, unresolved, err := parseProviderRequirements(query.Requirements)
	if err != nil {
		return ConstraintResult{}, err
	}
	result := ConstraintResult{
		ProviderAddress: query.ProviderAddress, Platform: query.Platform,
		MatchingVersions: []string{}, PlatformVersions: []string{}, UnknownPlatformVersions: []string{}, Conflict: []ProviderRequirement{},
		EvaluatedVersions: len(candidates), EvaluatedRequirements: len(known), UnresolvedRequirements: unresolved,
		CompleteRequirements: query.CompleteRequirements && unresolved == 0, CompleteCatalog: query.CompleteCatalog,
		Scope: "supplied_provider_catalog",
	}
	set := constraintSet(known)
	for _, candidate := range candidates {
		if !set.Has(candidate.version) {
			continue
		}
		release := candidate.metadata
		result.MatchingVersions = append(result.MatchingVersions, release.Version)
		if query.Platform == "" || slices.Contains(release.Platforms, query.Platform) {
			result.PlatformVersions = append(result.PlatformVersions, release.Version)
		} else if release.Platforms == nil {
			result.UnknownPlatformVersions = append(result.UnknownPlatformVersions, release.Version)
		}
	}
	if len(candidates) > 0 && len(result.MatchingVersions) == 0 {
		result.Conflict = irreducibleConflict(known, candidates)
	}
	result.classify()
	return result, nil
}

func (result *ConstraintResult) classify() {
	switch {
	case result.EvaluatedVersions == 0 && result.CompleteCatalog:
		result.Status, result.Message = ConstraintNoCatalogVersions, "The supplied catalogue contains no versions."
	case !result.CompleteRequirements:
		result.Status, result.Message = ConstraintUnresolved, "Some declaration coverage is missing. Listed matches and conflicts concern the known requirements only."
	case len(result.PlatformVersions) > 0:
		result.Status, result.Message = ConstraintMatch, "Listed versions match the supplied constraints and requested platform. Verify the lock and installation with the intended CLI."
	case !result.CompleteCatalog:
		result.Status, result.Message = ConstraintUnresolved, "The supplied catalogue is incomplete. An absent match cannot establish that no eligible version exists."
	case len(result.MatchingVersions) == 0 && len(result.Conflict) > 0:
		result.Status, result.Message = ConstraintConflict, "No listed version meets the identified declarations together. Removing any one listed declaration admits a version from this catalogue."
	case len(result.MatchingVersions) == 0:
		result.Status, result.Message = ConstraintNoCatalogVersions, "The supplied catalogue has no selectable version. Prereleases require an explicit exact request."
	case len(result.UnknownPlatformVersions) > 0:
		result.Status, result.Message = ConstraintUnresolved, "Some matching versions have unknown platform coverage."
	default:
		result.Status, result.Message = ConstraintPlatformGap, "Listed versions match the constraints, but none advertise the requested platform."
	}
}

func parseProviderVersions(input []ProviderVersion) ([]parsedProviderVersion, error) {
	result := make([]parsedProviderVersion, 0, len(input))
	seen := make(map[versions.Version]bool, len(input))
	for i, entry := range input {
		if len(entry.Version) > 128 || len(entry.Platforms) > maxPlatformCount {
			return nil, ErrConstraintQueryLimit
		}
		version, err := versions.ParseVersion(entry.Version)
		if err != nil {
			return nil, fmt.Errorf("%w: version at row %d is invalid", ErrInvalidConstraintQuery, i+1)
		}
		if seen[version] {
			return nil, fmt.Errorf("%w: version at row %d is duplicated", ErrInvalidConstraintQuery, i+1)
		}
		seen[version] = true
		for _, platform := range entry.Platforms {
			if !validPlatform(platform) {
				return nil, fmt.Errorf("%w: version at row %d has an invalid platform", ErrInvalidConstraintQuery, i+1)
			}
		}
		result = append(result, parsedProviderVersion{version, entry})
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.version.Same(b.version) {
			return a.metadata.Version < b.metadata.Version
		}
		return b.version.LessThan(a.version)
	})
	return result, nil
}

func parseProviderRequirements(input []ProviderRequirement) ([]parsedRequirement, int, error) {
	result := make([]parsedRequirement, 0, len(input))
	var unresolved int
	for i, entry := range input {
		if len(entry.Module) > 512 || len(entry.Source.File) > 1024 || len(entry.Constraint) > maxConstraintBytes {
			return nil, 0, ErrConstraintQueryLimit
		}
		if entry.Module == "" || strings.ContainsFunc(entry.Module, unicode.IsControl) ||
			strings.ContainsFunc(entry.Source.File, unicode.IsControl) {
			return nil, 0, fmt.Errorf("%w: requirement at row %d lacks a valid declaring module", ErrInvalidConstraintQuery, i+1)
		}
		if entry.Unresolved {
			unresolved++
			continue
		}
		spec, err := constraints.ParseRubyStyleMulti(entry.Constraint)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: requirement at row %d is not a Terraform version constraint", ErrInvalidConstraintQuery, i+1)
		}
		if len(spec) > maxConstraintTerms {
			return nil, 0, ErrConstraintQueryLimit
		}
		for _, term := range spec {
			// The range algebra increments the upper boundary for ~>. Reject
			// an extreme boundary where that operation cannot be represented.
			if term.Boundary.Major.Num == math.MaxUint64 || term.Boundary.Minor.Num == math.MaxUint64 {
				return nil, 0, ErrConstraintQueryLimit
			}
		}
		result = append(result, parsedRequirement{entry, spec})
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i].source, result[j].source
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.Source != b.Source {
			if sourceLess(a.Source, b.Source) {
				return true
			}
			if sourceLess(b.Source, a.Source) {
				return false
			}
		}
		return a.Constraint < b.Constraint
	})
	return result, unresolved, nil
}

func validPlatform(value string) bool {
	os, architecture, found := strings.Cut(value, "_")
	return found && len(value) <= 64 && os != "" && architecture != "" &&
		!strings.ContainsFunc(value, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_'
		}) && !strings.Contains(architecture, "_")
}

func constraintSet(filtered []parsedRequirement) versions.Set {
	// Combine the complete intersection before excluding prereleases. Combining
	// independently filtered matches would wrongly exclude explicitly requested
	// prereleases that also satisfy a declaration from another module.
	var combined constraints.IntersectionSpec
	for _, requirement := range filtered {
		combined = append(combined, requirement.spec...)
	}
	return versions.MeetingConstraints(combined)
}

func irreducibleConflict(requirements []parsedRequirement, candidates []parsedProviderVersion) []ProviderRequirement {
	remaining := slices.Clone(requirements)
	for {
		reduced := false
		for i := 0; i < len(remaining); i++ {
			without := make([]parsedRequirement, 0, len(remaining)-1)
			without = append(without, remaining[:i]...)
			without = append(without, remaining[i+1:]...)
			set := constraintSet(without)
			match := slices.ContainsFunc(candidates, func(candidate parsedProviderVersion) bool {
				return set.Has(candidate.version)
			})
			if !match {
				remaining = without
				reduced = true
				break
			}
		}
		if !reduced {
			break
		}
	}
	conflict := make([]ProviderRequirement, 0, len(remaining))
	for _, requirement := range remaining {
		conflict = append(conflict, requirement.source)
	}
	return conflict
}
