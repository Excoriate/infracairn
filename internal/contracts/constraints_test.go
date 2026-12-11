package contracts

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const sampleProvider = "registry.terraform.io/hashicorp/azurerm"

func TestConstraintConflictUsesDeclaringModuleSourceAndIrreducibleWitness(t *testing.T) {
	requirement := func(module, filename, version string) ProviderRequirement {
		return analyze(t, filename, `terraform {
  required_providers {
     azurerm = { source = "hashicorp/azurerm", version = "`+version+`" }
  }
}`).Providers[0].Requirement(module)
	}

	query := ConstraintQuery{
		ProviderAddress: sampleProvider, CompleteRequirements: true, CompleteCatalog: true,
		Requirements: []ProviderRequirement{
			requirement("network", "network.tf", "> 1.0"),
			requirement("database", "database.tf", "~> 4.12.0"),
			requirement("aks", "aks.tf", "< 4.0.0"),
			requirement("wide", "wide.tf", ">= 0.99"),
		},
		Versions: []ProviderVersion{{Version: "3.100.0"}, {Version: "4.12.0"}, {Version: "4.13.0"}},
	}
	result := analyzeConstraints(t, query)
	if result.Status != ConstraintConflict || len(result.Conflict) != 2 || result.EvaluatedVersions != 3 ||
		result.Conflict[0].Module != "aks" || result.Conflict[0].Source.File != "aks.tf" ||
		result.Conflict[1].Module != "database" || result.Conflict[1].Source.Line != 3 {
		t.Fatalf("unexpected conflict witness: %#v", result)
	}
	for i := range result.Conflict {
		probe := query
		probe.Requirements = slices.Delete(slices.Clone(result.Conflict), i, i+1)
		if got := analyzeConstraints(t, probe); got.Status != ConstraintMatch || len(got.MatchingVersions) == 0 {
			t.Fatalf("witness without %q still contradicts: %#v", result.Conflict[i].Module, got)
		}
	}
	slices.Reverse(query.Requirements)
	slices.Reverse(query.Versions)
	if got := analyzeConstraints(t, query); !reflect.DeepEqual(got, result) {
		t.Fatalf("input ordering changed the diagnosed conflict: %#v", got)
	}
}

func TestConstraintPositiveSkipsUnrequestedPrereleasesAndKeepsPlatformSeparate(t *testing.T) {
	query := ConstraintQuery{
		ProviderAddress: sampleProvider, CompleteRequirements: true, CompleteCatalog: true, Platform: "linux_arm64",
		Requirements: []ProviderRequirement{{Module: "root", Constraint: "~> 1.2, != 1.4.0"}},
		Versions: []ProviderVersion{
			{Version: "1.2.10", Platforms: []string{"linux_amd64", "linux_arm64"}},
			{Version: "1.3.0", Platforms: []string{"linux_amd64"}},
			{Version: "1.4.0", Platforms: []string{"linux_arm64"}},
			{Version: "1.5.0-beta.1", Platforms: []string{"linux_arm64"}},
			{Version: "2.0.0", Platforms: []string{"linux_arm64"}},
		},
	}
	got := analyzeConstraints(t, query)
	if got.Status != ConstraintMatch || !slices.Equal(got.MatchingVersions, []string{"1.3.0", "1.2.10"}) ||
		!slices.Equal(got.PlatformVersions, []string{"1.2.10"}) || len(got.Conflict) != 0 {
		t.Fatalf("range/platform evaluation: %#v", got)
	}
	// The range from one module still allows the prerelease specifically pinned
	// by a different module, because the exact request belongs to the whole set.
	query.Requirements = append(query.Requirements, ProviderRequirement{Module: "beta-lab", Constraint: "= 1.5.0-beta.1"})
	got = analyzeConstraints(t, query)
	if got.Status != ConstraintMatch || !slices.Equal(got.PlatformVersions, []string{"1.5.0-beta.1"}) {
		t.Fatalf("explicit prerelease pin was lost: %#v", got)
	}
}

func TestConstraintDoesNotCertifyIncompleteInputs(t *testing.T) {
	query := ConstraintQuery{
		ProviderAddress: sampleProvider, CompleteRequirements: true, CompleteCatalog: true, Platform: "darwin_arm64",
		Requirements: []ProviderRequirement{{Module: "root", Constraint: ">= 1.0"}},
		Versions:     []ProviderVersion{{Version: "1.3.0", Platforms: []string{"linux_amd64"}}},
	}
	got := analyzeConstraints(t, query)
	if got.Status != ConstraintPlatformGap || len(got.MatchingVersions) != 1 {
		t.Fatalf("platform absence was conflated with constraint conflict: %#v", got)
	}
	query.Versions[0].Platforms = nil
	got = analyzeConstraints(t, query)
	if got.Status != ConstraintUnresolved || !slices.Equal(got.UnknownPlatformVersions, []string{"1.3.0"}) {
		t.Fatalf("missing platform metadata was called a gap: %#v", got)
	}
	query.Versions[0].Platforms = []string{"darwin_arm64"}
	query.Requirements = append(query.Requirements, ProviderRequirement{Module: "nested", Unresolved: true})
	got = analyzeConstraints(t, query)
	if got.Status != ConstraintUnresolved || len(got.PlatformVersions) != 1 || got.CompleteRequirements {
		t.Fatalf("known matches were certified with unresolved declarations: %#v", got)
	}
	query.Requirements = []ProviderRequirement{{Module: "root", Constraint: "~> 2.0"}}
	query.CompleteCatalog = false
	got = analyzeConstraints(t, query)
	if got.Status != ConstraintUnresolved || len(got.Conflict) != 1 || got.CompleteCatalog {
		t.Fatalf("finite conflict was extended past the supplied versions: %#v", got)
	}
	query.CompleteCatalog = true
	query.Versions = nil
	got = analyzeConstraints(t, query)
	if got.Status != ConstraintNoCatalogVersions || len(got.Conflict) != 0 {
		t.Fatalf("empty catalogue was misdiagnosed as conflict: %#v", got)
	}
}

func TestConstraintRejectsBadOrOverBudgetQueries(t *testing.T) {
	base := ConstraintQuery{ProviderAddress: sampleProvider, CompleteRequirements: true, CompleteCatalog: true}
	for _, test := range []struct {
		name   string
		change func(*ConstraintQuery)
		want   error
	}{
		{"unqualified origin", func(query *ConstraintQuery) { query.ProviderAddress = "hashicorp/azurerm" }, ErrInvalidConstraintQuery},
		{"injected platform", func(query *ConstraintQuery) { query.Platform = "../foo_arm64" }, ErrInvalidConstraintQuery},
		{"bad constraint", func(query *ConstraintQuery) {
			query.Requirements = []ProviderRequirement{{Module: "root", Constraint: "not-a-version"}}
		}, ErrInvalidConstraintQuery},
		{"bad candidate version", func(query *ConstraintQuery) { query.Versions = []ProviderVersion{{Version: "not-a-version"}} }, ErrInvalidConstraintQuery},
		{"catalogue overflow", func(query *ConstraintQuery) { query.Versions = make([]ProviderVersion, MaxProviderVersions+1) }, ErrConstraintQueryLimit},
		{"constraint overflow", func(query *ConstraintQuery) {
			query.Requirements = []ProviderRequirement{{Module: "root", Constraint: strings.Repeat(">= 1.0,", maxConstraintTerms+1)}}
		}, ErrConstraintQueryLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			probe := base
			test.change(&probe)
			got, err := AnalyzeProviderConstraints(probe)
			if !errors.Is(err, test.want) || got.Status != "" {
				t.Fatalf("AnalyzeProviderConstraints = %#v, %v; want %v", got, err, test.want)
			}
		})
	}
}

func analyzeConstraints(t *testing.T, query ConstraintQuery) ConstraintResult {
	t.Helper()
	got, err := AnalyzeProviderConstraints(query)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
