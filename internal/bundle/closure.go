package bundle

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/contracts"
	version "github.com/hashicorp/go-version"
)

const builtinProvider = "terraform.io/builtin/terraform"

var exactVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)

// InstallSet records a single engine and compiled target scope. Its static
// check cannot inspect an arbitrary caller root, its runtime or CLI policy.
// A restore must prove the intended cold stock CLI use separately.
type InstallSet struct {
	Engine        string   `json:"engine"`
	EngineVersion string   `json:"engine_version"`
	Targets       []string `json:"targets"`
	RootModules   []string `json:"root_modules"` // Release IDs, each caller must use an exact pin.
	Providers     []string `json:"providers"`    // Release IDs, one version per fully qualified address.
}

func (s InstallSet) normalize() InstallSet {
	s.Targets = sortedStrings(s.Targets)
	s.RootModules = sortedStrings(s.RootModules)
	s.Providers = sortedStrings(s.Providers)
	return s
}

func (s InstallSet) validate(origin string, releases map[string]catalog.Release) error {
	if (s.Engine != "terraform" && s.Engine != "opentofu") || len(s.EngineVersion) > 64 ||
		!exactVersion.MatchString(s.EngineVersion) || len(s.Targets) == 0 || len(s.Targets) > 64 ||
		len(s.RootModules)+len(s.Providers) == 0 {
		return closureError("engine, version, targets and selections are required")
	}
	engineVersion, err := version.NewSemver(s.EngineVersion)
	if err != nil {
		return closureError("invalid engine version")
	}
	if err := eachDistinct(s.Targets, func(target string) error {
		if len(target) > 128 || !targetName.MatchString(target) {
			return closureError("invalid installation target %q", target)
		}
		return nil
	}); err != nil {
		return err
	}

	p := projection{
		origin: origin, engine: s.Engine, engineVersion: engineVersion, targets: s.Targets,
		releases: releases, providers: map[string]catalog.Release{}, visits: map[string]uint8{},
		requirements: map[string][]contracts.ProviderRequirement{},
	}
	if err := eachDistinct(s.Providers, p.addProvider); err != nil {
		return err
	}
	if err := eachDistinct(s.RootModules, func(id string) error { return p.visitModule(id, 0) }); err != nil {
		return err
	}
	if err := p.checkProviderSelection(); err != nil {
		return err
	}
	for id, r := range releases {
		switch r.Manifest.Kind {
		case catalog.Module:
			if p.visits[id] != 2 {
				return closureError("unreferenced module release %s", id)
			}
		case catalog.Provider, catalog.Mirror:
			if p.providers[providerIdentity(origin, r.Manifest)].ID != id {
				return closureError("unselected provider release %s", id)
			}
		}
	}
	return nil
}

func eachDistinct(values []string, apply func(string) error) error {
	seen := map[string]bool{}
	for _, value := range values {
		if seen[value] {
			return closureError("duplicate install set selection")
		}
		seen[value] = true
		if err := apply(value); err != nil {
			return err
		}
	}
	return nil
}

type projection struct {
	origin        string
	engine        string
	engineVersion *version.Version
	targets       []string
	releases      map[string]catalog.Release
	providers     map[string]catalog.Release
	visits        map[string]uint8
	requirements  map[string][]contracts.ProviderRequirement
}

func providerIdentity(origin string, m catalog.Manifest) string {
	if m.Kind == catalog.Mirror {
		origin = m.Origin
	}
	return origin + "/" + m.Namespace + "/" + m.Name
}

func (p projection) addProvider(id string) error {
	r, ok := p.releases[id]
	if !ok || (r.Manifest.Kind != catalog.Provider && r.Manifest.Kind != catalog.Mirror) {
		return closureError("selected provider %q is absent", id)
	}
	address := providerIdentity(p.origin, r.Manifest)
	if _, exists := p.providers[address]; exists {
		return closureError("provider %s has more than one selected release", address)
	}
	for _, target := range p.targets {
		os, arch, _ := strings.Cut(target, "_")
		if _, ok := r.Manifest.Platform(os, arch); !ok {
			return closureError("provider %s has no package for %s", address, target)
		}
	}
	p.providers[address] = r
	return nil
}

func (p projection) visitModule(id string, depth int) error {
	if depth > 256 {
		return closureError("module dependency depth exceeds the limit")
	}
	switch p.visits[id] {
	case 1:
		return closureError("cycle in selected module releases at %s", id)
	case 2:
		return nil
	}
	r, ok := p.releases[id]
	if !ok || r.Manifest.Kind != catalog.Module {
		return closureError("selected module %q is absent", id)
	}
	m := r.Manifest
	var c contracts.Contract
	if json.Unmarshal(m.Contract, &c) != nil || c.SchemaVersion != contracts.SchemaVersion ||
		c.Coverage.Scope != "module_root_static" || len(c.Coverage.Files) == 0 {
		return closureError("module %s lacks a recognized source-derived contract", m.ID())
	}
	for _, requirement := range c.EngineRequirements {
		raw, ok := exactString(requirement.Constraint)
		if !ok {
			return closureError("module %s has an unresolved engine requirement", m.ID())
		}
		cs, err := version.NewConstraint(raw)
		if err != nil || !cs.Check(p.engineVersion) {
			return closureError("module %s does not admit the selected engine version", m.ID())
		}
	}
	if err := p.checkProviderDeclarations(c, m.ID()); err != nil {
		return err
	}
	p.visits[id] = 1
	for _, child := range c.ModuleCalls {
		target, err := p.childID(child)
		if err != nil {
			return closureError("module %s call %q: %v", id, child.Name, err)
		}
		if err := p.visitModule(target, depth+1); err != nil {
			return err
		}
	}
	p.visits[id] = 2
	return nil
}

func (p projection) childID(call contracts.ModuleCall) (string, error) {
	raw, ok := exactString(call.Address)
	if !ok {
		return "", fmt.Errorf("unresolved module source")
	}
	names := strings.Split(raw, "/")
	if len(names) != 4 || names[0] != p.origin {
		return "", fmt.Errorf("a fully qualified source at the retained registry origin is required")
	}
	a := catalog.Address{Kind: catalog.Module, Namespace: names[1], Name: names[2], System: names[3]}
	if err := a.Validate(); err != nil {
		return "", fmt.Errorf("invalid child module address")
	}
	v, ok := exactString(call.Version)
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "="))
	if !ok || !exactVersion.MatchString(v) || len(v) > 64 {
		return "", fmt.Errorf("an exact child version is required")
	}
	return (catalog.Manifest{Address: a, Version: v}).ID(), nil
}

func (p projection) checkProviderDeclarations(c contracts.Contract, module string) error {
	declared := map[string]bool{}
	for _, requirement := range c.Providers {
		address := requirement.TerraformAddress
		if p.engine == "opentofu" {
			address = requirement.OpenTofuAddress
		}
		if requirement.AddressEvidence != contracts.Declared && requirement.AddressEvidence != contracts.Inferred {
			return closureError("module %s has an unresolved provider address", module)
		}
		declared[requirement.Name] = true
		if address == builtinProvider {
			if requirement.Version != nil {
				return closureError("module %s declares a version for the built-in provider", module)
			}
			continue
		}
		if _, ok := p.providers[address]; !ok {
			return closureError("module %s needs missing provider %s", module, address)
		}
		p.requirements[address] = append(p.requirements[address], requirement.Requirement(module))
	}

	for _, configured := range c.ProviderConfigurations {
		if !declared[configured.Name] {
			return closureError("module %s configures undeclared provider %q", module, configured.Name)
		}
	}
	for _, r := range c.Resources {
		provider, _, _ := strings.Cut(r.Type, "_")
		if r.Provider == nil && (r.Type == "terraform_data" || r.Type == "terraform_remote_state") {
			// A user-declared mapping takes precedence if present.
			if !declared[provider] {
				continue
			}
		}
		if r.Provider != nil {
			provider, _, _ = strings.Cut(r.Provider.Address, ".")
		}
		if !declared[provider] {
			return closureError("module %s uses undeclared provider %q in %s", module, provider, r.Address)
		}
	}
	for _, child := range c.ModuleCalls {
		for _, binding := range child.Providers {
			parent, _, _ := strings.Cut(binding.Parent.Address, ".")
			if !declared[parent] {
				return closureError("module %s passes undeclared provider %q to %s", module, parent, child.Name)
			}
		}
	}
	return nil
}

func (p projection) checkProviderSelection() error {
	addresses := make([]string, 0, len(p.requirements))
	for address := range p.requirements {
		addresses = append(addresses, address)
	}
	slices.Sort(addresses)
	for _, address := range addresses {
		selected := p.providers[address]
		result, err := contracts.AnalyzeProviderConstraints(contracts.ConstraintQuery{
			ProviderAddress: address, Requirements: p.requirements[address],
			Versions:             []contracts.ProviderVersion{{Version: selected.Manifest.Version, Platforms: p.targets}},
			CompleteRequirements: true, CompleteCatalog: true,
		})
		if err != nil || result.Status != contracts.ConstraintMatch {
			return closureError("selected provider %s does not satisfy all module requirements", address)
		}
	}
	return nil
}

func exactString(expr *contracts.Expression) (string, bool) {
	var value *string
	if expr == nil || expr.Evidence != contracts.Declared || json.Unmarshal(expr.Literal, &value) != nil || value == nil {
		return "", false
	}
	return *value, true
}

func closureError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrClosure, fmt.Sprintf(format, args...))
}

// ReleaseIDs returns the generated order-independent inventory of exact
// releases to expose when creating an isolated catalog for this install set.
func (m Manifest) ReleaseIDs() []string {
	ids := make([]string, 0, len(m.Releases))
	for _, r := range m.Releases {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	return ids
}
