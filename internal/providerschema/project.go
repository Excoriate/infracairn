package providerschema

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
)

var (
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}(?::[0-9]{1,5})?$`)
	formatPattern = regexp.MustCompile(`^1\.(0|[1-9][0-9]{0,8})$`)
	schemaName    = regexp.MustCompile(`^[\pL\pN_][\pL\pM\pN_.-]{0,255}$`)
)

// Project binds a published CLI schema to the exact provider package. It
// checks the claimed identity and admitted bytes, but does not attest that
// the collector executed those bytes.
func Project(release catalog.Release, registryHost string, input Submission) (Projection, error) {
	wantSource, err := sourceAddress(release, registryHost)
	if err != nil {
		return Projection{}, err
	}
	platform, present := release.Manifest.Platform(input.OS, input.Arch)
	if !present || !digestPattern.MatchString(input.ArchiveSHA256) ||
		platform.SHA256 != input.ArchiveSHA256 || input.Source != wantSource {
		return Projection{}, ErrBinding
	}
	if !catalog.ValidProviderSchemaEngine(input.Engine, input.EngineVersion) {
		return Projection{}, fmt.Errorf("%w: engine and exact version are required", ErrInvalid)
	}
	d, err := document(input.Schema)
	if err != nil {
		return Projection{}, err
	}
	format, err := shape[string](d, "format_version")
	if err != nil || !formatPattern.MatchString(format) {
		return Projection{}, fmt.Errorf("%w: support requires CLI format major version 1", ErrInvalid)
	}
	providers, err := shape[object](d, "provider_schemas")
	if err != nil || providers == nil {
		return Projection{}, fmt.Errorf("%w: provider_schemas is required", ErrInvalid)
	}
	if _, found := providers[wantSource]; !found {
		return Projection{}, ErrBinding
	}
	schema, err := shape[object](providers, wantSource)
	if err != nil {
		return Projection{}, ErrInvalid
	}
	result := Projection{
		ProjectionVersion: ProjectionVersion,
		ReleaseID:         release.ID, Version: release.Manifest.Version, Source: wantSource,
		OS: input.OS, Arch: input.Arch, ArchiveSHA256: input.ArchiveSHA256,
		Engine: input.Engine, EngineVersion: input.EngineVersion, FormatVersion: format,
		SchemaSHA256: catalog.Digest(input.Schema),
	}
	if err := projectProvider(schema, &result); err != nil {
		return Projection{}, err
	}
	return result, nil
}

func sourceAddress(r catalog.Release, registryHost string) (string, error) {
	m := r.Manifest
	if r.ID != m.ID() || m.Address.Validate() != nil {
		return "", ErrBinding
	}
	switch m.Kind {
	case catalog.Mirror:
		registryHost = m.Origin
	case catalog.Provider:
	default:
		return "", ErrBinding
	}
	if !hostPattern.MatchString(registryHost) {
		return "", ErrBinding
	}
	return strings.Join([]string{registryHost, m.Namespace, m.Name}, "/"), nil
}

func projectProvider(source object, out *Projection) error {
	p := projector{budget: maxProjectionValues}
	config, err := shape[object](source, "provider")
	if err != nil {
		return err
	}
	if config != nil {
		if out.Provider, err = p.schema(config); err != nil {
			return err
		}
	}
	for scope, dst := range map[string]*map[string]*Schema{
		"resource_schemas": &out.Resources, "data_source_schemas": &out.DataSources,
		"ephemeral_resource_schemas": &out.EphemeralResources,
	} {
		group, err := shape[object](source, scope)
		if err != nil {
			return err
		}
		if *dst, err = projectMap(p.schema, group); err != nil {
			return err
		}
	}
	for key := range source {
		switch key {
		case "provider", "resource_schemas", "data_source_schemas", "ephemeral_resource_schemas":
		default:
			if schemaName.MatchString(key) {
				out.UnprojectedSections = append(out.UnprojectedSections, key)
			}
		}
	}
	slices.Sort(out.UnprojectedSections)
	return nil
}

func projectMap[T any](convert func(object) (T, error), group object) (map[string]T, error) {
	if group == nil {
		return nil, nil
	}
	result := make(map[string]T, len(group))
	for key, raw := range group {
		value, ok := raw.(object)
		if !ok || !schemaName.MatchString(key) {
			return nil, ErrInvalid
		}
		var err error
		if result[key], err = convert(value); err != nil {
			return nil, err
		}
	}
	return result, nil
}
