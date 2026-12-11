package attestation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxDocumentDepth = 32
	maxValues        = 250_000
	maxArrayItems    = 25_000
	maxObjectKeys    = 4096
	maxKeyBytes      = 512
	maxTextBytes     = 512 << 10
)

type object map[string]any

func validateDocument(format Format, input []byte, archiveDigest string) (string, error) {
	if len(input) == 0 || len(input) > MaxDocumentBytes || !utf8.Valid(input) {
		return "", ErrFormat
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	budget := maxValues
	parsed, err := readValue(decoder, 0, &budget)
	root, ok := parsed.(object)
	if err != nil || !ok {
		return "", ErrFormat
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return "", ErrFormat
	}
	switch format {
	case SLSA:
		return provenance(root, archiveDigest)
	case SPDX:
		return spdx(root)
	case CycloneDX:
		return cycloneDX(root)
	default:
		return "", ErrFormat
	}
}

func readValue(d *json.Decoder, depth int, budget *int) (any, error) {
	if depth > MaxDocumentDepth || *budget <= 0 {
		return nil, ErrFormat
	}
	(*budget)--
	token, err := d.Token()
	if err != nil {
		return nil, ErrFormat
	}
	switch token {
	case json.Delim('{'):
		result := make(object)
		for d.More() {
			if len(result) >= maxObjectKeys {
				return nil, ErrFormat
			}
			key, err := d.Token()
			name, valid := key.(string)
			if err != nil || !valid || len(name) > maxKeyBytes {
				return nil, ErrFormat
			}
			if _, duplicate := result[name]; duplicate {
				return nil, ErrFormat
			}
			result[name], err = readValue(d, depth+1, budget)
			if err != nil {
				return nil, err
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrFormat
		}
		return result, nil
	case json.Delim('['):
		result := []any{}
		for d.More() {
			if len(result) >= maxArrayItems {
				return nil, ErrFormat
			}
			value, err := readValue(d, depth+1, budget)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrFormat
		}
		return result, nil
	case json.Delim('}'), json.Delim(']'):
		return nil, ErrFormat
	}
	if text, ok := token.(string); ok && len(text) > maxTextBytes {
		return nil, ErrFormat
	}
	return token, nil
}

func provenance(root object, archiveDigest string) (string, error) {
	if !only(root, "_type", "subject", "predicateType", "predicate") ||
		text(root, "_type") != "https://in-toto.io/Statement/v1" || text(root, "predicateType") != "https://slsa.dev/provenance/v1" {
		return "", ErrFormat
	}
	subjects, ok := root["subject"].([]any)
	if !ok || len(subjects) == 0 {
		return "", ErrFormat
	}
	var match bool
	for _, value := range subjects {
		descriptor, ok := value.(object)
		if !ok || !resourceDescriptor(descriptor) {
			return "", ErrFormat
		}
		digests, ok := descriptor["digest"].(object)
		if !ok || len(digests) == 0 {
			return "", ErrFormat
		}
		match = match || text(digests, "sha256") == archiveDigest
	}
	predicate, _ := root["predicate"].(object)
	build, _ := predicate["buildDefinition"].(object)
	run, _ := predicate["runDetails"].(object)
	builder, _ := run["builder"].(object)
	if !only(predicate, "buildDefinition", "runDetails") ||
		!only(build, "buildType", "externalParameters", "internalParameters", "resolvedDependencies") ||
		!absoluteURI(text(build, "buildType")) || !objectField(build, "externalParameters", true) || !objectField(build, "internalParameters", false) ||
		!objectArray(build, "resolvedDependencies", resourceDescriptor) || !only(run, "builder", "metadata", "byproducts") ||
		!only(builder, "id", "version", "builderDependencies") || !absoluteURI(text(builder, "id")) ||
		!objectField(builder, "version", false) || !objectArray(builder, "builderDependencies", resourceDescriptor) ||
		!objectField(run, "metadata", false) || !objectArray(run, "byproducts", resourceDescriptor) {
		return "", ErrFormat
	}
	if !match {
		return "", ErrBinding
	}
	return "1", nil
}

func resourceDescriptor(descriptor object) bool {
	if !only(descriptor, "name", "uri", "digest", "content", "downloadLocation", "mediaType", "annotations") ||
		!stringFields(descriptor, "name", "uri", "content", "downloadLocation", "mediaType") || !objectField(descriptor, "annotations", false) {
		return false
	}
	digests, ok := descriptor["digest"].(object)
	if _, present := descriptor["digest"]; present && (!ok || len(digests) == 0) {
		return false
	}
	for algorithm, value := range digests {
		digest, ok := value.(string)
		if !ok || algorithm == "" || len(digest) == 0 || len(digest) > 1024 || algorithm == "sha256" && !digestPattern.MatchString(digest) {
			return false
		}
	}
	return len(digests) > 0 || text(descriptor, "uri") != "" || text(descriptor, "content") != ""
}

func spdx(root object) (string, error) {
	if !only(root, "SPDXID", "annotations", "comment", "creationInfo", "dataLicense", "documentNamespace", "externalDocumentRefs",
		"hasExtractedLicensingInfos", "name", "spdxVersion", "documentDescribes", "packages", "files", "snippets", "relationships", "revieweds") ||
		text(root, "spdxVersion") != "SPDX-2.3" || text(root, "SPDXID") != "SPDXRef-DOCUMENT" || text(root, "dataLicense") != "CC0-1.0" ||
		strings.TrimSpace(text(root, "name")) == "" || !absoluteURI(text(root, "documentNamespace")) || !stringFields(root, "comment") {
		return "", ErrFormat
	}
	creation, _ := root["creationInfo"].(object)
	_, err := time.Parse(time.RFC3339, text(creation, "created"))
	if err != nil || !only(creation, "comment", "created", "creators", "licenseListVersion") ||
		!stringFields(creation, "comment", "licenseListVersion") || !stringArray(creation, "creators", true) || !stringArray(root, "documentDescribes", false) {
		return "", ErrFormat
	}
	for _, name := range []string{"annotations", "externalDocumentRefs", "hasExtractedLicensingInfos", "packages", "files", "snippets", "relationships", "revieweds"} {
		if !objectArray(root, name, nil) {
			return "", ErrFormat
		}
	}
	return "2.3", nil
}

func cycloneDX(root object) (string, error) {
	if !only(root, "$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "services",
		"externalReferences", "dependencies", "compositions", "vulnerabilities", "annotations", "formulation", "declarations", "definitions",
		"citations", "properties", "signature") || text(root, "bomFormat") != "CycloneDX" ||
		!stringFields(root, "$schema", "serialNumber") || !objectField(root, "metadata", false) || !objectField(root, "signature", false) ||
		!objectField(root, "declarations", false) || !objectField(root, "definitions", false) {
		return "", ErrFormat
	}
	version := text(root, "specVersion")
	if !slices.Contains([]string{"1.4", "1.5", "1.6", "1.7"}, version) {
		return "", ErrFormat
	}
	if raw, found := root["version"]; found {
		format, ok := raw.(json.Number)
		revision, err := format.Int64()
		if !ok || err != nil || revision < 1 {
			return "", ErrFormat
		}
	}
	for _, name := range []string{"components", "services", "externalReferences", "dependencies", "compositions", "vulnerabilities", "annotations", "formulation", "citations", "properties"} {
		if !objectArray(root, name, nil) {
			return "", ErrFormat
		}
	}
	return version, nil
}

func only(o object, names ...string) bool {
	if o == nil {
		return false
	}
	for name := range o {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

func text(o object, name string) string {
	value, _ := o[name].(string)
	return value
}

func absoluteURI(value string) bool {
	if len(value) > 4096 || strings.ContainsAny(value, " \r\n\t") {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() || u.User != nil {
		return false
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		return u.Hostname() != ""
	}
	return u.Host != "" || u.Opaque != "" || u.Path != ""
}

func objectField(o object, name string, required bool) bool {
	v, present := o[name]
	if !present {
		return !required
	}
	_, ok := v.(object)
	return ok
}

func objectArray(o object, name string, check func(object) bool) bool {
	v, present := o[name]
	if !present {
		return true
	}
	values, ok := v.([]any)
	if !ok {
		return false
	}
	for _, value := range values {
		entry, ok := value.(object)
		if !ok || check != nil && !check(entry) {
			return false
		}
	}
	return true
}

func stringFields(o object, names ...string) bool {
	for _, name := range names {
		if raw, present := o[name]; present {
			if _, ok := raw.(string); !ok {
				return false
			}
		}
	}
	return true
}

func stringArray(o object, name string, required bool) bool {
	raw, present := o[name]
	if !present {
		return !required
	}
	values, ok := raw.([]any)
	if !ok || required && len(values) == 0 {
		return false
	}
	for _, item := range values {
		value, ok := item.(string)
		if !ok || strings.TrimSpace(value) == "" {
			return false
		}
	}
	return true
}
