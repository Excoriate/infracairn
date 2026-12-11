package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/providerschema"
)

func providerCommand(args []string) (invocation, *failure) {
	const syntax = "Usage: infracairn provider schema | compare | record-schema. Run infracairn help for arguments."
	if len(args) == 0 {
		return invocation{}, usage(syntax)
	}
	if args[0] == "record-schema" {
		return recordProviderSchema(args[1:])
	}
	flags := recognizer("provider " + args[0])
	id := flags.String("id", "", "")
	var scope catalog.ProviderSchemaScope
	flags.StringVar(&scope.OS, "os", "", "")
	flags.StringVar(&scope.Arch, "arch", "", "")
	flags.StringVar(&scope.Engine, "engine", "", "")
	flags.StringVar(&scope.EngineVersion, "engine-version", "", "")
	if err := flags.Parse(args[1:]); err != nil {
		return invocation{}, usage(syntax)
	}
	query := url.Values{}
	if scope != (catalog.ProviderSchemaScope{}) {
		if !scope.Validate() {
			return invocation{}, usage("Provide a platform, engine and exact engine version as a single scope.")
		}
		query.Set("os", scope.OS)
		query.Set("arch", scope.Arch)
		query.Set("engine", scope.Engine)
		query.Set("engine_version", scope.EngineVersion)
	}
	switch args[0] {
	case "schema":
		if flags.NArg() != 0 || !releaseIDPattern.MatchString(*id) {
			return invocation{}, usage(syntax)
		}
		call := get("/api/v1/releases/"+*id+"/provider-schema", query, arrayField("schemas", func(v any) bool {
			m, ok := v.(map[string]any)
			return ok && m["release_id"] == *id && stringFields(v, "schema_sha256", "archive_sha256", "source") &&
				(len(query) == 0 || matchesProviderScope(m, scope))
		}))
		if len(query) != 0 {
			call.responseLimit = 41 << 20
		}
		return call, nil
	case "compare":
		before, after := flags.Arg(0), flags.Arg(1)
		if *id != "" || flags.NArg() != 2 || len(query) == 0 || !releaseIDPattern.MatchString(before) ||
			!releaseIDPattern.MatchString(after) || before == after {
			return invocation{}, usage(syntax)
		}
		query.Set("before", before)
		query.Set("after", after)
		return get("/api/v1/provider-schema/compare", query, func(v any) bool {
			m, ok := v.(map[string]any)
			return ok && m["before_release_id"] == before && m["after_release_id"] == after &&
				matchesProviderScope(m, scope) && arrayField("changes", func(change any) bool {
				return stringFields(change, "path", "severity", "kind", "message")
			})(v)
		}), nil
	default:
		return invocation{}, usage(syntax)
	}
}

func matchesProviderScope(m map[string]any, scope catalog.ProviderSchemaScope) bool {
	return m["os"] == scope.OS && m["arch"] == scope.Arch &&
		m["engine"] == scope.Engine && m["engine_version"] == scope.EngineVersion
}

func recordProviderSchema(args []string) (invocation, *failure) {
	flags := recognizer("provider record-schema")
	file := flags.String("file", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 || !releaseIDPattern.MatchString(flags.Arg(0)) || *file == "" {
		return invocation{}, usage("Usage: infracairn provider record-schema --file <envelope.json> <release-id>")
	}
	data, err := readRegular(*file, providerschema.MaxSubmissionBytes, false)
	if err != nil || !json.Valid(data) {
		return invocation{}, usage("Read a bounded JSON schema observation from a regular file.")
	}
	id := flags.Arg(0)
	return invocation{method: http.MethodPost, path: "/api/v1/releases/" + id + "/provider-schema",
		body: bytes.NewReader(data), mediaType: "application/json",
		recovery: "Run infracairn provider schema --id " + id + " and inspect the exact scope and digests before retrying.",
		validate: func(v any) bool {
			m, ok := v.(map[string]any)
			_, recorded := m["recorded"].(bool)
			digest, digestOK := m["schema_sha256"].(string)
			return ok && recorded && m["release_id"] == id && digestOK && releaseIDPattern.MatchString(digest)
		}}, nil
}
