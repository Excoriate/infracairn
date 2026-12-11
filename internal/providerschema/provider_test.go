package providerschema

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/catalog"
)

const providerAddress = "registry.example.com/example/widget"

func providerRelease(version string, kind catalog.Kind, origin string) catalog.Release {
	m := catalog.Manifest{
		Address: catalog.Address{Kind: kind, Origin: origin, Namespace: "example", Name: "widget"},
		Version: version,
		Platforms: []catalog.Platform{{
			OS: "linux", Arch: "amd64", Archive: catalog.Artifact{SHA256: catalog.Digest([]byte(version))},
		}},
	}
	return catalog.Release{ID: m.ID(), Manifest: m, Access: catalog.Candidate}
}

func envelope(r catalog.Release, source string, schema json.RawMessage) Submission {
	p := r.Manifest.Platforms[0]
	return Submission{
		Source: source, OS: p.OS, Arch: p.Arch, ArchiveSHA256: p.Archive.SHA256,
		Engine: "terraform", EngineVersion: "1.14.6", Schema: schema,
	}
}

func standard(source, schema string) json.RawMessage {
	return json.RawMessage(`{"format_version":"1.0","provider_schemas":{"` + source + `":` + schema + `}}`)
}

func projectFixture(t *testing.T, version, body string) Projection {
	t.Helper()
	r := providerRelease(version, catalog.Provider, "")
	p, err := Project(r, "registry.example.com", envelope(r, providerAddress, standard(providerAddress, body)))
	if err != nil {
		t.Fatalf("valid fixture rejected: %v", err)
	}
	return p
}

func TestProjectBindsExactArchiveAndAllowlistedSurface(t *testing.T) {
	r := providerRelease("1.2.3", catalog.Provider, "")
	schema := json.RawMessage(`{
		"format_version":"1.19","future_top_level":[],
		"provider_schemas":{
		  "unrelated.example.com/example/widget":{"resource_schemas":{"must_not_leak":{}}},
		  "registry.example.com/example/widget":{
		   "provider":{"version":0,"block":{"description":"Configuration"}},
		   "resource_schemas":{
		     "widget_node":{"version":2,"block":{
		       "attributes":{
		         "id":{"type":"string","computed":true},
		         "password":{"type":"string","optional":true,"sensitive":true,"write_only":true,"deprecated":true,"deprecation_message":"Use the new credential input.","default":"drop-untrusted-plaintext"},
		         "options":{"nested_type":{"nesting_mode":"list","attributes":{"enabled":{"type":"bool","optional":true,"computed":true}}}},
		         "parameters":{"type":["object",{"region":"string","options":["set",["tuple",["bool","number"]]]},["region"]],"optional":true},
		         "unconstrained":{"type":"dynamic","computed":true},
		         "missing_type":{"optional":true}
		       },
		       "block_types":{"child":{"nesting_mode":"list","min_items":1,"max_items":3,"block":{}}}
		     }}
		   },
		   "data_source_schemas":{},
		   "functions":{"future_fn":{"description":"discard this body"}},
		   "future_provider_property":{"description":"also discard"}
		  }
		}}`)
	submission := envelope(r, providerAddress, schema)
	result, err := Project(r, "registry.example.com", submission)
	if err != nil {
		t.Fatal(err)
	}
	if result.ProjectionVersion != ProjectionVersion || result.ReleaseID != r.ID || result.ArchiveSHA256 != submission.ArchiveSHA256 ||
		result.SchemaSHA256 != catalog.Digest(schema) || result.Version != "1.2.3" ||
		result.EngineVersion != "1.14.6" || result.FormatVersion != "1.19" {
		t.Fatal("projection lost exact binding metadata")
	}
	if result.Provider == nil || result.Provider.Block.Description != "Configuration" ||
		result.DataSources == nil || len(result.DataSources) != 0 || result.EphemeralResources != nil {
		t.Fatal("provider and known empty/unknown sections were conflated")
	}
	resource := result.Resources["widget_node"]
	attrs := resource.Block.Attrs
	if !truth(attrs["id"].Computed) || attrs["id"].Required != nil ||
		!truth(attrs["password"].Sensitive) || !truth(attrs["password"].WriteOnly) ||
		!truth(attrs["password"].Deprecated) || attrs["password"].DeprecationMessage != "Use the new credential input." ||
		attrs["options"].Nested.Mode != "list" || !truth(attrs["options"].Nested.Attrs["enabled"].Computed) ||
		attrs["parameters"].Type.Fields["options"].Element.Tuple[1].Kind != "number" ||
		!reflect.DeepEqual(attrs["parameters"].Type.Optional, []string{"region"}) ||
		attrs["unconstrained"].Type.Kind != "dynamic" || attrs["missing_type"].Type != nil ||
		*resource.Block.Blocks["child"].Max != 3 {
		t.Fatal("projection lost the nested type, flags or block bounds")
	}
	if !reflect.DeepEqual(result.UnprojectedSections, []string{"functions", "future_provider_property"}) {
		t.Fatalf("unexpected unprojected coverage: %v", result.UnprojectedSections)
	}
	serialized, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, printable := range []string{"must_not_leak", "drop-untrusted-plaintext", "discard this body", "also discard"} {
		if bytes.Contains(serialized, []byte(printable)) {
			t.Fatal("allowlist retained an unrelated or unprojected value")
		}
	}
}

func TestProjectRejectsWrongIdentityAndMalformedCLI(t *testing.T) {
	r := providerRelease("1.2.3", catalog.Provider, "")
	base := envelope(r, providerAddress, standard(providerAddress, `{"provider":{"block":{}}}`))
	for _, trial := range []struct {
		name   string
		want   error
		change func(*Submission)
	}{
		{"digest", ErrBinding, func(in *Submission) { in.ArchiveSHA256 = strings.Repeat("0", 64) }},
		{"platform", ErrBinding, func(in *Submission) { in.Arch = "arm64" }},
		{"declared source", ErrBinding, func(in *Submission) { in.Source = "other.example.com/example/widget" }},
		{"document source", ErrBinding, func(in *Submission) { in.Schema = standard("other.example.com/example/widget", "{}") }},
		{"engine", ErrInvalid, func(in *Submission) { in.Engine = "different-engine" }},
		{"version", ErrInvalid, func(in *Submission) { in.EngineVersion = "latest" }},
		{"major", ErrInvalid, func(in *Submission) { in.Schema = bytes.Replace(in.Schema, []byte("1.0"), []byte("2.0"), 1) }},
		{"duplicate source", ErrInvalid, func(in *Submission) {
			in.Schema = standard(providerAddress, `{},"`+providerAddress+`":{}`)
		}},
		{"invalid block count", ErrInvalid, func(in *Submission) {
			in.Schema = standard(providerAddress, `{"provider":{"block":{"block_types":{"test":{"nesting_mode":"list","min_items":5,"max_items":1}}}}}`)
		}},
		{"ambiguous attr kind", ErrInvalid, func(in *Submission) {
			in.Schema = standard(providerAddress, `{"provider":{"block":{"attributes":{"test":{"type":"string","nested_type":{"nesting_mode":"single"}}}}}}`)
		}},
		{"unknown optional object field", ErrInvalid, func(in *Submission) {
			in.Schema = standard(providerAddress, `{"provider":{"block":{"attributes":{"test":{"type":["object",{},["missing"]]}}}}}`)
		}},
		{"too deep even in future fields", ErrInvalid, func(in *Submission) {
			d := strings.Repeat("[", maxJSONDepth+1) + "0" + strings.Repeat("]", maxJSONDepth+1)
			in.Schema = standard(providerAddress, `{"future":`+d+`}`)
		}},
		{"too large", ErrInvalid, func(in *Submission) { in.Schema = make([]byte, MaxSchemaBytes+1) }},
		{"trailing object", ErrInvalid, func(in *Submission) { in.Schema = append(in.Schema, []byte("{}")...) }},
	} {
		t.Run(trial.name, func(t *testing.T) {
			in := base
			trial.change(&in)
			if _, err := Project(r, "registry.example.com", in); !errors.Is(err, trial.want) {
				t.Fatalf("expected %v, got %v", trial.want, err)
			}
		})
	}
	mirror := providerRelease("1.2.3", catalog.Mirror, "registry.opentofu.org")
	source := "registry.opentofu.org/example/widget"
	m := envelope(mirror, source, standard(source, "{}"))
	m.Engine = "opentofu"
	m.EngineVersion = "1.13.9"
	if _, err := Project(mirror, "registry.example.com", m); err != nil {
		t.Fatalf("mirror upstream was rejected: %v", err)
	}
	m.Source = providerAddress
	m.Schema = standard(providerAddress, "{}")
	if _, err := Project(mirror, "registry.example.com", m); !errors.Is(err, ErrBinding) {
		t.Fatal("mirror accepted its registry delivery hostname as upstream identity")
	}
}

func TestSubmissionEnvelopeRejectsDuplicateAndUnknownFields(t *testing.T) {
	const valid = `{"source":"registry.example.com/example/widget","os":"linux","arch":"amd64","engine":"terraform","engine_version":"1.14.6","archive_sha256":"fixture","schema":{ "format_version": "1.0" }}`
	var submission Submission
	if err := json.Unmarshal([]byte(valid), &submission); err != nil || string(submission.Schema) != `{ "format_version": "1.0" }` {
		t.Fatal("valid envelope did not preserve the raw schema bytes")
	}
	for _, data := range []string{
		strings.Replace(valid, `"os":"linux",`, `"os":"linux","os":"darwin",`, 1),
		strings.Replace(valid, `"os":"linux",`, `"Os":"linux",`, 1),
		strings.Replace(valid, `"os":"linux",`, "", 1),
		strings.Replace(valid, `"os":"linux",`, `"os":"linux","arbitrary":true,`, 1),
	} {
		if err := json.Unmarshal([]byte(data), &submission); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid submission envelope was accepted: %v", err)
		}
	}
}

func TestCompareClassifiesStablePathsWithoutMakingUnknownClaims(t *testing.T) {
	before := projectFixture(t, "1.0.0", `{
	  "provider":{"version":0,"block":{"attributes":{"token":{"type":"string","optional":true}}}},
	  "resource_schemas":{
	    "widget_node":{"version":1,"block":{
	      "attributes":{
	        "legacy":{"type":"string","computed":true},
	        "labels":{"type":["object",{"a/b~c":"string"},["a/b~c"]],"optional":true},
	        "identity":{"nested_type":{"nesting_mode":"single","attributes":{"enabled":{"type":"bool","optional":true}}}},
	        "unknown":{"type":"future_type"},
	        "secret":{"type":"string","optional":true}
	      },
	      "block_types":{"children":{"nesting_mode":"list","max_items":6,"block":{}}}
	    }},
	    "remove_me":{"block":{}}
	  },
	  "data_source_schemas":{"missing_after":{"version":0}},
	  "functions":{"future":{}}
	}`)
	after := projectFixture(t, "2.0.0", `{
	  "provider":{"version":0,"block":{"attributes":{"token":{"type":"string","required":true}}}},
	  "resource_schemas":{
	    "widget_node":{"version":2,"block":{
	      "attributes":{
	        "labels":{"type":["object",{"a/b~c":"number","new":"bool"},["a/b~c","new"]],"optional":true},
	        "identity":{"nested_type":{"nesting_mode":"single","attributes":{"enabled":{"type":"bool","optional":true},"id":{"type":"string","required":true}}}},
	        "unknown":{"type":"newer_type"},
	        "secret":{"type":"string","optional":true,"write_only":true,"sensitive":true}
	      },
	      "block_types":{"children":{"nesting_mode":"list","min_items":1,"max_items":3,"block":{}}}
	    }},
	    "add_me":{"block":{}}
	  }
	}`)
	diff, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{
		"/provider/block/attributes/token/required":                                         "breaking",
		"/resource_schemas/add_me":                                                          "compatible",
		"/resource_schemas/remove_me":                                                       "breaking",
		"/resource_schemas/widget_node/version":                                             "potential",
		"/resource_schemas/widget_node/block/attributes/legacy":                             "breaking",
		"/resource_schemas/widget_node/block/attributes/labels/type/fields/a~1b~0c":         "breaking",
		"/resource_schemas/widget_node/block/attributes/labels/type/fields/new":             "compatible",
		"/resource_schemas/widget_node/block/attributes/identity/nested_type/attributes/id": "breaking",
		"/resource_schemas/widget_node/block/attributes/secret/write_only":                  "breaking",
		"/resource_schemas/widget_node/block/attributes/secret/sensitive":                   "potential",
		"/resource_schemas/widget_node/block/block_types/children/min_items":                "breaking",
		"/resource_schemas/widget_node/block/block_types/children/max_items":                "breaking",
	}
	if len(diff.Changes) != len(expected) {
		t.Fatalf("unexpected number of changes: %+v", diff.Changes)
	}
	previous := ""
	for _, change := range diff.Changes {
		if expected[change.Path] != change.Severity || change.Path < previous {
			t.Fatalf("wrong change or unstable order: %+v", change)
		}
		previous = change.Path
	}
	unknown := []string{"/data_source_schemas", "/ephemeral_resource_schemas", "/functions",
		"/resource_schemas/widget_node/block/attributes/unknown/type"}
	if !reflect.DeepEqual(diff.UnknownSections, unknown) {
		t.Fatalf("unexpected unknown coverage: %v", diff.UnknownSections)
	}
	reversed, err := Compare(after, before)
	if err != nil || len(reversed.Changes) == 0 {
		t.Fatalf("comparison is not reversible: %v", err)
	}
	control, err := Compare(before, before)
	if err != nil || len(control.Changes) != 0 || len(control.UnknownSections) == 0 {
		t.Fatal("a clean projected comparison improperly suppressed unknown coverage")
	}
	after.EngineVersion = "1.15.0"
	if _, err := Compare(before, after); !errors.Is(err, ErrScopeMismatch) {
		t.Fatal("comparison admitted another engine version")
	}
}

func TestInstalledEnginesEmitSupportedBuiltinShape(t *testing.T) {
	for name, engine := range map[string]string{"terraform": "terraform", "tofu": "opentofu"} {
		t.Run(name, func(t *testing.T) {
			binary, err := exec.LookPath(name)
			if err != nil {
				t.Skip("local engine is unavailable")
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "terraform_data" "fixture" { input = "schema probe" }`), 0600); err != nil {
				t.Fatal(err)
			}
			env := []string{}
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, "TF_") && !strings.HasPrefix(entry, "TOFU_") && !strings.HasPrefix(entry, "CHECKPOINT_DISABLE=") {
					env = append(env, entry)
				}
			}
			env = append(env, "TF_IN_AUTOMATION=true", "TF_CLI_CONFIG_FILE="+os.DevNull, "CHECKPOINT_DISABLE=1")
			get := func(args ...string) []byte {
				cmd := exec.CommandContext(t.Context(), binary, args...)
				cmd.Dir, cmd.Env = dir, env
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("local engine did not emit JSON: %v", err)
				}
				return out
			}
			var runtime struct {
				Version string `json:"terraform_version"`
			}
			if err := json.Unmarshal(get("version", "-json"), &runtime); err != nil {
				t.Fatal(err)
			}
			// The engine's built-in provider needs no network and no plugin.
			// Synthetic admitted metadata exercises the library binding only.
			r := providerRelease("1.0.0", catalog.Provider, "")
			r.Manifest.Namespace, r.Manifest.Name = "builtin", "terraform"
			r.ID = r.Manifest.ID()
			input := envelope(r, "terraform.io/builtin/terraform", get("providers", "schema", "-json"))
			input.Engine, input.EngineVersion = engine, runtime.Version
			projected, err := Project(r, "terraform.io", input)
			if err != nil || len(projected.Resources) == 0 || len(projected.DataSources) == 0 ||
				projected.Resources["terraform_data"].Block.Attrs["input"].Type.Kind != "dynamic" ||
				!truth(projected.DataSources["terraform_remote_state"].Block.Attrs["backend"].Required) {
				t.Fatalf("actual %s %s shape failed: %v", engine, runtime.Version, err)
			}
			t.Logf("%s %s emitted format %s with resource and data-source interfaces", engine, runtime.Version, projected.FormatVersion)
		})
	}
}
