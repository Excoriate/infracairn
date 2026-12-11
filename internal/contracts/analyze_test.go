package contracts

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestAnalyzeTerraformModule(t *testing.T) {
	files := map[string][]byte{
		"main.tf": []byte(`
terraform {
  required_version = ">= 1.8"
  required_providers {
    aws = {
      source                = "hashicorp/aws"
      version               = "~> 5.0"
      configuration_aliases = [aws.replica]
    }
    private = {
      source = "modules.example.com/acme/private"
    }
  }
}

variable "network" {
  description = "Network features"
  type = list(object({
    name = string
    endpoint = optional(object({ enabled = optional(bool, true) }), {})
  }))
  default = []
  nullable = false

  validation {
    condition     = length(var.network) < 10
    error_message = "Use fewer than ten networks."
  }
}

variable "secret" {
  type = object({ value = optional(string, "fake-nested-secret") })
  sensitive = true
  default = { value = "fake-sensitive-default" }
  validation {
    condition     = var.secret.value != "fake-sensitive-condition"
    error_message = "fake-sensitive-rule"
  }
}

variable "domain" {}

provider "aws" {
  alias = "replica"
}

module "security" {
  source    = "example.com/acme/security/aws"
  version   = "~> 1.0"
  for_each  = { for item in var.network : item.name => item }
  providers = { aws.replica = aws.replica }
}

resource "aws_vpc" "network" {
  provider = aws.replica
  count = length(var.network)
  tags = { Name = var.domain }
}

data "external" "check" {
  count = length(var.network)
}

output "resource_id" {
  description = "VPC identifier"
  value = aws_vpc.network[0].id
  precondition {
    condition = length(var.network) > 0
    error_message = "Expected a network."
  }
}

output "features" {
  type = object({ private = bool })
  value = { private = true }
}

output "static" {
  value = false
}

moved {
  from = aws_vpc.old["west"]
  to   = aws_vpc.network[0]
}
`),
		"examples/demo/main.tf": []byte(`output "example_only" { value = file("should-not-read") }`),
		".ignored.tf":           []byte(`this is not valid HCL`),
		"README.md":             []byte("A real module."),
	}
	got, err := Analyze(files)
	if err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != SchemaVersion || len(got.Coverage.Files) != 1 || got.Coverage.Files[0] != "main.tf" {
		t.Fatalf("unexpected scope: %#v", got.Coverage)
	}
	if len(got.Inputs) != 3 {
		t.Fatalf("expected three root inputs, got %#v", got.Inputs)
	}
	domain, network, secret := got.Inputs[0], got.Inputs[1], got.Inputs[2]
	if domain.Name != "domain" || !domain.Required || !domain.Nullable || domain.Type.Kind != "any" {
		t.Fatalf("implicit domain declaration: %#v", domain)
	}
	if network.Name != "network" || network.Required || network.Nullable || network.Type.Kind != "list" ||
		network.Source.File != "main.tf" || network.Source.Line != 16 || string(network.Default.Literal) != "[]" {
		t.Fatalf("network contract: %#v", network)
	}
	endpoint := network.Type.Element.Attributes[0]
	if endpoint.Name != "endpoint" || !endpoint.Optional || !endpoint.Type.Attributes[0].Optional ||
		string(endpoint.Type.Attributes[0].Default.Literal) != "true" || len(network.Uses) < 3 {
		t.Fatalf("nested object defaults or source-linked usages missing: %#v", network)
	}
	if len(network.Validations) != 1 || network.Validations[0].Condition.References[0].Address != "var.network" ||
		!strings.Contains(network.Validations[0].Condition.Text, "length(var.network)") {
		t.Fatalf("validation evidence missing: %#v", network.Validations)
	}
	if secret.Default.Evidence != Redacted || secret.Type.Attributes[0].Default.Evidence != Redacted ||
		secret.Validations[0].Condition.Evidence != Redacted {
		t.Fatalf("sensitive contract contents visible: %#v", secret)
	}
	serialized, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, fake := range []string{"fake-sensitive", "fake-nested", "should-not-read"} {
		if strings.Contains(string(serialized), fake) {
			t.Fatalf("unexpected private content in the serialized contract: %s", fake)
		}
	}
	if len(got.Outputs) != 3 || got.Outputs[0].TypeEvidence != Declared ||
		got.Outputs[1].TypeEvidence != Unknown || got.Outputs[2].TypeEvidence != Inferred ||
		got.Outputs[1].Value.References[0].Address != "aws_vpc.network[*].id" {
		t.Fatalf("unexpected output evidence: %#v", got.Outputs)
	}
	var requiredVersion string
	if err := json.Unmarshal(got.EngineRequirements[0].Constraint.Literal, &requiredVersion); err != nil {
		t.Fatal(err)
	}
	if requiredVersion != ">= 1.8" || len(got.Providers) != 2 ||
		got.Providers[0].TerraformAddress != "registry.terraform.io/hashicorp/aws" ||
		got.Providers[0].OpenTofuAddress != "registry.opentofu.org/hashicorp/aws" ||
		got.Providers[0].Aliases[0].Address != "aws.replica" ||
		got.Providers[1].OpenTofuAddress != "modules.example.com/acme/private" {
		t.Fatalf("provider identity or engine constraints: %#v", got.Providers)
	}
	if len(got.ModuleCalls) != 1 || got.ModuleCalls[0].Providers[0].Local.Address != "aws.replica" ||
		got.ModuleCalls[0].ForEach.References[0].Address != "var.network" ||
		len(got.Resources) != 2 || got.Resources[0].Provider.Address != "aws.replica" ||
		len(got.Indicators) != 1 || got.Indicators[0].Kind != "external_data_source" ||
		got.Moves[0].From.Address != `aws_vpc.old["west"]` || got.Moves[0].To.Address != "aws_vpc.network[0]" {
		t.Fatalf("unexpected topology: %#v", got)
	}
}

func TestAnalyzeTerraformJSON(t *testing.T) {
	got := analyze(t, "module.tf.json", `{
	  "terraform": {
	    "required_version": ">= 1.8.0",
	    "required_providers": {
	      "aws": {"source":"hashicorp/aws","version":"~> 5.21","configuration_aliases":["aws.replica"]}
	    }
	  },
	  "variable": {
	    "settings": {
	      "type": "object({enabled = optional(bool, false)})",
	      "default": {},
	      "validation": [
	          {"condition":"${var.settings.enabled != null}","error_message":"Select a policy."}
	      ]
	    }
	  },
	  "output": {"observation":{"value":"${var.settings.enabled}"}},
	  "module": {"suffix":{"source":"./modules/suffix","providers":{"aws.replica":"aws.replica"}}},
	  "resource": {"aws_vpc":{"sample":{"provider":"aws.replica","count":"${var.settings.enabled ? 1 : 0}"}}},
	  "moved": [{"from":"aws_vpc.old","to":"aws_vpc.sample[0]"}]
	}`)
	// The JSON string form is a declared expression, not a literal output.
	if got.Outputs[0].Value.References[0].Address != "var.settings.enabled" || got.Outputs[0].TypeEvidence != Unknown ||
		string(got.Inputs[0].Type.Attributes[0].Default.Literal) != "false" ||
		got.Providers[0].Aliases[0].Address != "aws.replica" ||
		got.ModuleCalls[0].Providers[0].Parent.Address != "aws.replica" ||
		got.Resources[0].Count.Evidence != Unknown || got.Moves[0].To.Address != "aws_vpc.sample[0]" {
		t.Fatalf("incomplete JSON evidence: %#v", got)
	}
}

func TestAnalyzeRejectsInvalidOrUnsupportedModule(t *testing.T) {
	tests := []struct {
		name  string
		files map[string][]byte
		want  error
	}{
		{"path traversal", map[string][]byte{"../main.tf": []byte(""), "main.tf": []byte("")}, ErrInvalidPath},
		{"nested only", map[string][]byte{"child/main.tf": []byte("")}, ErrNoConfiguration},
		{"override", map[string][]byte{"main_override.tf.json": []byte("{}")}, ErrUnsupportedOverride},
		{"oversize", map[string][]byte{"main.tf": make([]byte, MaxFileBytes+1)}, ErrAnalysisLimit},
		{"malformed", map[string][]byte{"main.tf": []byte(`variable "broken" { type = fake-invalid`)}, ErrInvalidConfiguration},
		{"invalid type", map[string][]byte{"main.tf": []byte(`variable "broken" { type = unknown }`)}, ErrInvalidConfiguration},
		{"duplicate", map[string][]byte{"a.tf": []byte(`variable "same" {}`), "b.tf": []byte(`variable "same" {}`)}, ErrInvalidConfiguration},
		{"malformed validation", map[string][]byte{"main.tf": []byte("variable \"a\" {\n  validation { condition = true }\n}")}, ErrInvalidConfiguration},
		{"computed nested default", map[string][]byte{"main.tf": []byte(`variable "x" { type = object({ values = optional(list(number), [for x in [1, 2] : x]) }) }`)}, ErrInvalidConfiguration},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := Analyze(test.files)
			if !errors.Is(err, test.want) || got.SchemaVersion != 0 {
				t.Fatalf("Analyze = %#v, %v; want no contract and %v", got, err, test.want)
			}
		})
	}
}

func TestAnalyzeDoesNotEvaluateExpressionsOrExposeCredentials(t *testing.T) {
	got := analyze(t, "main.tf", `
variable "ordinary" { default = file("never-open-this.txt") }
variable "computed" { default = [for n in [1, 2] : n] }
variable "negative" { default = -3 }
module "auth" { source = "git::https://example.com/acme/network?access_token=fake-hidden-token" }
module "ordinary" { source = "git::https://example.com/acme/network?ref=v1.0.0" }
output "filesystem" { value = file("never-open-this.txt") }
`)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if got.Inputs[0].Default.Evidence != Unknown || string(got.Inputs[1].Default.Literal) != "-3" ||
		got.Inputs[2].Default.Evidence != Unknown || got.Outputs[0].TypeEvidence != Unknown ||
		got.ModuleCalls[0].Address.Evidence != Redacted || got.ModuleCalls[1].Address.Evidence != Declared ||
		strings.Contains(string(encoded), "fake-hidden-token") || strings.Contains(string(encoded), "never-open-this") {
		t.Fatalf("unexpected source analysis or private content: %s", encoded)
	}
}

func analyze(t *testing.T, name, code string) Contract {
	t.Helper()
	c, err := Analyze(map[string][]byte{name: []byte(code)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
