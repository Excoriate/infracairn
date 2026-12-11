package contracts

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDiffFindsChangesAcrossARealRoundTrip(t *testing.T) {
	before := analyze(t, "before.tf", `
terraform {
  required_version = ">= 1.7.0"
  required_providers {
     aws = { source = "hashicorp/aws", version = "~> 5.0", configuration_aliases = [aws.primary] }
  }
}

variable "req" {
  default = "value"
}

variable "zone" {
  type = object({
    name = optional(string)
    public = optional(bool, true)
    setting = object({ level = number })
  })
  validation {
    condition = var.zone.setting.level > 0
    error_message = "Supply a positive level."
  }
}

variable "legacy" {}

output "legacy" {
  value = var.legacy
}

output "settings" {
  type  = object({ public = bool })
  value = var.zone
}

module "network" {
  source    = "./modules/network"
  providers = { aws.primary = aws.primary }
}

resource "aws_vpc" "new" {}

moved {
  from = aws_vpc.old
  to = aws_vpc.new
}
`)
	after := analyze(t, "after.tf", `
terraform {
  required_version = ">= 1.8.0"
  required_providers {
     aws = { source = "hashicorp/aws", version = "~> 6.0", configuration_aliases = [aws.secondary] }
  }
}

variable "req" {}

variable "zone" {
  type = object({
    name = string
    public = optional(bool, false)
    setting = object({ level = number, id = string })
  })
  validation {
    condition = var.zone.setting.level > 10
    error_message = "Supply a level above ten."
  }
}

variable "added" { default = false }

output "settings" {
  type  = object({ enabled = bool })
  value = var.zone
}

module "network" {
  source    = "./modules/network"
  providers = { aws.secondary = aws.primary }
}

resource "aws_vpc" "new" {}
`)

	changes := Diff(wireRoundTrip(t, before), wireRoundTrip(t, after))
	want := map[string]Severity{
		"input.added var.added":                        Additive,
		"input.required var.req":                       Breaking,
		"input.removed var.legacy":                     Breaking,
		"input.validation var.zone":                    Review,
		"input.field_optional var.zone.name":           Breaking,
		"input.field_default var.zone.public":          Review,
		"input.field_required var.zone.setting.id":     Breaking,
		"output.removed output.legacy":                 Breaking,
		"output.field_removed output.settings.public":  Breaking,
		"output.field_added output.settings.enabled":   Review,
		"provider.constraint provider.aws":             Review,
		"provider.aliases provider.aws":                Review,
		"module.providers module.network":              Review,
		"engine.constraint terraform.required_version": Review,
		"move.removed aws_vpc.old":                     Review,
	}
	if len(changes) != len(want) {
		t.Fatalf("got %d changes, want %d: %#v", len(changes), len(want), changes)
	}
	for _, change := range changes {
		key := change.Kind + " " + change.Subject
		if change.Severity != want[key] || change.Message == "" {
			t.Errorf("unexpected change: %#v", change)
		}
		if change.Before == nil && change.After == nil {
			t.Errorf("missing source for %s", key)
		}
		delete(want, key)
	}
	if len(want) > 0 {
		t.Errorf("missing changes: %#v", want)
	}
}

func TestDiffDoesNotTreatPresentationOrLocationsAsContractChanges(t *testing.T) {
	before := analyze(t, "old.tf", `
variable "service" {
  type = string
  default = "web"
  validation {
    condition = length(var.service) < 10
    error_message = "Old message."
  }
}
`)
	after := analyze(t, "new.tf", `
variable "service" {
  default = "web"
  type = string
  validation {
    condition = length( var.service )<10
    error_message = "Clarified message."
  }
}
`)
	changes := Diff(before, after)
	if len(changes) != 0 {
		t.Fatalf("presentation-only edits produced changes: %#v", changes)
	}
	unknown := after
	unknown.SchemaVersion = SchemaVersion + 1
	changes = Diff(before, unknown)
	if len(changes) != 1 || changes[0].Kind != "coverage.schema" || changes[0].Severity != Review {
		t.Fatalf("unsupported schemas appeared comparable: %#v", changes)
	}
}

func TestDiffFlagsAnAddedRequiredInputAndChangesWithoutClaimingOutcome(t *testing.T) {
	before := analyze(t, "a.tf", `
variable "name" { default = "old" }
`)
	after := analyze(t, "b.tf", `
variable "name" { default = "new" }
variable "required" { type = string }
`)
	changes := Diff(before, after)
	if len(changes) != 2 || changes[0].Kind != "input.default" ||
		changes[0].Severity != Review || changes[1].Severity != Breaking ||
		changes[1].Kind != "input.added" {
		t.Fatalf("missing material changes: %#v", changes)
	}
	if strings.Contains(changes[0].Message, "replaced") {
		t.Fatal("a declared default change cannot establish replacement")
	}
}

func wireRoundTrip(t *testing.T, value Contract) Contract {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out Contract
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func FuzzAnalyze(f *testing.F) {
	f.Add([]byte(`variable "example" { type = list(object({ name = optional(string, "demo") })) }`), false)
	f.Add([]byte(`{"variable":{"example":{"type":"number","default":123}}}`), true)
	f.Add([]byte(`{"output":{"example":{"value":true}}}`), false)
	f.Fuzz(func(t *testing.T, data []byte, asJSON bool) {
		if len(data) > 4096 {
			return
		}
		filename := "module.tf"
		if asJSON {
			filename += ".json"
		}
		c, err := Analyze(map[string][]byte{filename: data})
		if err != nil {
			if c.SchemaVersion != 0 {
				t.Fatal("error returned with a partial contract")
			}
			return
		}
		if c.SchemaVersion != SchemaVersion || len(c.Coverage.Files) != 1 {
			t.Fatalf("invalid successful contract: %#v", c)
		}
		if changed := Diff(c, wireRoundTrip(t, c)); len(changed) != 0 {
			t.Fatalf("serialization changed evidence: %#v", changed)
		}
	})
}
