import type { Address, Identity, Package, Release } from "../src/model"

export const archiveDigest = "d".repeat(64)
const manifested = "a".repeat(64)
export const firstID = "e".repeat(64)
export const latestID = "f".repeat(64)
export const candidateID = "c".repeat(64)
export const moduleAddress: Address = { kind: "module", namespace: "platform", name: "network", system: "aws" }

const location = { file: "variables.tf", line: 12 }
const contract: NonNullable<Release["manifest"]["contract"]> = {
  schema_version: 1,
  inputs: [
    {
      name: "network_configuration", required: false, nullable: false, source: location,
      type: { kind: "object", attributes: [
        { name: "enable_private_endpoint", type: { kind: "bool" }, optional: true, default: { evidence: "declared", literal: true } },
        { name: "subnet_ids", type: { kind: "list", element: { kind: "string" } }, optional: false },
      ] },
      validations: [{ source: location, condition: { evidence: "declared", text: "length(var.network_configuration.subnet_ids) > 0" } }],
    },
    { name: "secret_key", sensitive: true, required: false, nullable: true, source: location, type: { kind: "string" }, default: { evidence: "redacted", literal: "must-not-render" } },
  ],
  outputs: [{ name: "vpc_id", type: { kind: "string" }, type_evidence: "inferred", source: { file: "outputs.tf", line: 7 } }],
  providers: [{ name: "aws", address: "hashicorp/aws", address_evidence: "declared", source: { file: "versions.tf", line: 3 }, version: { evidence: "declared", literal: ">= 6.25, < 7" } }],
  resources: [{ name: "core", type: "aws_vpc", address: "aws_vpc.core", mode: "managed", source: { file: "main.tf", line: 16 } }],
  moves: [{ from: { address: "aws_vpc.legacy" }, to: { address: "aws_vpc.core" }, source: { file: "moved.tf", line: 1 } }],
  coverage: { scope: "Module root", files: ["variables.tf", "outputs.tf", "versions.tf", "moved.tf"], limitations: ["Expressions requiring runtime inputs are untested."] },
}

export const release: Release = {
  id: latestID,
  manifest_sha256: manifested,
  manifest: {
    ...moduleAddress,
    title: "Network",
    version: "2.3.0",
    summary: "Private network foundations with VPC, regional subnets and endpoints.",
    readme: "Build a private network boundary with VPC routing and protected service endpoints.\n\n## Changes\n\nPrivate endpoints are now enabled by default.\n\n![External badge](https://fixture.invalid/unfetched.png)\n\n<script>never-render</script>",
    repository: "https://github.com/example/network",
    source_commit: "a1b2c3d4",
    archive: { filename: "network.zip", sha256: archiveDigest, size: 1931 },
    contract,
  },
  state: "active", public: true, publisher: "platform-release",
  created_at: "2026-03-19T13:13:52Z",
  published_at: "2026-03-20T14:00:00Z",
  evidence: [
    {
      profile: "analytics", result: "fail", candidate_sha256: archiveDigest, target: "linux_amd64", actor: "analytics-ci",
      engine: "opentofu", engine_version: "1.13.11", test_kind: "stateful", run_id: "job-274",
      prior_sha256: "b".repeat(64), fixture_sha256: "b".repeat(64), lock_sha256: "d".repeat(64),
      observed_at: "2026-03-20T14:00:00Z", expires_at: "2099-01-01T00:00:00Z",
    },
    {
      profile: "payments", result: "pass", candidate_sha256: "e".repeat(64), target: "linux_amd64", actor: "payments-ci",
      engine: "terraform", engine_version: "1.17.3", test_kind: "validate", run_id: "job-123",
      fixture_sha256: "b".repeat(64), lock_sha256: "d".repeat(64), observed_at: "2024-01-01T00:00:00Z", expires_at: "2024-01-04T00:00:00Z",
    },
    {
      profile: "bootstrap", result: "pass", candidate_sha256: archiveDigest, target: "darwin_arm64", actor: "bootstrap-ci",
      engine: "opentofu", engine_version: "1.13.11", test_kind: "validate", run_id: "job-729",
      fixture_sha256: "b".repeat(64), lock_sha256: "d".repeat(64), observed_at: "2024-01-01T00:00:00Z", expires_at: "2024-01-04T00:00:00Z",
    },
  ],
}

export const previous: Release = { ...release, id: firstID, manifest: { ...release.manifest, version: "2.2.0", source_commit: "1a1b1c1d" }, evidence: [] }
export const staged: Release = { ...release, id: candidateID, state: "candidate", manifest: { ...release.manifest, version: "2.4.0" }, evidence: [] }

export const packages: Package[] = [
  { address: moduleAddress, latest: { id: latestID, version: "2.3.0", title: "Network", summary: release.manifest.summary }, public: true },
  { address: { kind: "module", namespace: "foundations", name: "oidc", system: "github" }, latest: { id: "2".repeat(64), version: "1.3.1", summary: "Short-lived credentials for test workflows." }, public: true },
  { address: { kind: "provider", namespace: "platform", name: "fixture" }, latest: { id: "8".repeat(64), version: "1.0.0", summary: "Test provider with inspectable target packages." }, public: true },
]
export const privatePackage: Package = {
  address: { kind: "module", namespace: "restricted", name: "not-an-authorized-package", system: "aws" },
  latest: { id: "4".repeat(64), version: "1.0.0" }, public: false,
}
export const admin: Identity = { actor: "fixture-admin", roles: ["admin"] }
