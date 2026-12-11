export type Kind = "module" | "provider" | "mirror"
export type Role = "admin" | "namespace_admin" | "publisher" | "approver" | "reader" | "evidence" | "deployment_reporter"
export interface Identity {
  actor: string
  roles: Role[]
  namespaces?: string[]
  oidc?: boolean
  mirror_sync?: boolean
  vcs?: boolean
  recovery?: boolean
}

export function can(identity: Identity | undefined, capability: Role, namespace?: string): boolean {
  if (identity?.roles.includes("admin")) return true
  return Boolean(identity?.roles.includes(capability) && (namespace === undefined || identity.namespaces?.includes(namespace)))
}

export interface Address {
  kind: Kind
  origin?: string
  namespace: string
  name: string
  system?: string
}

export interface Artifact {
  filename: string
  sha256: string
  size: number
}

export interface Platform {
  os: string
  arch: string
  archive: Artifact
}

export interface Package {
  address: Address
  latest: { id: string; version: string; summary?: string; title?: string }
  public: boolean
}

export interface Release {
  id: string
  manifest_sha256: string
  manifest: Address & {
    version: string
    title?: string
    summary?: string
    readme?: string
    repository?: string
    source_commit?: string
    archive?: Artifact
    platforms?: Platform[]
    protocols?: string[]
    signing_key?: { key_id: string; fingerprint: string }
    contract?: Contract
  }
  state: "candidate" | "active" | "revoked"
  created_at: string
  published_at?: string
  deprecation?: string
  revocation?: string
  publisher: string
  public: boolean
  evidence?: TestEvidence[]
}

export interface TestEvidence {
  profile: string
  candidate_sha256: string
  prior_sha256?: string
  lock_sha256: string
  fixture_sha256: string
  engine: string
  engine_version: string
  target: string
  test_kind: string
  run_id: string
  actor: string
  result: "pass" | "fail" | "unknown"
  observed_at: string
  expires_at: string
}

export interface AuditEvent {
  id: string
  namespace: string
  release_id?: string
  actor: string
  action: string
  reason?: string
  time: string
}

export interface Source { file: string; line: number; column?: number }
interface Reference { address: string; source?: Source }

export interface Expression {
  evidence: string
  literal?: unknown
  text?: string
  source?: Source
  references?: Reference[]
}

export interface ValueType {
  kind: string
  element?: ValueType
  elements?: ValueType[]
  attributes?: { name: string; type: ValueType; optional: boolean; default?: Expression }[]
}

export interface Rule { condition?: Expression; message?: Expression; source: Source }

interface Declaration {
  name: string
  description?: string
  source: Source
  sensitive?: boolean
  ephemeral?: boolean
  deprecated?: string
}

export interface Input extends Declaration {
  type: ValueType
  required: boolean
  nullable: boolean
  constant?: boolean
  default?: Expression
  validations?: Rule[]
  uses?: { consumer: string; reference: Reference }[]
}

export interface Output extends Declaration {
  type?: ValueType
  type_evidence: string
  value?: Expression
  preconditions?: Rule[]
}

export interface Contract {
  schema_version: number
  inputs?: Input[]
  outputs?: Output[]
  engine_requirements?: { constraint: Expression }[]
  providers?: (Declaration & { address?: string; address_evidence: string; terraform_address?: string; opentofu_address?: string; version?: Expression; aliases?: Reference[] })[]
  provider_configurations?: (Declaration & { alias?: string })[]
  module_calls?: (Declaration & { address?: Expression; version?: Expression; count?: Expression; for_each?: Expression; providers?: Reference[] })[]
  resources?: (Declaration & { address: string; mode: string; type: string; provider?: Reference; count?: Expression; for_each?: Expression })[]
  moves?: { source: Source; from: Reference; to: Reference }[]
  indicators?: { kind: string; subject: string; source: Source }[]
  coverage?: { scope: string; files?: string[]; limitations?: string[] }
}

export interface Change {
  kind: string
  severity: "breaking" | "review" | "additive"
  subject: string
  message: string
  before?: Source
  after?: Source
  before_value?: string
  after_value?: string
}

export function coordinate(address: Address): string {
  return [address.namespace, address.name, address.system].filter(Boolean).join("/")
}

export function addressKey(address: Address): string {
  return `${address.kind}:${address.origin ?? ""}/${coordinate(address)}`
}

export function kindLabel(kind: Kind): string {
  return kind === "module" ? "Module" : kind === "provider" ? "Provider" : "Provider mirror"
}

export function releaseURL(id: string): string {
  return `/releases/${encodeURIComponent(id)}`
}

export function versionQuery(address: Address): string {
  const values = new URLSearchParams({ kind: address.kind, namespace: address.namespace, name: address.name })
  if (address.origin) values.set("origin", address.origin)
  if (address.system) values.set("system", address.system)
  return `/api/v1/releases?${values}`
}

export function previousPublishedRelease(versions: readonly Release[], releaseID: string): Release | undefined {
  const index = versions.findIndex((version) => version.id === releaseID)
  return index < 0 ? undefined : versions.slice(index + 1).find((version) => version.state === "active")
}

export function exactAddress(address: Address, registry: string): string {
  return `${address.kind === "mirror" ? address.origin ?? registry : registry}/${coordinate(address)}`
}

export function safeLink(input?: string): string | undefined {
  if (!input) return
  try {
    const url = new URL(input)
    if ((url.protocol === "https:" || url.protocol === "http:") && !url.username && !url.password) return url.href
  } catch { /* Unknown or invalid URLs render as text. */ }
}

export function sourceURL(manifest: Release["manifest"], source: Source): string | undefined {
  const repo = safeLink(manifest.repository)
  if (!repo || !manifest.source_commit || !/^[a-f0-9]{7,64}$/i.test(manifest.source_commit)) return
  const url = new URL(repo)
  if (url.hostname !== "github.com" && url.hostname !== "gitlab.com") return
  const file = source.file.split("/")
  if (file.some((part) => !part || part === "." || part === "..")) return
  const prefix = url.hostname === "github.com" ? "blob" : "-/blob"
  url.search = ""
  url.hash = `L${source.line}`
  url.pathname = `${url.pathname.replace(/(?:\.git)?\/$|\.git$/g, "")}/${prefix}/${manifest.source_commit}/${file.map(encodeURIComponent).join("/")}`
  return url.href
}
