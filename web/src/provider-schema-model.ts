export interface SchemaContext {
  os: string
  arch: string
  engine: string
  engine_version: string
}

export interface SchemaType {
  kind: string
  element?: SchemaType
  fields?: Record<string, SchemaType>
  tuple?: SchemaType[]
  optional_fields?: string[]
}

export interface SchemaAttribute {
  type?: SchemaType
  nested_type?: { nesting_mode: string; attributes?: Record<string, SchemaAttribute> }
  description?: string
  required?: boolean
  optional?: boolean
  computed?: boolean
  sensitive?: boolean
  write_only?: boolean
  deprecated?: boolean
}

export interface SchemaBlock {
  attributes?: Record<string, SchemaAttribute>
  block_types?: Record<string, { nesting_mode: string; min_items?: number; max_items?: number; block?: SchemaBlock }>
  description?: string
  deprecated?: boolean
}

export interface SchemaDeclaration { version?: number; block?: SchemaBlock }

export interface ProjectionSummary extends SchemaContext {
  release_id: string
  source: string
  archive_sha256: string
  format_version: string
  schema_sha256: string
  actor?: string
  observed_at?: string
}

export interface ProviderProjection extends ProjectionSummary {
  version: string
  provider: SchemaDeclaration | null
  resource_schemas: Record<string, SchemaDeclaration> | null
  data_source_schemas: Record<string, SchemaDeclaration> | null
  ephemeral_resource_schemas: Record<string, SchemaDeclaration> | null
  unprojected_sections?: string[]
}

export interface SchemaChange {
  path: string
  kind: string
  severity: string
  message: string
}

export interface SchemaComparison extends SchemaContext {
  before_release_id: string
  after_release_id: string
  source: string
  changes: SchemaChange[] | null
  unknown_sections: string[] | null
  truncated: boolean
}

export const contextFields = ["os", "arch", "engine", "engine_version"] as const

export function contextKey(context: SchemaContext): string {
  return contextFields.map((key) => context[key]).join("/")
}

export function contextLabel(context: SchemaContext): string {
  const engine = context.engine === "opentofu" ? "OpenTofu" : context.engine === "terraform" ? "Terraform" : context.engine
  return `${context.os}/${context.arch} · ${engine} ${context.engine_version}`
}
