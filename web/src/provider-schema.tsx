import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { RequestError, useResource } from "./api"
import { Loading, Message, RequestFailure, Status, Time } from "./components"
import { releaseURL } from "./model"
import type { Release } from "./model"
import { Link, useNavigation } from "./navigation"
import { contextFields, contextKey, contextLabel } from "./provider-schema-model"
import type { ProjectionSummary, ProviderProjection, SchemaAttribute, SchemaBlock, SchemaComparison, SchemaContext, SchemaDeclaration, SchemaType } from "./provider-schema-model"

const groups = [
  { field: "provider", label: "Provider configuration" },
  { field: "resource_schemas", label: "Resources" },
  { field: "data_source_schemas", label: "Data sources" },
  { field: "ephemeral_resource_schemas", label: "Ephemeral resources" },
] as const
type Group = typeof groups[number]["field"]
type Symbol = { id: string; name: string; group: Group; schema: SchemaDeclaration }
type SetQuery = (changes: Record<string, string | undefined>, replace?: boolean) => void
const pageSize = 40

function schemaURL(id: string, query: URLSearchParams, changes: Record<string, string | undefined>): string {
  const params = new URLSearchParams(query)
  params.set("tab", "schema")
  for (const [key, value] of Object.entries(changes)) {
    if (value) params.set(key, value)
    else params.delete(key)
  }
  return `${releaseURL(id)}?${params}`
}

function sorted<T>(values?: Record<string, T> | null): [string, T][] {
  return Object.entries(values ?? {}).sort(([left], [right]) => left.localeCompare(right, "en"))
}

function symbolList(projection: ProviderProjection): Symbol[] {
  const provider: Symbol[] = projection.provider
    ? [{ id: "provider", name: "Provider configuration", group: "provider", schema: projection.provider }]
    : []
  return [...provider, ...groups.flatMap(({ field }) => field === "provider" ? [] : sorted(projection[field]).map(([name, schema]) => ({
    id: `${field}:${name}`, name, group: field, schema,
  })))]
}

function typeLabel(type?: SchemaType): string {
  if (!type || type.kind === "unknown") return "Unknown type"
  return type.element ? `${type.kind}(${typeLabel(type.element)})` : type.kind
}

function typeMatches(type: SchemaType | undefined, term: string, prefix: string): boolean {
  return Boolean(type && (Object.entries(type.fields ?? {}).some(([name, field]) => {
    const path = `${prefix}.${name}`
    return path.toLowerCase().includes(term) || typeMatches(field, term, path)
  }) || (type.tuple ?? []).some((field) => typeMatches(field, term, prefix)) || typeMatches(type.element, term, prefix)))
}

function attributeMatches(attributes: SchemaBlock["attributes"], term: string, prefix: string): boolean {
  return Object.entries(attributes ?? {}).some(([name, attr]) => {
    const path = prefix ? `${prefix}.${name}` : name
    return path.toLowerCase().includes(term) || typeMatches(attr.type, term, path) || attributeMatches(attr.nested_type?.attributes, term, path)
  })
}

function blockMatches(block: SchemaBlock | undefined, term: string, prefix = ""): boolean {
  return Boolean(block && (attributeMatches(block.attributes, term, prefix) || Object.entries(block.block_types ?? {}).some(([name, nested]) => {
    const path = prefix ? `${prefix}.${name}` : name
    return path.toLowerCase().includes(term) || blockMatches(nested.block, term, path)
  })))
}

function hasTypeFields(type?: SchemaType): boolean {
  return Boolean(type && (Object.keys(type.fields ?? {}).length || type.tuple?.length || hasTypeFields(type.element)))
}

function NestedTypeFields({ type }: { type: SchemaType }) {
  const [open, setOpen] = useState(false)
  if (!hasTypeFields(type)) return null
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Show nested type</summary>{open && <TypeFields type={type} />}
  </details>
}

function TypeFields({ type }: { type: SchemaType }) {
  const [limit, setLimit] = useState(pageSize)
  if (type.element) return <TypeFields type={type.element} />
  const fields = sorted(type.fields)
  const tuple = type.tuple ?? []
  if (!fields.length && !tuple.length) return null
  return <>
    {tuple.length > 0 && <ol className="shape shape--positions">{tuple.slice(0, limit).map((child, idx) => <li key={idx}><code>{typeLabel(child)}</code><NestedTypeFields type={child} /></li>)}</ol>}
    {fields.length > 0 && <dl className="shape">{fields.slice(0, limit).map(([field, child]) => <div key={field}>
    <dt><code>{field}</code><span>{typeLabel(child)}{type.optional_fields?.includes(field) && " · optional"}</span></dt>
    <dd><NestedTypeFields type={child} /></dd>
    </div>)}</dl>}
    {limit < fields.length + tuple.length && <button className="schema-more" onClick={() => setLimit(limit + pageSize)}>Show more type fields</button>}
  </>
}

function AttributeRecord({ name, attribute }: { name: string; attribute: SchemaAttribute }) {
  const [open, setOpen] = useState(false)
  const nested = attribute.nested_type
  const modes = [attribute.required && "Required", attribute.optional && "Optional", attribute.computed && "Computed"].filter(Boolean).join(" · ") || "Mode unreported"
  return <details className="contract-record schema-member" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary><code>{name}</code><span><code>{nested ? `${nested.nesting_mode} object` : typeLabel(attribute.type)}</code><span>{modes}</span></span></summary>
    {open && <div className="contract-record__body">
      {(attribute.sensitive || attribute.write_only || attribute.deprecated) && <div className="inline-status">
        {attribute.sensitive && <Status>Marked sensitive</Status>}{attribute.write_only && <Status>Write-only</Status>}{attribute.deprecated && <Status tone="warning">Deprecated</Status>}
      </div>}
      {attribute.description && <p className="schema-description">{attribute.description}</p>}
      {nested ? <BlockFields block={{ attributes: nested.attributes }} /> : attribute.type && <TypeFields type={attribute.type} />}
      {!nested && !attribute.description && !hasTypeFields(attribute.type) && !(attribute.sensitive || attribute.write_only || attribute.deprecated) && <p className="muted">No further details reported.</p>}
    </div>}
  </details>
}

function BlockRecord({ name, nested }: { name: string; nested: NonNullable<SchemaBlock["block_types"]>[string] }) {
  const [open, setOpen] = useState(false)
  return <details className="contract-record schema-member" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary><code>{name}</code><span><code>{nested.nesting_mode}</code><span>Block</span></span></summary>
    {open && <div className="contract-record__body">
      {(nested.min_items !== undefined || nested.max_items !== undefined) && <p className="inline-status">
        {nested.min_items !== undefined && <span>Minimum items · <code>{nested.min_items}</code></span>}
        {nested.max_items !== undefined && <span>Maximum items · <code>{nested.max_items}</code></span>}
      </p>}
      <BlockFields block={nested.block} />
    </div>}
  </details>
}

function BlockFields({ block }: { block?: SchemaBlock }) {
  const [limit, setLimit] = useState(pageSize)
  if (!block) return <p className="muted">The document did not report this block shape.</p>
  const attributes = sorted(block.attributes)
  const nestedBlocks = sorted(block.block_types)
  const nestedLimit = Math.max(0, limit - attributes.length)
  const total = attributes.length + nestedBlocks.length
  return <div className="schema-block">
    {block.description && <p className="schema-description">{block.description}</p>}
    {block.deprecated && <Status tone="warning">Deprecated block</Status>}
    {!total && <p className="muted">No attributes or nested blocks reported.</p>}
    {attributes.slice(0, limit).map(([name, attribute]) => <AttributeRecord key={name} name={name} attribute={attribute} />)}
    {nestedBlocks.slice(0, nestedLimit).map(([name, nested]) => <BlockRecord key={name} name={name} nested={nested} />)}
    {limit < total && <button className="schema-more" onClick={() => setLimit(limit + pageSize)}>Show more block fields</button>}
  </div>
}

function Provenance({ projection }: { projection: ProjectionSummary }) {
  return <details className="coverage-files schema-provenance">
    <summary>Projection provenance</summary>
    <dl className="reference-list">
      <div><dt>Provider source</dt><dd><code>{projection.source}</code></dd></div>
      <div><dt>Recorded context</dt><dd><code>{contextLabel(projection)}</code></dd></div>
      <div><dt>Archive SHA-256</dt><dd><code className="digest">{projection.archive_sha256}</code></dd></div>
      <div><dt>Schema document SHA-256</dt><dd><code className="digest">{projection.schema_sha256}</code></dd></div>
      <div><dt>CLI document format</dt><dd><code>{projection.format_version}</code></dd></div>
      {projection.actor && <div><dt>Recorded by</dt><dd>{projection.actor}</dd></div>}
      {projection.observed_at && <div><dt>Recorded at</dt><dd><Time date={projection.observed_at} /></dd></div>}
    </dl>
  </details>
}

function SchemaBrowser({ projection, query, href, setQuery }: {
  projection: ProviderProjection; query: URLSearchParams; href: (changes: Record<string, string | undefined>) => string; setQuery: SetQuery
}) {
  const search = query.get("q") ?? ""
  const group = groups.find(({ field }) => field === query.get("kind"))
  const symbol = query.get("symbol")
  const [term, setTerm] = useState(search)
  const [limit, setLimit] = useState(pageSize)
  const heading = useRef<HTMLHeadingElement>(null)
  const symbols = useMemo(() => symbolList(projection), [projection])
  const matches = useMemo(() => {
    const needle = search.toLowerCase()
    return symbols.filter((item) => (!group || item.group === group.field) && (!needle || item.name.toLowerCase().includes(needle) || blockMatches(item.schema.block, needle)))
  }, [group, search, symbols])
  const chosen = symbol ? symbols.find((item) => item.id === symbol) : matches[0]
  const knownEmpty = group && projection[group.field] && !symbols.some((item) => item.group === group.field)
  const unreported = groups.filter(({ field }) => projection[field] == null)

  useEffect(() => { setTerm(search); setLimit(pageSize) }, [group, search])
  useEffect(() => { if (symbol) heading.current?.focus() }, [symbol])

  return <div className="schema-browser">
    <aside className="schema-index" aria-label="Provider schema symbols">
      <form className="schema-filters" onSubmit={(event) => { event.preventDefault(); setQuery({ q: term.trim() || undefined, symbol: undefined }) }}>
        <label>Declaration kind<select value={group?.field ?? ""} onChange={(event) => setQuery({ kind: event.target.value || undefined, symbol: undefined })}>
          <option value="">All declarations</option>{groups.map(({ field, label }) => <option key={field} value={field}>{label}</option>)}
        </select></label>
        <label>Find a declaration or field<input type="search" value={term} maxLength={256} onChange={(event) => setTerm(event.target.value)} /></label>
        <div className="operator-facts"><button type="submit">Filter schema</button>{search && <button type="button" className="button-text" onClick={() => setQuery({ q: undefined, symbol: undefined })}>Clear search</button>}</div>
      </form>
      <p className="quiet-label" role="status">{matches.length} {matches.length === 1 ? "declaration" : "declarations"}{matches.length > limit && ` · showing ${limit}`}</p>
      {matches.length > 0 && <ul aria-label="Matching declarations" className="schema-symbols">
        {matches.slice(0, limit).map((item) => <li key={item.id}><Link href={href({ symbol: item.id })} stay aria-current={item.id === chosen?.id ? "true" : undefined}>
          <code>{item.name}</code>{item.group !== "provider" && <span>{groups.find(({ field }) => field === item.group)?.label}</span>}
        </Link></li>)}
      </ul>}
      {matches.length > limit && <button className="schema-more" onClick={() => setLimit(limit + pageSize)}>Show more declarations</button>}
    </aside>
    <div className="schema-selection">
      {chosen ? <section aria-labelledby="schema-declaration" key={chosen.id}>
        <div className="schema-declaration-heading"><h3 id="schema-declaration" className="coordinate" tabIndex={-1} ref={heading}>{chosen.name}</h3>
          {chosen.schema.version !== undefined && <span className="quiet-label">Schema revision · <code>{chosen.schema.version}</code></span>}</div>
        <BlockFields block={chosen.schema.block} />
      </section> : <Message title={symbol ? "Declaration unavailable in this projection" : group && projection[group.field] == null ? "Section unreported" : knownEmpty ? "No declarations in this section" : "No matching declarations"}>
        <p>{symbol ? "Select a declaration from the recorded schema." : group && projection[group.field] == null
          ? "The selected schema document did not report this section." : knownEmpty ? "The selected schema document reported an empty section."
          : "Try a different search or declaration kind."}</p>
      </Message>}
      {(unreported.length > 0 || projection.unprojected_sections?.length) ? <section className="schema-coverage" aria-labelledby="provider-schema-coverage">
        <h3 id="provider-schema-coverage">Projection coverage</h3>
        {unreported.length > 0 && <p>Unreported sections · {unreported.map(({ label }) => label).join(", ")}</p>}
        {projection.unprojected_sections?.length ? <p>Outside this projection · <code>{projection.unprojected_sections.join(", ")}</code></p> : null}
      </section> : null}
    </div>
  </div>
}

function CompareSchemas({ release, related, versionsPending, versionsError, retryVersions, projection, query, setQuery }: {
  release: Release; related: Release[]; versionsPending: boolean; versionsError?: Error; retryVersions: () => void;
  projection: ProjectionSummary; query: URLSearchParams; setQuery: SetQuery
}) {
  const [refresh, setRefresh] = useState(0)
  const requested = query.get("before")
  const position = related.findIndex((entry) => entry.id === release.id)
  const older = position === -1 ? undefined : related.slice(position + 1).find((entry) => entry.state === "active")
  const alternatives = related.filter((entry) => entry.id !== release.id && entry.state !== "revoked")
  const baseline = requested ? alternatives.find((entry) => entry.id === requested) : older
  const baselineID = baseline?.id
  const [limit, setLimit] = useState(pageSize)
  useEffect(() => {
    if (!requested && baselineID) setQuery({ before: baselineID }, true)
  }, [baselineID, requested, setQuery])
  useEffect(() => { setLimit(pageSize) }, [baselineID, projection])
  const params = new URLSearchParams({ after: release.id })
  if (baselineID) params.set("before", baselineID)
  for (const field of contextFields) params.set(field, projection[field])
  const result = useResource<SchemaComparison>(baselineID ? `/api/v1/provider-schema/compare?${params}` : undefined, refresh)
  const issue = result.error
  const unavailable = issue instanceof RequestError && (issue.status === 404 || issue.status === 422 || issue.code.includes("scope_mismatch"))
  const data = result.data
  const matches = data && data.before_release_id === baselineID && data.after_release_id === release.id && data.source === projection.source && contextKey(data) === contextKey(projection)
  const changes = matches ? data.changes ?? [] : []
  const unknown = matches ? data.unknown_sections ?? [] : []
  const severity: Record<string, { label: string; tone: "danger" | "warning" | "neutral" | "positive" }> = {
    breaking: { label: "Breaking", tone: "danger" }, potential: { label: "Potentially breaking", tone: "warning" },
    unknown: { label: "Unknown", tone: "warning" }, compatible: { label: "Compatible change", tone: "positive" },
    info: { label: "Informational", tone: "neutral" },
  }
  if (versionsPending) return <Loading>Loading comparison versions…</Loading>
  if (versionsError) return <RequestFailure error={versionsError} retry={retryVersions} />
  if (!alternatives.length) return <Message title="No comparison release available"><p>This package needs a second accessible version to compare.</p></Message>
  return <section aria-labelledby="schema-comparison" className="schema-comparison">
    <div className="section-lead"><h3 id="schema-comparison">Compare provider versions</h3><p>Both documents must match the provider source, platform and exact engine version. This comparison checks the submitted static schemas.</p></div>
    <div className="compare-pair">
      <div><label htmlFor="provider-schema-baseline">Baseline version</label><select id="provider-schema-baseline" value={baselineID ?? ""} onChange={(event) => setQuery({ before: event.target.value })}>
        <option value="" disabled>Choose release</option>{alternatives.map((entry) => <option key={entry.id} value={entry.id}>{entry.manifest.version}</option>)}
      </select></div><span className="compare-arrow" aria-hidden="true">→</span>
      <div><span className="field-label">Selected version</span><code>{release.manifest.version}</code></div>
    </div>
    {!baseline && <Message title={requested ? "Baseline unavailable" : "Choose the comparison direction"}><p>Select an accessible baseline release.</p></Message>}
    {result.pending && <Loading>Comparing selected provider schemas…</Loading>}
    {issue && (unavailable ? <Message title="Matching provider schemas unavailable" action={<button onClick={() => setRefresh(refresh + 1)}>Check again</button>}>
      <p>The registry could not provide both schema documents for <strong>{contextLabel(projection)}</strong>. The compatibility of this pair remains unknown.</p>
    </Message> : <RequestFailure error={issue} retry={() => setRefresh(refresh + 1)} />)}
    {data && !matches && <Message title="Comparison context could not be verified"><p>The returned comparison did not identify this exact release pair and schema context.</p></Message>}
    {matches && <div className="schema-differences">
      <p className="compare-consequence">{changes.length ? `${changes.length} ${changes.length === 1 ? "schema change" : "schema changes"} reported${data.truncated ? " · truncated" : ""}` : "No changes reported in compared sections"}</p>
      {(unknown.length > 0 || data.truncated) && <p className="notice">{unknown.length > 0 && <>Uncompared sections · <code>{unknown.join(", ")}</code>. </>}{data.truncated && "The response reached the registry’s comparison limit."}</p>}
      <ol className="schema-changes">{changes.slice(0, limit).map((change, i) => <li key={`${change.path}:${change.kind}:${i}`}>
        <div className="operator-facts"><code>{change.path}</code><Status tone={severity[change.severity]?.tone ?? "neutral"}>{severity[change.severity]?.label ?? change.severity}</Status></div>
        <p>{change.message}</p>
      </li>)}</ol>
      {limit < changes.length && <button className="schema-more" onClick={() => setLimit(limit + pageSize)}>Show more changes</button>}
    </div>}
  </section>
}

export function ProviderSchema({ release, related, versionsPending, versionsError, retryVersions }: {
  release: Release; related: Release[]; versionsPending: boolean; versionsError?: Error; retryVersions: () => void
}) {
  const { location, navigate } = useNavigation()
  const [refresh, setRefresh] = useState(0)
  const query = location.query
  const endpoint = `/api/v1/releases/${encodeURIComponent(release.id)}/provider-schema`
  const list = useResource<{ schemas: ProjectionSummary[] }>(endpoint, refresh)
  const scopes = list.data?.schemas ?? []
  const supplied = contextFields.some((field) => query.has(field))
  const requestedContext: SchemaContext = { os: query.get("os") ?? "", arch: query.get("arch") ?? "", engine: query.get("engine") ?? "", engine_version: query.get("engine_version") ?? "" }
  const selected = supplied ? scopes.find((scope) => contextKey(scope) === contextKey(requestedContext)) : scopes[0]
  const activeKey = selected ? contextKey(selected) : ""
  const compare = query.get("view") === "compare"
  const scopeQuery = new URLSearchParams(selected ? contextFields.map((field) => [field, selected[field]]) : [])
  const document = useResource<{ schemas: ProviderProjection[] }>(selected && !compare ? `${endpoint}?${scopeQuery}` : undefined, refresh)
  const projection = document.data?.schemas.find((item) => item.release_id === release.id && contextKey(item) === activeKey &&
    item.schema_sha256 === selected?.schema_sha256 && item.archive_sha256 === selected?.archive_sha256 && item.source === selected?.source)

  const href = (changes: Record<string, string | undefined>) => schemaURL(release.id, query, changes)
  const setQuery: SetQuery = useCallback((changes, replace) => {
    const currentQuery = new URLSearchParams(window.location.search)
    navigate(schemaURL(release.id, currentQuery, changes), { stay: true, replace })
  }, [navigate, release.id])

  useEffect(() => {
    if (selected && !supplied) setQuery(Object.fromEntries(contextFields.map((field) => [field, selected[field]])), true)
  }, [selected, setQuery, supplied])

  return <section aria-labelledby="provider-schema-title">
    <div className="section-lead"><h2 id="provider-schema-title">Provider schema</h2><p>Browse a submitted CLI schema bound to an exact provider archive, platform and engine version.</p></div>
    {list.pending && <Loading>Loading provider schemas…</Loading>}
    {list.error && <RequestFailure error={list.error} retry={() => setRefresh(refresh + 1)} />}
    {list.data && !scopes.length && <Message title="No provider schema recorded"><p>No schema document was recorded for this release. Its interface and any differences remain unknown here.</p></Message>}
    {scopes.length > 0 && <>
      <div className="schema-context">
        <label>Schema context<select value={activeKey} onChange={(event) => {
          const next = scopes.find((scope) => contextKey(scope) === event.target.value)
          if (next) setQuery({ ...Object.fromEntries(contextFields.map((field) => [field, next[field]])), symbol: undefined })
        }}><option value="" disabled>Choose a recorded context</option>
          {scopes.map((scope) => <option key={contextKey(scope)} value={contextKey(scope)}>{contextLabel(scope)}</option>)}
        </select></label>
        {selected && <Provenance projection={selected} />}
      </div>
      {!selected ? <Message title="Requested schema context unavailable"><p>Choose an observed platform and engine context for this release.</p></Message> : <>
        <nav className="tab-strip schema-tabs" aria-label="Provider schema views">
          <Link href={href({ view: undefined })} stay aria-current={!compare ? "page" : undefined}>Browse declarations</Link>
          <Link href={href({ view: "compare" })} stay aria-current={compare ? "page" : undefined}>Compare versions</Link>
        </nav>
        {compare ? <CompareSchemas release={release} related={related} versionsPending={versionsPending} versionsError={versionsError} retryVersions={retryVersions} projection={selected} query={query} setQuery={setQuery} /> : <>
          {document.pending && <Loading>Loading selected schema…</Loading>}
          {document.error && <RequestFailure error={document.error} retry={() => setRefresh(refresh + 1)} />}
          {document.data && !projection && <Message title="Selected schema document unavailable" action={<button onClick={() => setRefresh(refresh + 1)}>Check again</button>}>
            <p>The registry did not return a document that matches the selected archive and context. This schema remains unknown here.</p>
          </Message>}
          {projection && <SchemaBrowser key={activeKey} projection={projection} query={query} href={href} setQuery={setQuery} />}
        </>}
      </>}
    </>}
  </section>
}
