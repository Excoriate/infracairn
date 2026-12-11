import { useEffect, useMemo, useRef, useState } from "react"
import { useResource } from "./api"
import { Loading, Message, RequestFailure, Status } from "./components"
import { releaseURL } from "./model"
import type { Release } from "./model"
import { Link, useNavigation } from "./navigation"
import { ReleaseMarkdown } from "./release-markdown"

interface DocumentText {
  path: string
  format: "markdown" | "text"
  text: string
  truncated: boolean
}

interface ModuleEntry {
  path: string
  has_configuration: boolean
  files: string[]
  readme?: DocumentText
  files_truncated: boolean
}

interface Documentation {
  schema_version: number
  module_subdir?: string
  readme?: DocumentText
  changelog?: DocumentText
  files: string[]
  examples: ModuleEntry[]
  submodules: ModuleEntry[]
  coverage: { examples_truncated: boolean; submodules_truncated: boolean; files_truncated: boolean; text_omitted?: boolean }
}

interface DocumentationRecord { release_id: string; archive_sha256: string; documentation: Documentation | null }

const sections = { changelog: "Changelog", examples: "Examples", submodules: "Submodules" } as const
type Section = keyof typeof sections
type Inventory = Exclude<Section, "changelog">

function documentationURL(id: string, view?: Section, path?: string) {
  const query = new URLSearchParams({ tab: "documentation" })
  if (view) query.set("view", view)
  if (path) query.set("path", path)
  return `${releaseURL(id)}?${query}`
}

function archiveReference(href: string, from: string) {
  const target = href.split(/[?#]/, 1)[0]
  if (!target || target.startsWith("/") || target.includes(":") || target.includes("\\")) return undefined
  const path = from.split("/").slice(0, -1)
  for (const encoded of target.split("/")) {
    let segment: string
    try { segment = decodeURIComponent(encoded) } catch { return undefined }
    if (!segment || segment === ".") continue
    if (/[\/\\\u0000-\u001f]/.test(segment)) return undefined
    if (segment === "..") {
      if (!path.length) return undefined
      path.pop()
    } else path.push(segment)
  }
  return path.join("/")
}

function DocumentBody({ document, label, destinations }: { document: DocumentText; label: string; destinations: Map<string, string> }) {
  return <div className="document-body">
    {document.truncated && <p className="notice">Only the beginning of this file was indexed.</p>}
    {document.format === "markdown" ? <ReleaseMarkdown content={document.text} label={label} archiveLink={(href) => destinations.get(archiveReference(href, document.path) ?? "")} />
      : <pre className="document-plain">{document.text}</pre>}
  </div>
}

function FileInventory({ files, truncated, label }: { files: string[]; truncated: boolean; label: string }) {
  if (!files.length && !truncated) return null
  return <details className="coverage-files document-files">
    <summary>{label}</summary>
    {files.length > 0 && <ul>{files.map((file) => <li key={file}><code>{file}</code></li>)}</ul>}
    {truncated && <p className="muted">The archive index reached its file limit.</p>}
  </details>
}

function InventoryView({ id, inventory, view, requestPath, limited, destinations }: {
  id: string; inventory: ModuleEntry[]; view: Inventory; requestPath: string | null; limited: boolean; destinations: Map<string, string>
}) {
  const selected = requestPath ? inventory.find((entry) => entry.path === requestPath) : undefined
  const detail = useRef<HTMLHeadingElement>(null)
  const priorPath = useRef<string | null>(null)
  const index = useRef<HTMLUListElement>(null)
  useEffect(() => {
    if (requestPath) detail.current?.focus()
    else if (priorPath.current && index.current) {
      Array.from(index.current.querySelectorAll<HTMLAnchorElement>("a")).find((link) => link.dataset.documentPath === priorPath.current)?.focus()
    }
    priorPath.current = requestPath
  }, [requestPath])

  if (!inventory.length && !requestPath) return <Message title={limited ? "Inventory limited" : `No ${view} indexed`}>
    <p>{limited ? "The archive index reached its scan limit for this section." : `The selected module archive contains no ${view} in its indexed directories.`}</p>
  </Message>

  return <>
    {limited && <p className="notice">The archive index reached its {view === "examples" ? "example" : "submodule"} limit. This list may omit other entries.</p>}
    <div className="documentation-layout">
      {inventory.length > 0 && <aside aria-label={sections[view]}>
        <p className="quiet-label">{inventory.length} {inventory.length === 1 ? view.slice(0, -1) : view} indexed</p>
        <ul ref={index} className="document-index" aria-label={`${sections[view]} inventory`}>
          {inventory.map((entry) => <li key={entry.path}>
            <Link href={documentationURL(id, view, entry.path)} stay data-document-path={entry.path} aria-current={selected?.path === entry.path ? "true" : undefined}>
              <code>{entry.path}</code>
              {entry.readme && <span className="quiet-label">README</span>}
            </Link>
          </li>)}
        </ul>
      </aside>}
      {!requestPath ? <p className="muted">Select a path to inspect its README and indexed files.</p>
        : <article className="document-entry" aria-labelledby="archive-entry-title">
          <div className="document-entry-heading">
            <h3 id="archive-entry-title" ref={detail} tabIndex={-1}>{selected ? <code>{selected.path}</code> : "Path unavailable in this archive index"}</h3>
            <Link href={documentationURL(id, view)} stay>All {view}</Link>
          </div>
          {selected ? <>
            <Status>{selected.has_configuration ? "Terraform configuration indexed" : "No direct Terraform files indexed"}</Status>
            {selected.readme ? <DocumentBody document={selected.readme} label={`${selected.path} README`} destinations={destinations} />
              : <p className="muted">No README was indexed for this path.</p>}
            <FileInventory files={selected.files} truncated={selected.files_truncated} label="Indexed files" />
          </> : <p>The selected release has no indexed entry for <code>{requestPath}</code>. Select an available path to continue.</p>}
        </article>}
    </div>
  </>
}

function DocumentationContent({ release, response }: { release: Release; response: DocumentationRecord }) {
  const { location } = useNavigation()
  const requested = location.query.get("view")
  const view: Section = requested === "examples" || requested === "submodules" ? requested : "changelog"
  const requestPath = location.query.get("path")
  const document = response.documentation
  const destinations = useMemo(() => {
    const entries = new Map<string, string>()
    if (!document || document.schema_version !== 1) return entries
    if (document.readme) entries.set(document.readme.path, releaseURL(release.id))
    if (document.changelog) entries.set(document.changelog.path, documentationURL(release.id, "changelog"))
    for (const view of ["examples", "submodules"] as const) for (const entry of document[view]) {
      const href = documentationURL(release.id, view, entry.path)
      entries.set(entry.path, href)
      if (entry.readme) entries.set(entry.readme.path, href)
    }
    return entries
  }, [document, release.id])

  if (!document) return <Message title="No documentation index recorded"><p>The registry has no archive documentation record for this version.</p></Message>
  if (document.schema_version !== 1) return <Message title="Documentation format unavailable"><p>The registry returned an unsupported archive index format.</p></Message>
  return <>
    <nav className="tab-strip documentation-tabs" aria-label="Documentation sections">
      {(Object.keys(sections) as Section[]).map((section) => <Link key={section} href={documentationURL(release.id, section)} stay aria-current={view === section ? "page" : undefined}>{sections[section]}</Link>)}
    </nav>
    {document.coverage.text_omitted && <p className="notice">The archive contains text that the index could not preview.</p>}
    {view === "changelog" ? document.changelog ? <article className="document-changelog" aria-labelledby="changelog-title">
      <div className="document-entry-heading"><h3 id="changelog-title">Changelog</h3><code>{document.changelog.path}</code></div>
      <DocumentBody document={document.changelog} label="Changelog" destinations={destinations} />
    </article> : <Message title="No changelog indexed"><p>The selected module archive has no indexed changelog.</p></Message>
      : <InventoryView key={view} id={release.id} inventory={document[view]} view={view} requestPath={requestPath}
        limited={view === "examples" ? document.coverage.examples_truncated : document.coverage.submodules_truncated} destinations={destinations} />}
    <details className="coverage-files document-scope">
      <summary>Archive scope</summary>
      <dl className="reference-list">
        <div><dt>Selected module root</dt><dd><code>{document.module_subdir || "."}</code></dd></div>
        <div><dt>Archive SHA-256</dt><dd><code className="digest">{response.archive_sha256}</code></dd></div>
      </dl>
      <FileInventory files={document.files} truncated={document.coverage.files_truncated} label="Indexed root files" />
    </details>
  </>
}

export function ModuleDocumentation({ release }: { release: Release }) {
  const [refresh, setRefresh] = useState(0)
  const resource = useResource<DocumentationRecord>(`/api/v1/releases/${encodeURIComponent(release.id)}/documentation`, refresh)
  const response = resource.data
  const matches = response?.release_id === release.id && response.archive_sha256 === release.manifest.archive?.sha256
  const retry = () => setRefresh(refresh + 1)
  return <section aria-labelledby="documentation-title">
    <div className="section-lead"><h2 id="documentation-title">Module documentation</h2><p>Changelog, examples, and submodules indexed from the archive for version <code>{release.manifest.version}</code>.</p></div>
    {resource.pending && <Loading>Loading archive documentation…</Loading>}
    {resource.error && <RequestFailure error={resource.error} retry={retry} />}
    {response && (matches ? <DocumentationContent release={release} response={response} />
      : <Message title="Archive documentation could not be verified" action={<button onClick={retry}>Check again</button>}><p>The index did not match the selected release and archive digest.</p></Message>)}
  </section>
}
