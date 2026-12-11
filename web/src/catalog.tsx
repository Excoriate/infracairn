import { useEffect, useRef, useState } from "react"
import { useResource } from "./api"
import { Loading, Message, RequestFailure } from "./components"
import { addressKey, can, coordinate, kindLabel, previousPublishedRelease, releaseURL, versionQuery } from "./model"
import type { Identity, Kind, Package, Release } from "./model"
import { Link, useNavigation } from "./navigation"

function ReleaseTrail({ entry }: { entry: Package }) {
  const state = useResource<{ releases: Release[] }>(entry.address.kind === "module" ? versionQuery(entry.address) : undefined)
  const previous = previousPublishedRelease(state.data?.releases ?? [], entry.latest.id)
  const release = releaseURL(entry.latest.id)
  const row = `package-${entry.latest.id}`
  return <aside className="trail" aria-labelledby="trail-name">
    <div className="trail__top"><h2 id="trail-name">Release trail</h2><code>{coordinate(entry.address)}</code></div>
    <div className="trail__route">
      {previous && <Link href={`${release}?tab=compare&before=${encodeURIComponent(previous.id)}`} result={row} className="trail__stop">
        <small>Compare from</small><code>{previous.manifest.version}</code>
      </Link>}
      <Link href={release} result={row} className="trail__stop trail__stop--active">
        <small>Current release</small><code>{entry.latest.version}</code>
      </Link>
    </div>
  </aside>
}

const filters: { id: Kind | "all"; text: string }[] = [
  { id: "all", text: "All packages" }, { id: "module", text: "Modules" }, { id: "provider", text: "Providers" }, { id: "mirror", text: "Mirrors" },
]

export function Catalog({ identity }: { identity?: Identity }) {
  const { location, navigate } = useNavigation()
  const query = location.query.get("q") ?? ""
  const kind = location.query.get("kind") ?? "all"
  const namespace = location.query.get("namespace") ?? ""
  const [term, setTerm] = useState(query)
  const [refresh, setRefresh] = useState(0)
  const [queryError, setQueryError] = useState("")
  const focusSearch = useRef<HTMLInputElement>(null)
  const restored = useRef<unknown>(undefined)
  const withoutScheme = query.replace(/^https?:\/\//, "")
  const localAddressPrefix = `${window.location.host}/`
  const searchTerm = withoutScheme.startsWith(localAddressPrefix)
    ? withoutScheme.slice(localAddressPrefix.length) : withoutScheme
  const state = useResource<{ packages: Package[] }>(`/api/v1/catalog?${new URLSearchParams({ q: searchTerm })}`, refresh, true)
  const available = state.data?.packages ?? []
  const foundNamespaces = [...new Set(available.map((entry) => entry.address.namespace))].sort()
  const selectedNamespaceAvailable = !namespace || foundNamespaces.includes(namespace)
  const matches = available.filter((entry) => (kind === "all" || entry.address.kind === kind) && (!namespace || entry.address.namespace === namespace)).sort((left, right) =>
    Number(coordinate(right.address) === searchTerm) - Number(coordinate(left.address) === searchTerm))


  useEffect(() => { setTerm(query) }, [query])
  useEffect(() => {
    if (state.pending || location.position.scroll === undefined || restored.current === location.position) return
    restored.current = location.position
    const row = location.position.result && document.getElementById(location.position.result)
    if (row) row.focus({ preventScroll: true })
    else focusSearch.current?.focus({ preventScroll: true })
    window.scrollTo(0, location.position.scroll)
  }, [state.pending, location.position])

  function search(nextTerm: string, nextKind: string, nextNamespace = namespace) {
    if (new TextEncoder().encode(nextTerm.trim()).length > 160) {
      setQueryError("Use a search term of at most 160 bytes.")
      return
    }
    setQueryError("")
    const params = new URLSearchParams()
    if (nextTerm.trim()) params.set("q", nextTerm.trim())
    if (nextKind !== "all") params.set("kind", nextKind)
    if (nextNamespace) params.set("namespace", nextNamespace)
    navigate(params.size ? `/?${params}` : "/", { stay: true })
  }

  return <>
    <section className={`catalog-hero${matches[0] ? " has-trail" : ""}`} aria-labelledby="catalog-title">
      <div className="catalog-hero__content">
        <h1 id="catalog-title">Registry catalog</h1>
        <p>Find an exact release. Review what changed before you install.</p>
        <form className="search" role="search" onSubmit={(event) => {
          event.preventDefault()
          search(term, kind)
        }}>
          <label htmlFor="catalog-search" className="sr-only">Search packages</label>
          <div className="search__field"><i className="search__icon" aria-hidden="true" /><input ref={focusSearch} id="catalog-search" value={term} onChange={(event) => setTerm(event.target.value)} maxLength={200} placeholder="Name or address" type="search" /></div>
          <button type="submit" className="button-primary">Search</button>
        </form>
        {queryError && <p className="form-error" role="alert">{queryError}</p>}
      </div>
      {matches[0] && <ReleaseTrail key={addressKey(matches[0].address)} entry={matches[0]} />}
    </section>
    <section aria-labelledby="package-index" className="catalog-index">
      <div className="catalog-index__head">
        <div>
          <h2 id="package-index">Packages</h2>
          {!state.error && !state.pending && matches.length > 0 && <p className="catalog-count" role="status">{matches.length} {matches.length === 1 ? "package shown" : "packages shown"}</p>}
        </div>
        <div className="catalog-filters">
          {foundNamespaces.length > 1 || namespace ? <label className="namespace-filter"><span className="sr-only">Filter by namespace</span><select value={namespace} onChange={(event) => search(query, kind, event.target.value)}>
            <option value="">All namespaces</option>{!selectedNamespaceAvailable && <option value={namespace}>Current filter</option>}{foundNamespaces.map((value) => <option key={value}>{value}</option>)}
          </select></label> : null}
          <div className="segments" aria-label="Filter by package kind">
            {filters.map((filter) => <button key={filter.id} type="button" aria-pressed={kind === filter.id} onClick={() => search(query, filter.id)}>{filter.text}</button>)}
          </div>
        </div>
      </div>
      {state.error && <RequestFailure error={state.error} retry={() => setRefresh(refresh + 1)} />}
      {state.pending && <Loading>{state.data ? "Updating search results…" : "Loading packages…"}</Loading>}
      {!state.error && !state.pending && !matches.length && (
        query || kind !== "all" || namespace
          ? <Message title="No matching packages" action={<button onClick={() => { search("", "all", ""); focusSearch.current?.focus() }}>Clear search and filters</button>}><p>Try a shorter name or remove the package filter.</p></Message>
          : <Message title="No packages are available" action={can(identity, "publisher") && <Link href="/publish" className="button-primary">Publish a package</Link>}>
            <p>{identity?.actor ? "Published packages available to you will appear here." : "Public releases will appear here. Sign in to browse packages available to your team."}</p>
          </Message>
      )}
      {!state.error && matches.length > 0 && <div className="package-index" aria-busy={state.pending}>
        <div className="package-index__labels" aria-hidden="true"><span>Package / namespace</span><span>Kind</span><span>Release</span><span /></div>
        <ul className="package-index__list" aria-label="Packages">
          {matches.map((entry) => {
            const id = `package-${entry.latest.id}`
            const name = coordinate(entry.address)
            const title = entry.latest.title === name ? undefined : entry.latest.title
            return <li key={addressKey(entry.address)}>
              <Link id={id} result={id} href={releaseURL(entry.latest.id)} className="package-row">
                <span className="package-row__main">
                  {title && <strong>{title}</strong>}
                  <code className="package-row__coordinate">{name}</code>
                  {entry.latest.summary && <span className="package-row__summary">{entry.latest.summary}</span>}
                  {entry.address.origin && <span className="quiet-label">{entry.address.origin}</span>}
                </span>
                <span className="package-row__kind"><span>{kindLabel(entry.address.kind)}</span>{!entry.public && <small>Private</small>}</span>
                <code className="package-row__version">{entry.latest.version}</code>
                <span className="package-row__arrow" aria-hidden="true">↗</span>
              </Link>
            </li>
          })}
        </ul>
      </div>}
    </section>
  </>
}
