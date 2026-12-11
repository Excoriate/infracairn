import { lazy, Suspense, useEffect, useState } from "react"
import { RequestError, errorMessage, jsonBody, request, useResource } from "./api"
import type { ProfileBlock } from "./api"
import { CodeCopy, Loading, Message, RequestFailure, SourceRef, Status, Time } from "./components"
import { ModuleContract } from "./contract"
import { can, coordinate, exactAddress, kindLabel, releaseURL, safeLink, versionQuery } from "./model"
import type { Change, Identity, Release, TestEvidence } from "./model"
import { Link, useNavigation } from "./navigation"
import { ReleaseMarkdown } from "./release-markdown"
import { Attestations, Deployments } from "./release-observations"

const ProviderSchema = lazy(async () => ({ default: (await import("./provider-schema")).ProviderSchema }))
const ModuleDocumentation = lazy(async () => ({ default: (await import("./module-documentation")).ModuleDocumentation }))

type Tab = "overview" | "contract" | "schema" | "compare" | "documentation" | "evidence" | "install"

function tabs(release: Release): { key: Tab; label: string }[] {
  return [
    { key: "overview", label: "Overview" },
    { key: "contract", label: release.manifest.kind === "module" ? "Contract" : "Platforms" },
    ...(release.manifest.kind === "module" ? [{ key: "compare" as const, label: "Compare" }, { key: "documentation" as const, label: "Documentation" }]
      : [{ key: "schema" as const, label: "Schema" }]),
    { key: "evidence", label: "Evidence" },
    { key: "install", label: "Install" },
  ]
}

function installHref(id: string) { return `${releaseURL(id)}?tab=install` }

function releaseStatus(release: Release) {
  if (release.state === "candidate") return <Status tone="warning">Candidate</Status>
  if (release.state === "revoked") return <Status tone="danger">Revoked</Status>
  if (release.deprecation) return <Status tone="warning">Deprecated</Status>
  return <Status tone="positive">Published</Status>
}

function useCatalogBackLink() {
  const safeQuery = new URLSearchParams()
  try {
    const saved = new URLSearchParams(window.sessionStorage.getItem("infracairn:catalog") ?? "")
    for (const key of ["q", "kind", "namespace"]) if (saved.has(key)) safeQuery.set(key, saved.get(key) ?? "")
  } catch { /* The catalog is still available without storage access. */ }
  return safeQuery.size ? `/?${safeQuery}` : "/"
}

export function ReleasePage({ id, identity }: { id: string; identity?: Identity }) {
  const { location, navigate } = useNavigation()
  const savedCatalog = useCatalogBackLink()
  const back = location.position.catalog?.url ?? savedCatalog
  const [refresh, setRefresh] = useState(0)
  const [versionRefresh, setVersionRefresh] = useState(0)
  const release = useResource<Release>(`/api/v1/releases/${encodeURIComponent(id)}`, refresh, true)
  const namespace = release.data?.manifest.namespace
  const canManage = Boolean(namespace && (can(identity, "publisher", namespace) || can(identity, "approver", namespace)))
  const versions = useResource<{ releases: Release[] }>(release.data && `${versionQuery(release.data.manifest)}${canManage ? "&include=history" : ""}`, refresh + versionRefresh, true)
  if (release.error) return <><Link className="back-link" href={back} catalogBack>← Catalog</Link><RequestFailure error={release.error} retry={() => setRefresh(refresh + 1)} /></>
  if (!release.data) return <><Link className="back-link" href={back} catalogBack>← Catalog</Link><h1>Release</h1><Loading>Loading release…</Loading></>

  const record = release.data
  const variant = tabs(record)
  const tab = variant.find((item) => item.key === location.query.get("tab"))?.key ?? "overview"
  const title = record.manifest.title || record.manifest.name
  const related = versions.pending ? [] : versions.data?.releases ?? []
  const choices = related.some((choice) => choice.id === record.id) ? related : [record, ...related]
  return <div className="release">
    <div className="release-context">
      <Link href={back} className="back-link" catalogBack>← Catalog</Link><span className="release-context__divider" aria-hidden="true">/</span><span>{record.manifest.namespace}</span>
    </div>
    <header className="release-header">
      <div>
        <div className="release-header__types"><span>{kindLabel(record.manifest.kind)}</span>{releaseStatus(record)}{!record.public && <Status>Private</Status>}</div>
        <h1>{title}</h1>
        <p className="release-address coordinate">{exactAddress(record.manifest, window.location.host)}</p>
      </div>
      <div className="release-header__actions">
        <label htmlFor="active-version">Version</label>
        <select id="active-version" value={id} onChange={(event) => {
          const params = new URLSearchParams(tab === "schema" || tab === "documentation" ? location.query : undefined)
          if (tab !== "overview") params.set("tab", tab)
          if (params.get("before") === event.target.value) params.delete("before")
          navigate(`${releaseURL(event.target.value)}${params.size ? `?${params}` : ""}`, { stay: true })
        }}>
          {release.pending && id !== record.id && <option value={id}>Loading version</option>}
          {choices.map((choice) => <option value={choice.id} key={choice.id}>{choice.manifest.version}{choice.state === "active" ? "" : ` · ${choice.state}`}</option>)}
        </select>
        <Link className="button-primary" href={installHref(record.id)} aria-label={record.state === "active" ? `Install version ${record.manifest.version}` : undefined} stay>{record.state === "active" ? "Install" : "Install status"} <span aria-hidden="true">↓</span></Link>
      </div>
    </header>
    {(record.deprecation || record.revocation) && <p className="notice">{record.revocation ?? record.deprecation}</p>}
    <nav className="tab-strip" aria-label="Release sections">
      {variant.map((item) => <Link key={item.key} aria-current={tab === item.key ? "page" : undefined} href={item.key === "overview" ? releaseURL(record.id) : `${releaseURL(record.id)}?tab=${item.key}`} stay>{item.label}</Link>)}
    </nav>
    {release.pending && <Loading>Loading selected version…</Loading>}
    {!release.pending && <div className="release-body" key={`${record.id}:${tab}`}>
      {tab === "overview" && <Overview release={record} />}
      {tab === "contract" && (record.manifest.kind === "module" ? <ModuleContract release={record} /> : <Platforms release={record} />)}
      {tab === "schema" && <Suspense fallback={<Loading>Loading schema view…</Loading>}>
        <ProviderSchema release={record} related={related} versionsPending={versions.pending} versionsError={versions.error} retryVersions={() => setVersionRefresh(versionRefresh + 1)} />
      </Suspense>}
      {tab === "compare" && <Compare release={record} related={related}
        loadingVersions={versions.pending} versionError={versions.error} retryVersions={() => setVersionRefresh(versionRefresh + 1)} />}
      {tab === "documentation" && <Suspense fallback={<Loading>Loading documentation view…</Loading>}><ModuleDocumentation release={record} /></Suspense>}
      {tab === "evidence" && <Evidence release={record} identity={identity} />}
      {tab === "install" && <Install release={record} />}
      {can(identity, "approver", record.manifest.namespace) && tab === "overview" && <ReleaseActions release={record} refresh={() => setRefresh(refresh + 1)} />}
    </div>}
  </div>
}

function Overview({ release }: { release: Release }) {
  const { manifest } = release
  const repo = safeLink(manifest.repository)
  return <div className="overview">
    <article aria-labelledby="release-overview">
      <header className="section-lead"><h2 id="release-overview">Release overview</h2>{manifest.summary && <p>{manifest.summary}</p>}</header>
      {manifest.readme ? <ReleaseMarkdown content={manifest.readme} label="README" overviewTitle={manifest.title || manifest.name} />
        : <p className="muted">This release has no README.</p>}
    </article>
    <aside className="release-journal" aria-labelledby="release-record">
      <h2 id="release-record">Release record</h2>
      <dl>
        <div><dt>Version</dt><dd><code>{manifest.version}</code></dd></div>
        <div><dt>Published</dt><dd><Time date={release.published_at} /></dd></div>
        {release.publisher && <div><dt>Publisher</dt><dd>{release.publisher}</dd></div>}
        {repo && <div><dt>Source</dt><dd><a href={repo} target="_blank" rel="noreferrer">Repository ↗</a></dd></div>}
        {manifest.source_commit && <div><dt>Source revision</dt><dd><code>{manifest.source_commit}</code></dd></div>}
        <div><dt>Manifest SHA-256</dt><dd><code className="digest">{release.manifest_sha256}</code></dd></div>
        {manifest.archive && <div><dt>Archive SHA-256</dt><dd><code className="digest">{manifest.archive.sha256}</code></dd></div>}
        {manifest.signing_key && <div><dt>Signing fingerprint</dt><dd><code className="digest">{manifest.signing_key.fingerprint}</code></dd></div>}
      </dl>
    </aside>
  </div>
}

function Platforms({ release }: { release: Release }) {
  const { manifest } = release
  return <section>
    <header className="section-lead"><h2>Platforms</h2><p>Targets declared by this release. Installation results are shown separately in Evidence.</p></header>
    {manifest.protocols?.length ? <p>Plugin protocols <code>{manifest.protocols.join(", ")}</code></p> : null}
    {manifest.platforms?.length ? <dl className="reference-list">
      {manifest.platforms.map((target) => <div key={`${target.os}_${target.arch}`}><dt><code>{target.os} / {target.arch}</code></dt><dd><code>{target.archive.filename}</code><span className="quiet-label">SHA-256</span><code className="digest">{target.archive.sha256}</code></dd></div>)}
    </dl> : <Message title="No platforms listed"><p>Package targets are unavailable for this release.</p></Message>}
  </section>
}

function Evidence({ release, identity }: { release: Release; identity?: Identity }) {
  const subjects = release.evidence ?? []
  const digest = release.manifest.archive?.sha256 ?? release.manifest_sha256
  const canReviewDeployments = release.state === "active" && Boolean(identity?.actor) &&
    (can(identity, "approver", release.manifest.namespace) || can(identity, "namespace_admin", release.manifest.namespace) || can(identity, "deployment_reporter", release.manifest.namespace))
  return <>
    <section aria-labelledby="compatibility-evidence-title">
      <header className="section-lead"><h2 id="compatibility-evidence-title">Compatibility evidence</h2><p>Each result applies to the reported profile, engine, dependency locks and artifact.</p></header>
      {subjects.length ? <div className="evidence-list">{subjects.map((result) => <EvidenceRecord key={`${result.run_id}:${result.actor}:${result.profile}`} result={result} candidateDigest={digest} />)}</div>
        : <Message title="No compatibility result reported"><p>Compatibility remains unknown for untested profiles.</p></Message>}
    </section>
    <Attestations release={release} />
    {canReviewDeployments && <Deployments release={release} />}
  </>
}

function EvidenceRecord({ result, candidateDigest }: { result: TestEvidence; candidateDigest: string }) {
  const timestamp = Date.parse(result.expires_at)
  const state = result.candidate_sha256 !== candidateDigest ? "Mismatched artifact" : Number.isNaN(timestamp) ? "Expiry unknown" : timestamp <= Date.now() ? "Stale" : undefined
  return <details className="contract-record">
    <summary><span><strong>{result.profile}</strong><span>{result.engine} {result.engine_version} · {result.target}</span></span>
      <Status tone={state ? "warning" : result.result === "pass" ? "positive" : result.result === "fail" ? "danger" : "warning"}>{state || (result.result === "pass" ? "Passed" : result.result === "fail" ? "Failed" : "Unknown")}</Status></summary>
    <div className="contract-record__body">
      <dl className="evidence-details">
        <div><dt>Test kind</dt><dd>{result.test_kind}</dd></div>
        <div><dt>Run</dt><dd><code>{result.run_id}</code> · {result.actor}</dd></div>
        <div><dt>Observed</dt><dd><Time date={result.observed_at} /></dd></div>
        <div><dt>Valid until</dt><dd><Time date={result.expires_at} /></dd></div>
        <div><dt>Candidate SHA-256</dt><dd><code>{result.candidate_sha256}</code></dd></div>
        {result.prior_sha256 && <div><dt>Baseline SHA-256</dt><dd><code>{result.prior_sha256}</code></dd></div>}
        <div><dt>Fixture SHA-256</dt><dd><code>{result.fixture_sha256}</code></dd></div>
        <div><dt>Lock SHA-256</dt><dd><code>{result.lock_sha256}</code></dd></div>
      </dl>
    </div>
  </details>
}

function Compare({ release, related, loadingVersions, versionError, retryVersions }: {
  release: Release
  related: Release[]
  loadingVersions: boolean
  versionError?: Error
  retryVersions: () => void
}) {
  const { location, navigate } = useNavigation()
  const otherVersions = related.filter((item) => item.id !== release.id)
  const selectedPosition = related.findIndex((choice) => choice.id === release.id)
  const earlier = selectedPosition === -1
    ? undefined : related.slice(selectedPosition + 1).find((candidate) => candidate.state === "active")
  const requested = location.query.get("before")
  const before = requested ? otherVersions.find((choice) => choice.id === requested) : earlier
  const baseline = before?.id
  useEffect(() => {
    if (!requested && baseline) {
      navigate(`${releaseURL(release.id)}?tab=compare&before=${encodeURIComponent(baseline)}`, { stay: true, replace: true })
    }
  }, [baseline, navigate, release.id, requested])
  const [retry, setRetry] = useState(0)
  const result = useResource<{ changes: Change[] }>(before && `/api/v1/compare?${new URLSearchParams({ before: before.id, after: release.id })}`, retry)
  const findings = result.data?.changes ?? []
  const breaking = findings.filter((change) => change.severity === "breaking").length
  return <section>
    <div className="section-lead"><h2>Compare releases</h2><p>Source-level changes between two exact versions. Compatibility evidence is tied to individual runs.</p></div>
    {loadingVersions ? <Loading>Loading comparison versions…</Loading> : versionError
      ? <RequestFailure error={versionError} retry={retryVersions} />
      : <>
    {!otherVersions.length ? <Message title="No comparison release available"><p>This package needs a second accessible version to compare.</p></Message> : <>
      <div className="compare-pair">
        <div><label htmlFor="compare-baseline">Baseline</label><select id="compare-baseline" value={baseline ?? ""} onChange={(event) => {
          navigate(`${releaseURL(release.id)}?tab=compare&before=${encodeURIComponent(event.target.value)}`, { stay: true })
          setRetry(0)
        }}><option value="" disabled>Choose release</option>{otherVersions.map((item) => <option key={item.id} value={item.id}>{item.manifest.version}</option>)}</select></div>
        <span aria-hidden="true" className="compare-arrow">→</span>
        <div><span className="field-label">Selected release</span><code>{release.manifest.version}</code></div>
      </div>
      {!before ? <Message title={requested ? "Baseline unavailable" : "Choose the comparison direction"}><p>{requested ? "Select an accessible version of this package." : "This release has no earlier published version. Choose which release to use as the baseline."}</p></Message> : <>
      {result.pending && <Loading>Comparing selected releases…</Loading>}
      {result.error && <RequestFailure error={result.error} retry={() => setRetry(retry + 1)} />}
      {result.data && !findings.length && <Message title="No supported contract change detected"><p>Static analysis does not determine compatibility for every configuration.</p></Message>}
      {result.data && findings.length > 0 && <div className="changes reveal">
        <p className="compare-consequence">{breaking ? `${breaking} potentially breaking ${breaking === 1 ? "change" : "changes"}` : `${findings.length} ${findings.length === 1 ? "change" : "changes"} to review`}</p>
        <div className="changes__list">{findings.map((change, index) => <details className="contract-record change-record" key={`${change.kind}:${change.subject}:${index}`}>
          <summary><span><code>{change.subject}</code><span>{change.message}</span></span><Status tone={change.severity === "breaking" ? "danger" : change.severity === "review" ? "warning" : "neutral"}>{change.severity === "breaking" ? "Potential break" : change.severity === "review" ? "Review" : "Additive"}</Status></summary>
          <div className="contract-record__body change-record__locations">
            <div>
              <strong>Before · {before.manifest.version}</strong>
              {change.before_value && <code className="change-value">{change.before_value}</code>}
              {change.before ? <SourceRef source={change.before} manifest={before.manifest} /> : !change.before_value && <span className="muted">No declaration reported</span>}
            </div>
            <div>
              <strong>After · {release.manifest.version}</strong>
              {change.after_value && <code className="change-value">{change.after_value}</code>}
              {change.after ? <SourceRef source={change.after} manifest={release.manifest} /> : !change.after_value && <span className="muted">No declaration reported</span>}
            </div>
          </div>
        </details>)}</div>
        <Link href={`${releaseURL(release.id)}?tab=evidence`} stay>Review compatibility evidence →</Link>
      </div>}
      </>}
    </>}
    </>}
  </section>
}

function Install({ release }: { release: Release }) {
  const { manifest } = release
  const [client, setClient] = useState<"terraform" | "tofu">("terraform")
  const [range, setRange] = useState(false)
  const address = exactAddress(manifest, window.location.host)
  const requiredInputs = manifest.contract?.inputs?.filter((input) => input.required) ?? []
  const allowsRange = /^\d+\.\d+\.\d+$/.test(manifest.version)
  const pin = range && allowsRange ? `~> ${manifest.version}` : manifest.version
  const moduleHCL = `module "${manifest.name}" {\n  source  = "${address}"\n  version = "${pin}"\n}`
  const providerHCL = `terraform {\n  required_providers {\n    ${manifest.name} = {\n      source  = "${address}"\n      version = "${pin}"\n    }\n  }\n}`
  const mirrorHCL = `provider_installation {\n  network_mirror {\n    url     = "${window.location.origin}/mirror/"\n    include = ["${address}"]\n  }\n  direct {\n    exclude = ["${address}"]\n  }\n}`
  if (release.state !== "active") return <Message title={release.state === "revoked" ? "Release revoked" : "Candidate release"}><p>{release.revocation || "Authorized preview workloads can resolve the staged artifact. Ordinary installations continue to use published versions."}</p></Message>
  return <section className="install">
    <div className="section-lead"><h2>Install this release</h2><p>Review the exact registry address and version before adding it to your configuration.</p></div>
    <div className="install-options">
      <div className="segments" aria-label="Terraform engine"><button aria-pressed={client === "terraform"} onClick={() => setClient("terraform")}>Terraform</button><button aria-pressed={client === "tofu"} onClick={() => setClient("tofu")}>OpenTofu</button></div>
      {allowsRange && <label className="checkbox"><input type="checkbox" checked={range} onChange={(event) => setRange(event.target.checked)} /> Permit later patch releases in the same minor version</label>}
    </div>
    {window.location.protocol === "http:" && <p className="notice">Terraform and OpenTofu discover registries over HTTPS. Use the configured HTTPS origin for CLI installs.</p>}
    <CodeCopy key={`configuration:${pin}`} code={manifest.kind === "module" ? moduleHCL : providerHCL} label="Configuration" />
    {manifest.kind === "module" && requiredInputs.length > 0 && <div className="install-inputs">
      <h3>Required inputs</h3>
      <p>The snippet pins the source and version. Supply {requiredInputs.map((input, index) => <span key={input.name}>{index > 0 && ", "}<code>{input.name}</code></span>)} before validation.</p>
      <Link href={`${releaseURL(release.id)}?tab=contract`} stay>View the input contract →</Link>
    </div>}
    {manifest.kind === "module" && !manifest.contract && <p>Input requirements are unavailable in the registry. Read the module documentation before validating this source pin.</p>}
    {manifest.kind === "mirror" && <><p>The provider source remains <code>{address}</code>. Configure the network mirror on the client so this address resolves from InfraCairn.</p><CodeCopy code={mirrorHCL} label="CLI network mirror configuration" /></>}
    {!release.public && <p>Use a scoped registry credential in the CLI configuration or environment. Browser sign-in does not authenticate a local CLI.</p>}
    <CodeCopy key={client} code={`${client} init`} label="Initialize the working directory" />
  </section>
}

type Lifecycle = "promote" | "deprecate" | "revoke"

const profileReasons = new Map([
  ["unobserved", "No matching run has been recorded."],
  ["expired", "Recorded evidence has expired."],
  ["artifact_mismatch", "Recorded evidence is for a different artifact."],
  ["observed_failure", "The recorded run failed."],
  ["inconclusive", "The recorded run was inconclusive."],
  ["policy_mismatch", "Recorded evidence does not meet the namespace policy."],
])
function ReleaseActions({ release, refresh }: { release: Release; refresh: () => void }) {
  const [action, setAction] = useState<Lifecycle>(release.state === "candidate" ? "promote" : "deprecate")
  const [reason, setReason] = useState("")
  const [confirmed, setConfirmed] = useState(false)
  const [status, setStatus] = useState<{ pending?: boolean; error?: string; done?: boolean; profiles?: ProfileBlock[] }>({})
  if (release.state === "revoked") return null
  return <details className="release-actions">
    <summary>Manage this release</summary>
    <form onSubmit={async (event) => {
      event.preventDefault()
      if (!confirmed || status.pending) return
      setStatus({ pending: true })
      try {
        await request(`/api/v1/releases/${encodeURIComponent(release.id)}/${action}`, { method: "POST", ...jsonBody({ reason }) })
        setStatus({ done: true })
        setConfirmed(false)
        refresh()
      } catch (error) {
        setStatus({ error: errorMessage(error), profiles: action === "promote" && error instanceof RequestError ? error.profiles : undefined })
      }
    }}>
      <p><code>{coordinate(release.manifest)} @ {release.manifest.version}</code></p>
      <label htmlFor="release-action">Action</label>
      <select id="release-action" value={action} disabled={status.pending} onChange={(event) => { setAction(event.target.value as Lifecycle); setConfirmed(false); setStatus({}) }}>
        {release.state === "candidate" ? <option value="promote">Promote candidate</option> : <option value="deprecate">Deprecate release</option>}
        <option value="revoke">Revoke release</option>
      </select>
      <label htmlFor="release-reason">Audit reason</label><textarea id="release-reason" value={reason} onChange={(event) => setReason(event.target.value)} maxLength={2000} required rows={2} />
      <label className="checkbox"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} /> Apply this decision to the exact release above</label>
      <button className="button-primary" disabled={status.pending || !confirmed}>Apply decision</button>
      {status.error && <div className="form-error" role="alert"><p>{status.error}</p>
        {Boolean(status.profiles?.length) && <ul aria-label="Blocking compatibility profiles">{status.profiles?.map(({ profile, reason }) => <li key={profile}>
          <strong>{profile}</strong><span> {profileReasons.get(reason) ?? "Required evidence remains unresolved."}</span>
        </li>)}</ul>}
      </div>}
      {status.done && <p className="form-success" role="status">Decision recorded.</p>}
    </form>
  </details>
}
