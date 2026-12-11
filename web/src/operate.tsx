import { useEffect, useRef, useState } from "react"
import { RequestError, errorMessage, request, useResource } from "./api"
import { Loading, Message, RequestFailure, Status, Time } from "./components"
import { can, exactAddress, releaseURL } from "./model"
import type { Address, AuditEvent, Identity, Platform, Release } from "./model"
import { Link, useNavigation } from "./navigation"

interface SystemInfo { database: "ready" | "unavailable"; storage: "filesystem" | "s3" | "azure"; storage_status: "ready" | "unavailable" }

function RegistryOverview({ identity }: { identity?: Identity }) {
  const canReadAudit = can(identity, "approver")
  const canReadStatus = can(identity, "admin")
  const [refresh, setRefresh] = useState(0)
  const info = useResource<SystemInfo>(canReadStatus ? "/api/v1/status" : undefined, refresh, false, true)
  const [namespace, setNamespace] = useState("")
  const [auditScope, setAuditScope] = useState("")
  const [auditRefresh, setAuditRefresh] = useState(0)
  const audit = useResource<{ events: AuditEvent[] }>(canReadAudit && auditScope ? `/api/v1/namespaces/${encodeURIComponent(auditScope)}/audit` : undefined, auditRefresh)
  return <>
    {canReadStatus && <section className="operator-section" aria-labelledby="dependency-status">
      <div className="section-lead section-lead--action"><div><h2 id="dependency-status">Dependency status</h2><p>Database readiness and configured storage backend.</p></div><button onClick={() => setRefresh(refresh + 1)}>Refresh status</button></div>
      {info.pending && <Loading>Checking dependencies…</Loading>}
      {info.error && <RequestFailure error={info.error} retry={() => setRefresh(refresh + 1)} />}
      {info.data && <dl className="reference-list"><div><dt>Catalog database</dt><dd><Status tone={info.data.database === "ready" ? "positive" : "danger"}>{info.data.database === "ready" ? "Ready" : "Unavailable"}</Status></dd></div><div><dt>Storage configuration</dt><dd>{({ filesystem: "Local filesystem", s3: "Amazon S3", azure: "Azure Blob" })[info.data.storage] ?? info.data.storage}
        <Status tone={info.data.storage_status === "ready" ? "positive" : info.data.storage_status === "unavailable" ? "danger" : "neutral"}>{info.data.storage_status === "ready" ? "Ready" : info.data.storage_status === "unavailable" ? "Unavailable" : "Readiness unknown"}</Status></dd></div></dl>}
    </section>}
    {canReadAudit && <section className="operator-section" aria-labelledby="audit-title">
      <div className="section-lead"><h2 id="audit-title">Audit history</h2><p>Look up publication and lifecycle decisions for a permitted namespace.</p></div>
      <form className="audit-search" onSubmit={(event) => { event.preventDefault(); setAuditScope(namespace.trim()); setAuditRefresh(auditRefresh + 1) }}>
        <label htmlFor="audit-namespace">Namespace<input id="audit-namespace" required maxLength={63} value={namespace} onChange={(event) => setNamespace(event.target.value)} /></label>
        <button type="submit" className="button-primary">Show events</button>
      </form>
      {audit.pending && <Loading>Loading audit events…</Loading>}
      {audit.error && <RequestFailure error={audit.error} retry={() => setAuditRefresh(auditRefresh + 1)} />}
      {audit.data && !audit.data.events?.length && <Message title="No audit events returned"><p>There are no recorded events for this namespace in the current response.</p></Message>}
      {Boolean(audit.data?.events?.length) && <ol className="audit-events">
        {audit.data?.events.map((event) => <li key={event.id}><span className="audit-marker" aria-hidden="true" /><div>
          <strong>{event.action.replaceAll(".", " ").replaceAll("_", " ")}</strong>
          <span>{event.actor} · <Time date={event.time} /></span>
          {event.reason && <p>{event.reason}</p>}
          {event.release_id && <Link href={releaseURL(event.release_id)}>Open release →</Link>}
        </div></li>)}
      </ol>}
    </section>}
  </>
}

type ReleaseStatus = Pick<Release, "id" | "state" | "manifest_sha256">
type MirrorIntent = {
  id: string
  address: Address
  version: string
  platforms: Pick<Platform, "os" | "arch">[]
  suppressed: boolean
  release?: ReleaseStatus
}
type SyncPhase = "idle" | "review" | "sending" | "uncertain" | "checking"
type Delivery = {
  id: string
  delivery: string
  namespace: string
  tag: string
  version: string
  observed_sha: string
  commit?: string
  state: string
  reason?: string
  attempt: number
  release_id?: string
  manifest_sha256?: string
  enqueued_at_ms: number
}
type Recovery = {
  state: "ordinary" | "valid" | "trust_required" | "lease_invalid"
  mode: "ordinary" | "sealed"
  cutoff?: string
  expires_at?: string
  epoch?: number
  scope?: string
  origin?: string
}

function operationsURL(view: string, id?: string): string {
  if (view === "registry") return "/operate"
  const query = new URLSearchParams({ view })
  if (id) query.set("record", id)
  return `/operate?${query}`
}

function RecordHeading({ children }: { children: string }) {
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => { heading.current?.focus({ preventScroll: true }) }, [])
  return <h3 ref={heading} tabIndex={-1} className="coordinate">{children}</h3>
}

function MirrorState({ intent }: { intent: MirrorIntent }) {
  const state = intent.release?.state
  return <>
    {intent.suppressed && <Status tone="warning">Suppressed by policy</Status>}
    {state ? <Status tone={state === "active" ? "positive" : state === "revoked" ? "danger" : "neutral"}>
      {state === "active" ? "Active release" : state === "revoked" ? "Revoked release" : "Candidate staged"}
    </Status> : <Status>No release recorded</Status>}
  </>
}

function MirrorDetail({ initial, identity }: { initial: MirrorIntent; identity?: Identity }) {
  const [intent, setIntent] = useState(initial)
  const [phase, setPhase] = useState<SyncPhase>("idle")
  const [notice, setNotice] = useState<{ text: string; tone: "neutral" | "positive" | "danger" }>()
  const endpoint = `/api/v1/mirror-intents/${encodeURIComponent(intent.id)}`
  const address = exactAddress(intent.address, window.location.host)
  const canSync = can(identity, "publisher", intent.address.namespace) && !intent.suppressed
  const checkButton = useRef<HTMLButtonElement>(null)
  const confirmButton = useRef<HTMLButtonElement>(null)
  const reviewButton = useRef<HTMLButtonElement>(null)
  const returnFocus = useRef<"check" | "review" | undefined>(undefined)

  useEffect(() => {
    if (phase === "review") confirmButton.current?.focus()
    if ((phase === "idle" || phase === "uncertain") && returnFocus.current) {
      const target = returnFocus.current === "check" ? checkButton : reviewButton
      returnFocus.current = undefined
      target.current?.focus()
    }
  }, [phase])

  async function check() {
    const fromUncertain = phase === "uncertain"
    if (phase !== "idle" && !fromUncertain) return
    returnFocus.current = "check"
    setPhase("checking")
    setNotice(undefined)
    try {
      const { intent: current } = await request<{ intent: MirrorIntent }>(endpoint)
      setIntent(current)
      setNotice({ text: current.suppressed ? "The intent is suppressed by policy."
        : current.release ? "The registry reports the release record shown below."
        : "No staged release is currently recorded for this intent.", tone: "neutral" })
      setPhase("idle")
    } catch (issue) {
      setNotice({ text: issue instanceof RequestError && issue.status === 404
        ? "This intent is no longer available to this session."
        : "The registry did not return the intent status. Check again before requesting another sync.", tone: "danger" })
      setPhase("uncertain")
    }
  }

  async function sync() {
    if (!canSync || phase !== "review") return
    returnFocus.current = "check"
    setPhase("sending")
    setNotice(undefined)
    try {
      const reply = await request<{ release: ReleaseStatus; created: boolean }>(`${endpoint}/sync`, { method: "POST" })
      setIntent({ ...intent, release: reply.release })
      setNotice({ text: reply.created ? "The registry staged a new candidate." : "The registry returned an existing release record.", tone: "positive" })
      setPhase("idle")
    } catch (issue) {
      if (issue instanceof RequestError && issue.code === "mirror_sync_suppressed") {
        setIntent({ ...intent, suppressed: true })
        setNotice({ text: "The intent is suppressed by policy.", tone: "danger" })
        setPhase("idle")
      } else if (issue instanceof RequestError && issue.status === 422) {
        setNotice({ text: errorMessage(issue), tone: "danger" })
        setPhase("idle")
      } else {
        setNotice({ text: "Sync completion is unconfirmed. Check registry state before requesting another sync.", tone: "danger" })
        setPhase("uncertain")
      }
    }
  }

  return <div className="operator-record">
    <RecordHeading>{address}</RecordHeading>
    <p className="operator-facts"><code>{intent.version}</code><MirrorState intent={intent} /></p>
    <div role="status" className={notice?.tone === "danger" ? "form-error" : undefined}>{notice?.text}</div>
    <dl className="reference-list">
      <div><dt>Intent ID</dt><dd><code>{intent.id}</code></dd></div>
      <div><dt>Required platforms</dt><dd><code>{intent.platforms.map((target) => `${target.os}/${target.arch}`).join(", ")}</code></dd></div>
      {intent.release && <>
        <div><dt>Manifest SHA-256</dt><dd><code className="digest">{intent.release.manifest_sha256}</code></dd></div>
        <div><dt>Release record</dt><dd><Link href={releaseURL(intent.release.id)}>Open release</Link></dd></div>
      </>}
    </dl>
    {phase === "review" ? <div className="operator-confirm">
      <h4>Confirm exact mirror sync</h4>
      <p>Request the required platform archives for <code>{address}</code> version <code>{intent.version}</code>. A new verified import is staged as a candidate. Promotion is a separate operation.</p>
      <div className="operator-facts"><button ref={confirmButton} className="button-primary" onClick={() => void sync()}>Confirm sync</button><button onClick={() => {
        returnFocus.current = "review"
        setPhase("idle")
      }}>Cancel</button></div>
    </div> : <div className="operator-facts">
      <button ref={checkButton} onClick={() => void check()} disabled={phase === "checking" || phase === "sending"}>{phase === "checking" ? "Checking registry…" : "Check registry state"}</button>
      {canSync && phase === "idle" && <button ref={reviewButton} className="button-primary" onClick={() => setPhase("review")}>Review sync</button>}
      {phase === "sending" && <Loading>Requesting sync…</Loading>}
    </div>}
  </div>
}

function Mirrors({ record, identity }: { record?: string; identity?: Identity }) {
  const [refresh, setRefresh] = useState(0)
  const collection = "/api/v1/mirror-intents"
  const listing = useResource<{ intents: MirrorIntent[] }>(record ? undefined : collection, refresh)
  const detail = useResource<{ intent: MirrorIntent }>(record ? `${collection}/${encodeURIComponent(record)}` : undefined, refresh)
  const retry = () => setRefresh(refresh + 1)
  const resource = record ? detail : listing
  return <section className="operator-section" aria-labelledby="mirror-operations">
    <div className="section-lead section-lead--action"><div><h2 id="mirror-operations">Mirror intents</h2><p>Inspect exact origin versions and the platform archives configured for import.</p></div>
      <div className="operator-facts">{record ? <Link href={operationsURL("mirrors")} stay>All intents</Link> : <button onClick={retry}>Refresh intents</button>}</div>
    </div>
    {resource.pending && <Loading>Loading mirror intents…</Loading>}
    {resource.error && <RequestFailure error={resource.error} retry={retry} />}
    {detail.data && <MirrorDetail key={detail.data.intent.id} initial={detail.data.intent} identity={identity} />}
    {listing.data && (listing.data.intents.length ? <ul className="operator-list" aria-label="Mirror intents">{listing.data.intents.map((intent) => <li key={intent.id}>
      <Link href={operationsURL("mirrors", intent.id)} stay className="coordinate">{exactAddress(intent.address, window.location.host)} <code>{intent.version}</code></Link>
      <div className="operator-facts"><MirrorState intent={intent} /></div>
    </li>)}</ul> : <Message title="No mirror intents returned"><p>Configured intents for your permitted namespaces will appear here.</p></Message>)}
  </section>
}

function DeliveryState({ state }: { state: string }) {
  const labels: Record<string, string> = { queued: "Queued", working: "Processing", staged: "Candidate staged", failed: "Failed" }
  return <Status tone={state === "failed" ? "danger" : state === "staged" ? "positive" : "neutral"}>{labels[state] ?? state}</Status>
}

function Deliveries({ record }: { record?: string }) {
  const [refresh, setRefresh] = useState(0)
  const collection = "/api/v1/vcs/jobs"
  const listing = useResource<{ jobs: Delivery[] }>(record ? undefined : collection, refresh)
  const detail = useResource<Delivery>(record ? `${collection}/${encodeURIComponent(record)}` : undefined, refresh)
  const resource = record ? detail : listing
  const retry = () => setRefresh(refresh + 1)
  const delivery = detail.data
  return <section className="operator-section" aria-labelledby="source-deliveries">
    <div className="section-lead section-lead--action"><div><h2 id="source-deliveries">Source deliveries</h2><p>Inspect recorded GitHub App work from tag receipt to candidate staging.</p></div>
      <div className="operator-facts">{record && <Link href={operationsURL("deliveries")} stay>All deliveries</Link>}<button onClick={retry}>{record ? "Refresh delivery" : "Refresh deliveries"}</button></div>
    </div>
    {resource.pending && <Loading>Loading source deliveries…</Loading>}
    {resource.error && <RequestFailure error={resource.error} retry={retry} />}
    {listing.data && (listing.data.jobs.length ? <ul className="operator-list" aria-label="Source deliveries">{listing.data.jobs.map((job) => <li key={job.id}>
      <Link href={operationsURL("deliveries", job.id)} stay className="coordinate">{job.namespace} / {job.tag}</Link>
      <div className="operator-facts"><DeliveryState state={job.state} /><Time date={new Date(job.enqueued_at_ms).toISOString()} /></div>
    </li>)}</ul> : <Message title="No source deliveries returned"><p>Recorded source deliveries will appear here when the registry receives them.</p></Message>)}
    {delivery && <div className="operator-record">
      <RecordHeading>{`${delivery.namespace} / ${delivery.tag}`}</RecordHeading>
      <p className="operator-facts"><code>{delivery.version}</code><DeliveryState state={delivery.state} /></p>
      <dl className="reference-list">
        <div><dt>Job ID</dt><dd><code>{delivery.id}</code></dd></div>
        <div><dt>Delivery ID</dt><dd><code>{delivery.delivery}</code></dd></div>
        <div><dt>Queued</dt><dd><Time date={new Date(delivery.enqueued_at_ms).toISOString()} /></dd></div>
        <div><dt>Attempts</dt><dd>{delivery.attempt}</dd></div>
        <div><dt>Observed revision</dt><dd><code>{delivery.observed_sha}</code></dd></div>
        {delivery.commit && <div><dt>Resolved commit</dt><dd><code>{delivery.commit}</code></dd></div>}
        {delivery.reason && <div><dt>Recorded reason</dt><dd><code>{delivery.reason}</code></dd></div>}
        {delivery.manifest_sha256 && <div><dt>Manifest SHA-256</dt><dd><code className="digest">{delivery.manifest_sha256}</code></dd></div>}
        {delivery.release_id && <div><dt>Release record</dt><dd><Link href={releaseURL(delivery.release_id)}>Open release</Link></dd></div>}
      </dl>
    </div>}
  </section>
}

function RecoveryStatus() {
  const [refresh, setRefresh] = useState(0)
  const status = useResource<Recovery>("/api/v1/recovery", refresh)
  const retry = () => setRefresh(refresh + 1)
  const record = status.data
  const labels: Record<Recovery["state"], string> = {
    ordinary: "Ordinary operation", valid: "Recovery lease valid", trust_required: "Recovery trust required", lease_invalid: "Recovery lease invalid",
  }
  return <section className="operator-section" aria-labelledby="recovery-title">
    <div className="section-lead section-lead--action"><div><h2 id="recovery-title">Recovery status</h2><p>Inspect the current serving mode and recovery lease reported by the registry.</p></div><button onClick={retry}>Refresh recovery status</button></div>
    {status.pending && <Loading>Checking recovery status…</Loading>}
    {status.error && <RequestFailure error={status.error} retry={retry} />}
    {record && <dl className="reference-list">
      <div><dt>Serving mode</dt><dd>{record.mode === "sealed" ? "Sealed" : "Ordinary"}</dd></div>
      <div><dt>Server assessment</dt><dd><Status tone={record.state === "valid" ? "positive" : record.state === "ordinary" ? "neutral" : "danger"}>{labels[record.state] ?? "Unknown recovery status"}</Status></dd></div>
      {record.scope && <div><dt>Scope</dt><dd><code>{record.scope}</code></dd></div>}
      {record.origin && <div><dt>Origin</dt><dd><code>{record.origin}</code></dd></div>}
      {record.epoch !== undefined && <div><dt>Epoch</dt><dd>{record.epoch}</dd></div>}
      {record.cutoff && <div><dt>Snapshot cutoff</dt><dd><Time date={record.cutoff} /></dd></div>}
      {record.expires_at && <div><dt>Lease expiry</dt><dd><Time date={record.expires_at} /></dd></div>}
    </dl>}
  </section>
}

export function OperatorPage({ identity }: { identity?: Identity }) {
  const { location } = useNavigation()
  const isAdmin = can(identity, "admin")
  const canMirror = identity?.mirror_sync === true && (can(identity, "publisher") || can(identity, "approver"))
  const canReadAudit = can(identity, "approver")
  const views = [
    ...(canReadAudit ? [{ id: "registry", label: "Registry" }] : []),
    ...(canMirror ? [{ id: "mirrors", label: "Mirrors" }] : []),
    ...(isAdmin && identity?.vcs === true ? [{ id: "deliveries", label: "Source deliveries" }] : []),
    ...(isAdmin && identity?.recovery === true ? [{ id: "recovery", label: "Recovery" }] : []),
  ]
  const requested = location.query.get("view")
  const view = requested ?? views[0]?.id
  const record = location.query.get("record") ?? undefined
  return <>
    <div className="workspace-heading"><h1>Operations</h1><p>Inspect registry services and recorded release decisions.</p></div>
    {!views.length ? <Message title="Operator access is required"><p>Sign in with a credential authorized for a registry operation.</p></Message> : <>
      {views.length > 1 && <nav className="tab-strip" aria-label="Operations sections">{views.map((item) => <Link key={item.id} href={operationsURL(item.id)} stay aria-current={view === item.id ? "page" : undefined}>{item.label}</Link>)}</nav>}
      {!views.some((item) => item.id === view) ? <Message title="This operation is unavailable"><p>Check that the feature is configured and your credential can access it.</p></Message>
        : view === "mirrors" ? <Mirrors record={record} identity={identity} />
        : view === "deliveries" ? <Deliveries record={record} />
        : view === "recovery" ? <RecoveryStatus /> : <RegistryOverview identity={identity} />}
    </>}
  </>
}
