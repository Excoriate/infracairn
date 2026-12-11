import { useEffect, useRef, useState } from "react"
import { RequestError, useResource } from "./api"
import { CodeCopy, RequestFailure, Status, Time } from "./components"
import { releaseURL } from "./model"
import type { Release } from "./model"
import { Link, useNavigation } from "./navigation"

interface ArtifactAttestation {
  id: string
  release_id: string
  namespace: string
  archive_sha256: string
  os?: string
  arch?: string
  format: string
  specification_version?: string
  document_sha256: string
  key_id: string
  status: "publisher-submitted"
  signer_key_sha256: string
  observed_at: string
  actor: string
}

interface DeploymentObservation {
  report: {
    profile: string
    target: string
    engine: string
    engine_version: string
    workflow: string
    observed_at: string
    result: "deployed" | "failed" | "unknown"
    release: { release_id: string; manifest_sha256: string; archive_sha256: string }
  }
  accepted_at: string
  retain_until: string
  statement_sha256: string
  signer_sha256: string
}

const digest = /^[a-f0-9]{64}$/
const formats = new Map([
  ["slsa-provenance", "SLSA provenance"], ["spdx", "SPDX SBOM"], ["cyclonedx", "CycloneDX SBOM"],
])

function artifactDigest(release: Release, os?: string, arch?: string) {
  if (release.manifest.kind === "module") return release.manifest.archive?.sha256
  return release.manifest.platforms?.find((platform) => platform.os === os && platform.arch === arch)?.archive.sha256
}

function attestationMatches(record: ArtifactAttestation, release: Release) {
  return record.release_id === release.id && record.namespace === release.manifest.namespace && record.status === "publisher-submitted" &&
    (release.manifest.kind !== "module" || (!record.os && !record.arch)) &&
    digest.test(record.archive_sha256) && record.archive_sha256 === artifactDigest(release, record.os, record.arch)
}

function responseHidden(error?: Error) {
  return error instanceof RequestError && (error.status === 401 || error.status === 403 || error.status === 404)
}

function AttestationRecord({ record, release, linked }: { record: ArtifactAttestation; release: Release; linked: boolean }) {
  const disclosure = useRef<HTMLDetailsElement>(null)
  useEffect(() => {
    if (linked && disclosure.current) {
      disclosure.current.open = true
      disclosure.current.querySelector("summary")?.focus()
    }
  }, [linked])
  const title = formats.get(record.format) ?? record.format
  const target = record.os && record.arch ? `${record.os}/${record.arch}` : "Module archive"
  const share = `${releaseURL(release.id)}?${new URLSearchParams({ tab: "evidence", attestation: record.id })}`
  const command = digest.test(release.id) && digest.test(record.id) ? `infracairn attest show ${release.id} ${record.id}` : undefined
  return <details className="contract-record" ref={disclosure}>
    <summary><span><strong>{title}</strong><span>{target} · <Time date={record.observed_at} /></span></span><Status>Publisher submitted</Status></summary>
    <div className="contract-record__body">
      <dl className="evidence-details">
        {record.specification_version && <div><dt>Specification</dt><dd><code>{record.specification_version}</code></dd></div>}
        <div><dt>Recorded by</dt><dd>{record.actor}</dd></div>
        <div><dt>Signing key</dt><dd><code>{record.key_id}</code></dd></div>
        <div><dt>Signer key SHA-256</dt><dd><code>{record.signer_key_sha256}</code></dd></div>
        <div><dt>Archive SHA-256</dt><dd><code>{record.archive_sha256}</code></dd></div>
        <div><dt>Document SHA-256</dt><dd><code>{record.document_sha256}</code></dd></div>
      </dl>
      {command && <CodeCopy code={command} label={`Retrieve ${title} · ${target}`} />}
      {!linked && <Link href={share} stay>Link to this attestation</Link>}
    </div>
  </details>
}

export function Attestations({ release }: { release: Release }) {
  const { location } = useNavigation()
  const requested = location.query.get("attestation")
  const [refresh, setRefresh] = useState(0)
  const list = useResource<{ attestations: ArtifactAttestation[] }>(`/api/v1/releases/${encodeURIComponent(release.id)}/attestations`, refresh)
  const records = list.data?.attestations ?? []
  const bound = records.filter((record) => attestationMatches(record, release))
  if (responseHidden(list.error) || (!list.error && !records.length && !(requested && list.data))) return null
  return <section className="release-observations" aria-labelledby="attestations-title">
    <header className="section-lead"><h2 id="attestations-title">Artifact attestations</h2><p>Publisher-submitted records bound to this release’s admitted archives.</p></header>
    {list.error && <RequestFailure error={list.error} retry={() => setRefresh(refresh + 1)} />}
    {requested && list.data && !bound.some((record) => record.id === requested) && <p className="notice" role="status">This attestation summary is unavailable for the selected release.</p>}
    {bound.length < records.length && <p className="notice">The registry returned metadata that could not be matched to the selected release archive.</p>}
    <div className="evidence-list">{bound.map((record) => <AttestationRecord key={record.id} record={record} release={release} linked={record.id === requested} />)}</div>
  </section>
}

function deploymentMatches(observation: DeploymentObservation, release: Release) {
  const { report } = observation
  const [os, arch] = report.target.split("_", 2)
  return report.release.release_id === release.id && report.release.manifest_sha256 === release.manifest_sha256 &&
    digest.test(report.release.archive_sha256) && report.release.archive_sha256 === artifactDigest(release, os, arch)
}

function DeploymentRecord({ observation }: { observation: DeploymentObservation }) {
  const { report } = observation
  const outcome = report.result === "deployed" ? "Deployment reported" : report.result === "failed" ? "Failure reported" : "Outcome unknown"
  return <details className="contract-record">
    <summary><span><strong>{report.profile}</strong><span>{report.target} · {report.engine} {report.engine_version}</span></span>
      <Status tone={report.result === "deployed" ? "positive" : report.result === "failed" ? "danger" : "warning"}>{outcome}</Status></summary>
    <div className="contract-record__body">
      <dl className="evidence-details">
        <div><dt>Reporting workflow</dt><dd>{report.workflow}</dd></div>
        <div><dt>Observed</dt><dd><Time date={report.observed_at} /></dd></div>
        <div><dt>Accepted</dt><dd><Time date={observation.accepted_at} /></dd></div>
        <div><dt>Retained until</dt><dd><Time date={observation.retain_until} /></dd></div>
        <div><dt>Archive SHA-256</dt><dd><code>{report.release.archive_sha256}</code></dd></div>
        <div><dt>Statement SHA-256</dt><dd><code>{observation.statement_sha256}</code></dd></div>
        <div><dt>Signer SHA-256</dt><dd><code>{observation.signer_sha256}</code></dd></div>
      </dl>
    </div>
  </details>
}

export function Deployments({ release }: { release: Release }) {
  const [refresh, setRefresh] = useState(0)
  const list = useResource<{ deployments: DeploymentObservation[] }>(`/api/v1/releases/${encodeURIComponent(release.id)}/deployments`, refresh)
  const records = list.data?.deployments ?? []
  const bound = records.filter((observation) => deploymentMatches(observation, release))
  if (responseHidden(list.error) || (!list.error && !records.length)) return null
  return <section className="release-observations" aria-labelledby="deployment-observations-title">
    <header className="section-lead"><h2 id="deployment-observations-title">Deployment observations</h2><p>Private, signed outcomes reported by enrolled workflows for this exact release.</p></header>
    {list.error && <RequestFailure error={list.error} retry={() => setRefresh(refresh + 1)} />}
    {bound.length < records.length && <p className="notice">The registry returned reports that could not be matched to the selected release archive.</p>}
    <div className="evidence-list">{bound.map((observation) => <DeploymentRecord key={observation.statement_sha256} observation={observation} />)}</div>
  </section>
}
