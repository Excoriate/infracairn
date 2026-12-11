import { useState } from "react"
import { errorMessage, request } from "./api"
import { Message, Status } from "./components"
import { can, releaseURL } from "./model"
import type { Artifact, Identity, Platform, Release } from "./model"
import { Link } from "./navigation"

type Upload = { key: number; os: string; arch: string }
type Prepared = { data: FormData; coordinate: string; version: string; artifactCount: number; digest?: string }
type PublishReply = Release | { release: Release; created?: boolean }

const fileLimit = 128 * 1024 * 1024
let nextTarget = 1

function field(data: FormData, name: string) {
  return String(data.get(name) ?? "").trim()
}

function selectedFile(data: FormData, name: string) {
  const file = data.get(name)
  if (!(file instanceof File) || !file.size) throw new Error("Choose a non-empty file for every artifact field.")
  if (file.size > fileLimit) throw new Error("This file exceeds the browser upload limit of 128 MiB. Use the publishing API for large artifacts.")
  return file
}

async function artifact(file: File): Promise<Artifact> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", await file.arrayBuffer()))
  const digits = "0123456789abcdef"
  const sha256 = Array.from(digest, (byte) => digits[byte >>> 4] + digits[byte & 15]).join("")
  return { filename: file.name, size: file.size, sha256 }
}

async function prepare(form: FormData, targets: Upload[]): Promise<Prepared> {
  if (!crypto.subtle) throw new Error("This page cannot calculate artifact hashes. Open the registry over HTTPS or use the publishing API.")
  const namespace = field(form, "namespace")
  const name = field(form, "name")
  const kind = field(form, "kind")
  const version = field(form, "version")
  const manifest = {
    kind, namespace, name, version,
    title: field(form, "title") || undefined,
    summary: field(form, "summary") || undefined,
    repository: field(form, "repository") || undefined,
    source_commit: field(form, "source_commit") || undefined,
  }
  const upload = new FormData()
  let coordinate = `${namespace}/${name}`
  if (kind === "module") {
    const file = selectedFile(form, "module-file")
    const archive = await artifact(file)
    const system = field(form, "system")
    coordinate += `/${system}`
    upload.set("manifest", JSON.stringify({ ...manifest, system, archive }))
    upload.append("artifact", file)
    return { data: upload, coordinate, version, artifactCount: 1, digest: archive.sha256 }
  }

  const platforms: Platform[] = []
  const files: File[] = []
  const checksums = selectedFile(form, "checksums")
  const signature = selectedFile(form, "signature")
  for (const target of targets) {
    const os = field(form, `os-${target.key}`)
    const arch = field(form, `arch-${target.key}`)
    const file = selectedFile(form, `platform-${target.key}`)
    if (platforms.some((item) => item.os === os && item.arch === arch)) throw new Error("Use one archive per operating system and architecture.")
    platforms.push({ os, arch, archive: await artifact(file) })
    files.push(file)
  }
  const names = [checksums.name, signature.name, ...platforms.map((target) => target.archive.filename)]
  if (new Set(names).size !== names.length) throw new Error("Each artifact needs a distinct filename.")
  upload.set("manifest", JSON.stringify({
    ...manifest,
    platforms,
    protocols: field(form, "protocols").split(/[\s,]+/).filter(Boolean),
    checksums: await artifact(checksums),
    signature: await artifact(signature),
    signing_key: { ascii_armor: field(form, "public-key") },
  }))
  for (const file of [...files, checksums, signature]) upload.append("artifact", file)
  return { data: upload, coordinate, version, artifactCount: names.length }
}

export function PublishPage({ identity }: { identity?: Identity }) {
  const [kind, setKind] = useState<"module" | "provider">("module")
  const [targets, setTargets] = useState<Upload[]>([{ key: 0, os: "linux", arch: "amd64" }])
  const [prepared, setPrepared] = useState<Prepared>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const [success, setSuccess] = useState<Release>()

  function invalidateReview() {
    setPrepared(undefined)
    setSuccess(undefined)
    setError("")
  }

  if (!can(identity, "publisher")) return <>
    <div className="workspace-heading"><h1>Publish a release</h1></div>
    <Message title="Publishing access is required"><p>Sign in with a credential authorized to publish in the intended namespace.</p></Message>
  </>
  return <>
    <div className="workspace-heading"><h1>Publish a release</h1><p>Stage immutable package bytes before making the version available to consumers.</p></div>
    <div className="publish-layout">
      <form className="publish-form" onChange={invalidateReview} onSubmit={async (event) => {
        event.preventDefault()
        if (busy) return
        const data = new FormData(event.currentTarget)
        setError("")
        setBusy(true)
        setSuccess(undefined)
        setPrepared(undefined)
        try {
          setPrepared(await prepare(data, targets))
        } catch (issue) {
          setError(issue instanceof Error ? issue.message : "The files could not be prepared.")
        } finally { setBusy(false) }
      }}>
        <fieldset disabled={busy}>
          <legend>Release coordinate</legend>
          <div className="form-grid">
            <label>Kind<select name="kind" value={kind} onChange={(event) => setKind(event.target.value as "module" | "provider")}><option value="module">Module</option><option value="provider">Provider</option></select></label>
            <label>Namespace{can(identity, "admin")
              ? <input name="namespace" autoComplete="off" required maxLength={63} />
              : <select name="namespace" required defaultValue=""><option value="" disabled>Choose namespace</option>{identity?.namespaces?.map((ns) => <option key={ns}>{ns}</option>)}</select>}</label>
            <label>Package name<input name="name" autoComplete="off" required maxLength={63} /></label>
            {kind === "module" && <label>System<input name="system" autoComplete="off" placeholder="aws" required maxLength={63} /></label>}
            <label>Version<input name="version" placeholder="2.3.0" autoComplete="off" required maxLength={64} /></label>
            <label>Display title <span className="optional">(optional)</span><input name="title" maxLength={160} /></label>
            <label className="full">Summary <span className="optional">(optional)</span><textarea rows={2} name="summary" maxLength={4000} /></label>
          </div>
        </fieldset>
        <fieldset disabled={busy}>
          <legend>Source and artifacts</legend>
          <div className="form-grid">
            <label>Repository URL <span className="optional">(optional)</span><input name="repository" type="url" maxLength={512} /></label>
            <label>Source revision <span className="optional">(optional)</span><input name="source_commit" maxLength={128} /></label>
            {kind === "module"
              ? <label className="full">Module archive<input type="file" name="module-file" accept=".zip,.tar.gz" required /><small>ZIP or tar.gz containing the module source.</small></label>
              : <>
                <label>Plugin protocols<input name="protocols" defaultValue="5.0" required placeholder="5.0, 6.0" /></label>
                <div className="full platform-form">
                  {targets.map((target) => <fieldset className="platform-form__target" key={target.key}><legend>Platform archive</legend><div className="form-grid">
                    <label>Operating system<input name={`os-${target.key}`} defaultValue={target.os} required maxLength={32} /></label>
                    <label>Architecture<input name={`arch-${target.key}`} defaultValue={target.arch} required maxLength={32} /></label>
                    <label className="full">Provider ZIP<input type="file" name={`platform-${target.key}`} accept=".zip" required /></label>
                  </div>{targets.length > 1 && <button className="button-text" type="button" onClick={() => { invalidateReview(); setTargets(targets.filter((item) => item.key !== target.key)) }}>Remove platform</button>}</fieldset>)}
                  {targets.length < 64 && <button type="button" onClick={() => { invalidateReview(); nextTarget += 1; setTargets([...targets, { key: nextTarget, os: "", arch: "" }]) }}>Add platform</button>}
                </div>
                <label>Checksums file<input type="file" name="checksums" required /></label>
                <label>Detached signature<input type="file" name="signature" required /></label>
                <label className="full">Armored public signing key<textarea name="public-key" rows={4} maxLength={512 * 1024} required spellCheck={false} /></label>
              </>}
          </div>
        </fieldset>
        <button type="submit" className="button-primary" disabled={busy}>{busy && !prepared ? "Preparing files…" : "Review upload"}</button>
      </form>
      <aside className="publish-review" aria-label="Upload review">
        <h2>Upload review</h2>
        {!prepared && !success && <p>Review the exact coordinate and files before submitting. Only a separate promotion makes a candidate installable.</p>}
        {prepared && !success && <div className="reveal">
          <dl><div><dt>Coordinate</dt><dd><code>{prepared.coordinate}</code></dd></div><div><dt>Version</dt><dd><code>{prepared.version}</code></dd></div><div><dt>Artifacts</dt><dd>{prepared.artifactCount}</dd></div>
            {prepared.digest && <div><dt>Archive SHA-256</dt><dd><code className="digest">{prepared.digest}</code></dd></div>}</dl>
          <p>Confirm the reviewed artifact set. Retrying the identical request is safe when the bytes and metadata remain unchanged.</p>
          <button type="button" className="button-primary" disabled={busy} onClick={async () => {
            if (busy) return
            setBusy(true)
            setError("")
            try {
              const reply = await request<PublishReply>("/api/v1/releases", { method: "POST", body: prepared.data })
              setSuccess("release" in reply ? reply.release : reply)
            } catch (issue) { setError(errorMessage(issue)) }
            finally { setBusy(false) }
          }}>{busy ? "Submitting candidate…" : "Submit candidate"}</button>
        </div>}
        {success && <div className="reveal" role="status"><Status tone="positive">Candidate recorded</Status><p>The registry accepted the candidate. Open the release record to review its state and evidence.</p><Link className="button-primary" href={releaseURL(success.id)}>Open release <span aria-hidden="true">→</span></Link></div>}
        {error && <p className="form-error" role="alert">{error}</p>}
      </aside>
    </div>
  </>
}
