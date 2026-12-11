import { lazy, StrictMode, Suspense, useEffect, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import { errorMessage, jsonBody, request, useResource } from "./api"
import { Catalog } from "./catalog"
import { Loading, Message, RequestFailure } from "./components"
import { can } from "./model"
import type { Identity } from "./model"
import { Link, Navigation, useNavigation } from "./navigation"
import "./tokens.css"
import "./styles.css"

const ReleasePage = lazy(async () => ({ default: (await import("./release")).ReleasePage }))
const PublishPage = lazy(async () => ({ default: (await import("./manage")).PublishPage }))
const OperatorPage = lazy(async () => ({ default: (await import("./operate")).OperatorPage }))

function Account({ identity, refresh }: { identity?: Identity; refresh: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const accountButton = useRef<HTMLButtonElement>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  function show() {
    setError("")
    dialog.current?.showModal()
    dialog.current?.querySelector<HTMLInputElement>('input[name="token"]')?.focus()
  }
  return <div className="account">
    <button ref={accountButton} type="button" className="account-trigger" onClick={show}><span className="account-dot" aria-hidden="true" />{identity?.actor ? "Account" : "Sign in"}</button>
    <dialog ref={dialog} className="account-dialog" aria-label="Registry account" onClose={() => {
      const field = dialog.current?.querySelector<HTMLInputElement>("input")
      if (field) field.value = ""
      accountButton.current?.focus()
    }}>
      <div className="dialog-heading"><h2>{identity?.actor ? "Registry account" : "Sign in"}</h2><button className="button-text" onClick={() => dialog.current?.close()}>Close</button></div>
      {identity?.actor ? <><p>Signed in as <strong>{identity.actor}</strong>.</p><button disabled={busy} className="button-primary" onClick={async () => {
        setBusy(true)
        setError("")
        try {
          await request("/api/v1/session", { method: "DELETE" })
          try { window.sessionStorage.removeItem("infracairn:catalog") } catch { /* Optional, noncredential UI persistence. */ }
          dialog.current?.close()
          refresh()
        } catch (issue) { setError(errorMessage(issue)) }
        finally { setBusy(false) }
      }}>Sign out</button></> : <form onSubmit={async (event) => {
        event.preventDefault()
        if (busy) return
        const submitted = new FormData(event.currentTarget)
        setBusy(true)
        setError("")
        try {
          await request("/api/v1/session", { method: "POST", ...jsonBody({ token: submitted.get("token") }) })
          dialog.current?.close()
          refresh()
        } catch (issue) { setError(errorMessage(issue)) }
        finally { setBusy(false) }
      }}>
        <label htmlFor="account-credential">Registry access token</label>
        <input id="account-credential" name="token" type="password" autoComplete="current-password" maxLength={4000} required />
        <p>Use a credential issued for this InfraCairn registry.</p>
        <button disabled={busy} className="button-primary">{busy ? "Signing in…" : "Sign in"}</button>
      </form>}
      {!identity?.actor && identity?.oidc === true && <div className="account-sso"><a href="/auth/oidc/start" className="button-text">Sign in with OpenID Connect</a></div>}
      {error && <p className="form-error" role="alert">{error}</p>}
    </dialog>
  </div>
}

function App() {
  const { location } = useNavigation()
  const [revision, setRevision] = useState(0)
  const session = useResource<Identity>("/api/v1/whoami", revision)
  const identity = session.data
  const heading = useRef<HTMLElement>(null)
  const firstView = useRef(true)
  const isCatalog = location.path === "/"
  const release = location.path.match(/^\/releases\/([a-zA-Z0-9._~-]+)\/?$/)
  const publish = location.path === "/publish"
  const operate = location.path === "/operate"
  const locationTitle = isCatalog ? "Catalog" : release ? "Release" : publish ? "Publish" : operate ? "Operations" : "Page unavailable"
  const protectionPending = (publish || operate) && (session.pending || session.error)

  const search = location.query.toString()
  useEffect(() => {
    if (!isCatalog) return
    try { window.sessionStorage.setItem("infracairn:catalog", search) } catch { /* Optional, noncredential UI persistence. */ }
  }, [isCatalog, search])

  useEffect(() => { document.title = `InfraCairn · ${locationTitle}` }, [locationTitle])
  useEffect(() => {
    if (firstView.current) { firstView.current = false; return }
    if (!location.position.result) heading.current?.focus({ preventScroll: true })
  }, [locationTitle, location.position.result])

  return <>
    <a className="skip-link" href="#main-content">Skip to content</a>
    <header className="masthead">
      <div className="masthead__inner">
        <Link className="brand" href="/">
          <img className="cairn" src="/mark.webp" alt="" width="31" height="31" /><span>InfraCairn</span>
        </Link>
        <nav className="main-navigation" aria-label="Primary">
          <Link aria-current={isCatalog || release ? "page" : undefined} href="/">Catalog</Link>
          {can(identity, "publisher") && <Link aria-current={location.path === "/publish" ? "page" : undefined} href="/publish">Publish</Link>}
          {(can(identity, "approver") || (identity?.mirror_sync && can(identity, "publisher"))) && <Link aria-current={location.path === "/operate" ? "page" : undefined} href="/operate">Operations</Link>}
        </nav>
        <Account identity={identity} refresh={() => setRevision(revision + 1)} />
      </div>
    </header>
    <main id="main-content" className="sheet" tabIndex={-1} ref={heading} key={revision}>
      <Suspense fallback={<Loading>Loading registry view…</Loading>}>
        {protectionPending ? <>
          <div className="workspace-heading"><h1>{publish ? "Publish a release" : "Operations"}</h1></div>
          {session.error ? <RequestFailure error={session.error} retry={() => setRevision(revision + 1)} /> : <Loading>Checking registry access…</Loading>}
        </> : isCatalog ? <Catalog identity={identity} />
          : release ? <ReleasePage id={release[1]} identity={identity} />
          : publish ? <PublishPage identity={identity} />
          : operate ? <OperatorPage identity={identity} />
          : <><h1>Page unavailable</h1><Message title="Check the registry address" action={<Link className="button-primary" href="/">Back to catalog</Link>} /></>}
      </Suspense>
    </main>
  </>
}

const mount = document.getElementById("root")
if (!mount) throw new Error("The registry mount point is missing.")
createRoot(mount).render(<StrictMode><Navigation><App /></Navigation></StrictMode>)
