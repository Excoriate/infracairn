import { useRef, useState } from "react"
import type { ReactNode } from "react"
import { errorMessage, RequestError } from "./api"
import { sourceURL } from "./model"
import type { Expression, Release, Source } from "./model"

export function Status({ tone = "neutral", children }: { tone?: "neutral" | "positive" | "warning" | "danger"; children: ReactNode }) {
  return <span className={`status status--${tone}`}><i className="status__marker" aria-hidden="true" />{children}</span>
}

export function Message({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return <section className="message"><h2>{title}</h2>{children && <div>{children}</div>}{action}</section>
}

export function RequestFailure({ error, retry }: { error: Error; retry: () => void }) {
  const concealed = error instanceof RequestError && (error.status === 404 || error.status === 403)
  const signedOut = error instanceof RequestError && error.status === 401
  return <div role="alert">
    <Message title={concealed ? "This page is unavailable" : signedOut ? "Sign in to continue" : "The request failed"} action={<button onClick={retry}>Try again</button>}>
      <p>{concealed ? "Check the address and your registry access." : signedOut ? "Use a credential that can access this registry." : errorMessage(error)}</p>
    </Message>
  </div>
}

export function Loading({ children = "Loading registry data…" }: { children?: ReactNode }) {
  return <p className="loading" role="status"><span aria-hidden="true" />{children}</p>
}

export function Time({ date }: { date?: string }) {
  if (!date || date.startsWith("0001-01-01")) return <>—</>
  const timestamp = new Date(date)
  if (Number.isNaN(timestamp.valueOf())) return <>Unknown time</>
  return <time dateTime={timestamp.toISOString()} title={timestamp.toISOString()}>
    {new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(timestamp)} UTC
  </time>
}

export function SourceRef({ source, manifest }: { source?: Source; manifest: Release["manifest"] }) {
  if (!source) return null
  const label = `${source.file}:${source.line}`
  const href = sourceURL(manifest, source)
  return href ? <a href={href} className="source-ref" target="_blank" rel="noreferrer">{label}</a> : <span className="source-ref">{label}</span>
}

export function ExpressionView({ expression }: { expression?: Expression }) {
  if (!expression) return <span className="muted">Unspecified</span>
  const value = expression.literal === undefined ? expression.text : JSON.stringify(expression.literal)
  return <span className="expression"><code>{value || expression.evidence}</code><span className="quiet-label">{expression.evidence}</span></span>
}

export function CodeCopy({ code, label }: { code: string; label: string }) {
  const textarea = useRef<HTMLTextAreaElement>(null)
  const [copy, setCopy] = useState<"idle" | "copied" | "manual">("idle")
  async function copyText() {
    try {
      await navigator.clipboard.writeText(code)
      setCopy("copied")
    } catch {
      setCopy("manual")
      textarea.current?.focus()
      textarea.current?.select()
    }
  }
  return <div className="code-block">
    <div className="code-block__head"><strong>{label}</strong><button className="button-text copy-button" type="button" onClick={() => void copyText()}>{copy === "copied" ? "Copied" : "Copy"}</button></div>
    <textarea ref={textarea} readOnly aria-label={label} spellCheck={false} rows={code.split("\n").length} value={code} />
    <div className={copy === "manual" ? "code-note" : "sr-only"} role="status">
      {copy === "copied" && `${label} copied.`}
      {copy === "manual" && "Clipboard access is unavailable. The snippet is selected for manual copy."}
    </div>
  </div>
}
