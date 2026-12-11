import { useEffect, useState } from "react"

export type ProfileBlock = { profile: string; reason: string }

export class RequestError extends Error {
  constructor(public status: number, public code: string, message: string, public profiles: ProfileBlock[] = []) {
    super(message)
    this.name = "RequestError"
  }
}

export async function request<T>(path: string, options: RequestInit = {}, acceptUnavailable = false): Promise<T> {
  const headers = new Headers(options.headers)
  headers.set("Accept", "application/json")
  const reply = await fetch(path, { ...options, headers, credentials: "same-origin", cache: "no-store" })
  if (!reply.ok) {
    const body = await reply.json().catch(() => undefined) as { code?: string; message?: string; database?: string; profiles?: unknown } | undefined
    if (acceptUnavailable && reply.status === 503 && body?.database) return body as T
    const profiles = reply.status === 422 && body?.code === "evidence_required" && Array.isArray(body.profiles)
      ? body.profiles.filter((entry): entry is ProfileBlock => entry && typeof entry.profile === "string" && typeof entry.reason === "string") : []
    throw new RequestError(reply.status, body?.code ?? "", body?.message ?? `Registry request failed (${reply.status}).`, profiles)
  }
  if (reply.status === 204) return undefined as T
  return await reply.json() as T
}

export function jsonBody(value: unknown): RequestInit {
  return { headers: { "Content-Type": "application/json" }, body: JSON.stringify(value) }
}

export interface Resource<T> {
  pending: boolean
  data?: T
  error?: Error
}

export function useResource<T>(url?: string, refresh = 0, retain = false, acceptUnavailable = false): Resource<T> {
  const key = `${url ?? ""}#${refresh}`
  const [record, setRecord] = useState<{ key: string; data?: T; error?: Error }>({ key: "" })
  useEffect(() => {
    if (!url) return
    const controller = new AbortController()
    void request<T>(url, { signal: controller.signal }, acceptUnavailable).then(
      (data) => { if (!controller.signal.aborted) setRecord({ key, data }) },
      (failure: unknown) => {
        if (!controller.signal.aborted) {
          const error = failure instanceof Error ? failure : new Error("The registry could not be contacted.")
          setRecord({ key, error })
        }
      },
    )
    return () => controller.abort()
  }, [acceptUnavailable, key, url])
  if (!url) return { pending: false }
  if (record.key !== key) return { pending: true, data: retain ? record.data : undefined }
  return { pending: false, data: record.data, error: record.error }
}

export function errorMessage(failure: unknown): string {
  if (failure instanceof RequestError) return failure.message
  return "Could not reach the registry. Check your connection and try again."
}
