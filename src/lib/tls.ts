import type { ScanResult } from './types'
import { rulesById } from './rules'

export const API_URL = ((import.meta.env.VITE_API_URL as string | undefined) ?? '').replace(/\/+$/, '')

export async function scanTls(target: string, signal: AbortSignal): Promise<ScanResult> {
  if (!API_URL) throw new Error('The TLS backend is not configured for this deployment.')
  const timeout = AbortSignal.timeout(90_000)
  const res = await fetch(`${API_URL}/api/v1/tls?target=${encodeURIComponent(target)}`, {
    signal: AbortSignal.any([signal, timeout]),
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
  }).catch((e: Error) => {
    if (e.name === 'AbortError' || e.name === 'TimeoutError') throw e
    throw new Error('Could not reach the TLS scanner. It may be starting up (free hosting sleeps when idle); try again in a minute.')
  })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(typeof body.detail === 'string' ? body.detail : `Scanner error ${res.status}`)
  // Never trust shape blindly: keep only findings whose rule we know.
  body.findings = (Array.isArray(body.findings) ? body.findings : []).filter((f: { ruleId?: string }) => f && typeof f.ruleId === 'string' && rulesById[f.ruleId])
  return body as ScanResult
}
