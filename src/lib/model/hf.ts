// Hugging Face Hub access. Public, read-only and called directly from the browser.
import { encPath } from '../github'

export const HF = 'https://huggingface.co'

export interface ModelRef {
  /** "owner/name", or a bare name for a few old models such as "gpt2". */
  id: string
  rev?: string
  /** A specific file in the link. */
  file?: string
  /** Quantization tag from an Ollama-style name such as hf.co/owner/name:Q4_K_M. */
  quant?: string
}

/** Accepts owner/name, owner/name:QUANT, and huggingface.co or hf.co links to a model, folder or file. */
export function parseModelInput(input: string): ModelRef | null {
  let s = input.trim().replace(/[?#].*$/, '').replace(/\/+$/, '')
  const isUrl = /^(?:https?:\/\/)?(?:www\.)?(?:huggingface\.co|hf\.co)\//i.test(s)
  if (!isUrl && /^https?:/i.test(s)) return null
  s = s.replace(/^(?:https?:\/\/)?(?:www\.)?(?:huggingface\.co|hf\.co)\//i, '').replace(/^models\//, '')
  try {
    s = s.split('/').map(decodeURIComponent).join('\0')
  } catch {
    return null
  }
  const parts = s.split('\0')
  if (parts.some((x) => !x || x === '..' || x === '.')) return null
  const at = parts.findIndex((x, i) => (i === 1 || i === 2) && /^(tree|blob|resolve|raw)$/.test(x))
  const idParts = at > 0 ? parts.slice(0, at) : parts
  let quant: string | undefined
  const last = idParts.length - 1
  const q = /^(.+):([\w.-]+)$/.exec(idParts[last])
  if (q) [idParts[last], quant] = [q[1], q[2]]
  if (idParts.length > 2 || !idParts.every((x) => /^[A-Za-z0-9][\w.-]{0,95}$/.test(x))) return null
  if (['datasets', 'spaces', 'docs', 'papers', 'collections', 'api'].includes(idParts[0])) return null
  const rev = at > 0 ? parts[at + 1] : undefined
  const path = at > 0 ? parts.slice(at + 2).join('/') : ''
  if (at > 0 && !rev) return null
  return { id: idParts.join('/'), rev, file: path && /^(blob|resolve|raw)$/.test(parts[at]) ? path : undefined, quant }
}

export interface HubFile {
  path: string
  size: number
  sha256: string | null
}

export interface ModelInfo {
  id: string
  owner: string | null
  sha: string
  createdAt: string | null
  lastModified: string | null
  downloads: number
  likes: number
  gated: boolean
  license: string | null
  baseModels: string[]
  files: HubFile[]
  /** Result of Hugging Face's own malware and pickle scans. null when not reported. */
  scan: { done: boolean; issues: { path: string; level: string }[] } | null
}

async function json(url: string, signal?: AbortSignal) {
  const res = await fetch(url, { signal })
  if (!res.ok) {
    if (res.status === 401 || res.status === 403 || res.status === 404) throw new Error('Model not found. It may be private, or the name may be wrong.')
    if (res.status === 429) throw new Error('Hugging Face rate limit reached. Try again in a few minutes.')
    throw new Error(`Hugging Face error ${res.status}`)
  }
  return res.json()
}

const strings = (v: unknown): string[] => (typeof v === 'string' ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])

/** Turns the Hub API's model JSON into ModelInfo. */
export function toModelInfo(j: any): ModelInfo {
  const id = String(j.id ?? j.modelId)
  const sec = j.securityRepoStatus
  return {
    id,
    owner: id.includes('/') ? id.split('/')[0] : null,
    sha: String(j.sha),
    createdAt: j.createdAt ?? null,
    lastModified: j.lastModified ?? null,
    downloads: j.downloads ?? 0,
    likes: j.likes ?? 0,
    gated: !!j.gated,
    license: strings(j.cardData?.license)[0] ?? null,
    baseModels: strings(j.cardData?.base_model),
    files: (j.siblings ?? []).map((s: any) => ({ path: String(s.rfilename), size: s.size ?? s.lfs?.size ?? 0, sha256: s.lfs?.sha256 ?? null })),
    scan: sec ? { done: !!sec.scansDone, issues: (sec.filesWithIssues ?? []).map((f: any) => ({ path: String(f.path), level: String(f.level) })) } : null,
  }
}

export async function fetchModelInfo(ref: ModelRef, signal?: AbortSignal): Promise<ModelInfo> {
  const rev = ref.rev ? `/revision/${encodeURIComponent(ref.rev)}` : ''
  return toModelInfo(await json(`${HF}/api/models/${encPath(ref.id)}${rev}?blobs=true&securityStatus=true`, signal))
}

export interface Uploader {
  name: string
  type: 'user' | 'organization'
  createdAt: string | null
  verified: boolean
  followers: number | null
  models: number | null
}

export async function fetchUploader(name: string, signal?: AbortSignal): Promise<Uploader | null> {
  for (const type of ['organization', 'user'] as const) {
    try {
      const res = await fetch(`${HF}/api/${type}s/${encodeURIComponent(name)}/overview`, { signal })
      if (!res.ok) continue
      const j = await res.json()
      return { name, type, createdAt: j.createdAt ?? null, verified: !!j.isVerified, followers: j.numFollowers ?? null, models: j.numModels ?? null }
    } catch (e) {
      if ((e as Error).name === 'AbortError') throw e
    }
  }
  return null
}

export const fileUrl = (id: string, rev: string, path: string) => `${HF}/${encPath(id)}/resolve/${encodeURIComponent(rev)}/${encPath(path)}`
export const filePage = (id: string, rev: string, path: string) => `${HF}/${encPath(id)}/blob/${encodeURIComponent(rev)}/${encPath(path)}`
