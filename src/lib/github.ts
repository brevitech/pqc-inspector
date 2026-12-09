import { LIMITS, skipReason } from './filetypes'
import type { SkippedFile, SourceFile } from './types'

export interface RepoRef {
  owner: string
  repo: string
  ref?: string
}

/** Accepts "owner/repo", "owner/repo@ref" or a github.com URL (optionally /tree/<ref>). */
export function parseRepoInput(input: string): RepoRef | null {
  let s = input.trim().replace(/\.git$/, '').replace(/\/+$/, '')
  let ref: string | undefined
  const url = s.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([^/]+)\/([^/]+)(?:\/tree\/(.+))?$/i)
  if (url) {
    s = `${url[1]}/${url[2]}`
    ref = url[3]
  } else {
    const at = s.lastIndexOf('@')
    if (at > 0) {
      ref = s.slice(at + 1)
      s = s.slice(0, at)
    }
  }
  const m = s.match(/^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100})$/)
  if (!m) return null
  if (ref !== undefined && !/^[\w./-]{1,250}$/.test(ref)) return null
  return { owner: m[1], repo: m[2], ref: ref || undefined }
}

const API = 'https://api.github.com'

export async function gh(path: string, token?: string, accept = 'application/vnd.github+json', signal?: AbortSignal): Promise<Response> {
  const headers: Record<string, string> = { Accept: accept, 'X-GitHub-Api-Version': '2022-11-28' }
  if (token) headers.Authorization = `Bearer ${token}`
  const res = await fetch(API + path, { headers, signal })
  if (!res.ok) {
    if ((res.status === 403 || res.status === 429) && res.headers.get('x-ratelimit-remaining') === '0') {
      const reset = Number(res.headers.get('x-ratelimit-reset')) * 1000
      const when = reset ? ` Resets at ${new Date(reset).toLocaleTimeString()}.` : ''
      throw new Error(`GitHub API rate limit reached. Add a token or try again later.${when}`)
    }
    if (res.status === 404) throw new Error('Repository or ref not found. Private repos need a token with read access.')
    if (res.status === 401) throw new Error('GitHub rejected the token.')
    throw new Error(`GitHub API error ${res.status}`)
  }
  return res
}

export const encPath = (p: string) => p.split('/').map(encodeURIComponent).join('/')

export interface GithubFetchResult {
  files: SourceFile[]
  skipped: SkippedFile[]
  warnings: string[]
  ref: string
  bytes: number
}

export async function fetchRepoFiles(
  target: RepoRef,
  opts: { token?: string; includeVendor?: boolean; onProgress?: (done: number, total: number) => void },
): Promise<GithubFetchResult> {
  const { owner, repo } = target
  const token = opts.token?.trim() || undefined
  const warnings: string[] = []
  const meta = await (await gh(`/repos/${owner}/${repo}`, token)).json()
  const ref: string = target.ref || meta.default_branch
  const tree = await (await gh(`/repos/${owner}/${repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`, token)).json()
  if (tree.truncated) warnings.push('GitHub truncated the file tree (very large repository); some files were not listed.')

  const skipped: SkippedFile[] = []
  const wanted: { path: string; size: number }[] = []
  let planned = 0
  for (const e of tree.tree as { path: string; type: string; size?: number }[]) {
    if (e.type !== 'blob') continue
    const reason = skipReason(e.path, e.size ?? 0, opts.includeVendor)
    if (reason) {
      if (reason !== 'unsupported file type' && reason !== 'vendored or build directory') skipped.push({ path: e.path, reason })
      continue
    }
    if (wanted.length >= LIMITS.githubMaxFiles || planned + (e.size ?? 0) > LIMITS.githubMaxBytes) {
      skipped.push({ path: e.path, reason: 'repository scan limit reached' })
      continue
    }
    planned += e.size ?? 0
    wanted.push({ path: e.path, size: e.size ?? 0 })
  }
  if (skipped.some((s) => s.reason === 'repository scan limit reached'))
    warnings.push(`Scan capped at ${LIMITS.githubMaxFiles} files / ${LIMITS.githubMaxBytes / 1024 / 1024} MB. Download the repo and scan locally for full coverage.`)

  const files: SourceFile[] = []
  let done = 0
  let bytes = 0
  const fetchOne = async (path: string): Promise<string> => {
    if (token) {
      const r = await gh(`/repos/${owner}/${repo}/contents/${encPath(path)}?ref=${encodeURIComponent(ref)}`, token, 'application/vnd.github.raw+json')
      return r.text()
    }
    const r = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${encPath(ref)}/${encPath(path)}`)
    if (!r.ok) throw new Error(`HTTP ${r.status}`)
    return r.text()
  }
  let idx = 0
  const worker = async () => {
    while (idx < wanted.length) {
      const item = wanted[idx++]
      try {
        const text = await fetchOne(item.path)
        files.push({ path: item.path, text })
        bytes += text.length
      } catch (e) {
        skipped.push({ path: item.path, reason: `fetch failed (${(e as Error).message})` })
        if (/rate limit/i.test((e as Error).message)) throw e
      }
      opts.onProgress?.(++done, wanted.length)
    }
  }
  await Promise.all(Array.from({ length: 8 }, worker))
  return { files, skipped, warnings, ref, bytes }
}
