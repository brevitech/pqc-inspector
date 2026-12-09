// Free public APIs used by the trust report. All are called directly from the browser.
import { gh } from '../github'
import type { Dep } from './deps'

export type SourceStatus = 'ok' | 'not-found' | 'unavailable' | 'skipped'
export interface SourceResult<T> {
  status: SourceStatus
  data?: T
  note?: string
}

export interface RepoFacts {
  fullName: string
  description: string | null
  htmlUrl: string
  createdAt: string
  pushedAt: string
  stars: number
  forks: number
  watchers: number
  openIssues: number
  archived: boolean
  fork: boolean
  parent: string | null
  license: string | null
  defaultBranch: string
  hasSecurityPolicy?: boolean
  owner: { login: string; type: string; createdAt: string | null; followers: number | null; publicRepos: number | null }
  contributors: number | null
  commits: number | null
  releases: number | null
}

/** Total item count from a per_page=1 request's Link header (or body length when there is one page). */
async function countVia(path: string, token: string | undefined, signal?: AbortSignal): Promise<number | null> {
  try {
    const res = await gh(path + (path.includes('?') ? '&' : '?') + 'per_page=1', token, undefined, signal)
    const last = /[?&]page=(\d+)>;\s*rel="last"/.exec(res.headers.get('link') ?? '')
    if (last) return Number(last[1])
    const body = await res.json()
    return Array.isArray(body) ? body.length : null
  } catch (e) {
    if ((e as Error).name === 'AbortError' || /rate limit/i.test((e as Error).message)) throw e
    return null
  }
}

export async function fetchRepoFacts(owner: string, repo: string, token?: string, signal?: AbortSignal): Promise<RepoFacts> {
  const meta = await (await gh(`/repos/${owner}/${repo}`, token, undefined, signal)).json()
  const login: string = meta.owner?.login ?? owner
  const [user, contributors, commits, releases] = await Promise.all([
    gh(`/users/${encodeURIComponent(login)}`, token, undefined, signal).then((r) => r.json()).catch((e) => {
      if ((e as Error).name === 'AbortError') throw e
      return null
    }),
    countVia(`/repos/${owner}/${repo}/contributors?anon=1`, token, signal),
    countVia(`/repos/${owner}/${repo}/commits`, token, signal),
    countVia(`/repos/${owner}/${repo}/releases`, token, signal),
  ])
  return {
    fullName: meta.full_name,
    description: meta.description ?? null,
    htmlUrl: meta.html_url,
    createdAt: meta.created_at,
    pushedAt: meta.pushed_at,
    stars: meta.stargazers_count ?? 0,
    forks: meta.forks_count ?? 0,
    watchers: meta.subscribers_count ?? 0,
    openIssues: meta.open_issues_count ?? 0,
    archived: !!meta.archived,
    fork: !!meta.fork,
    parent: meta.parent?.full_name ?? null,
    license: meta.license?.spdx_id && meta.license.spdx_id !== 'NOASSERTION' ? meta.license.spdx_id : meta.license ? 'Other' : null,
    defaultBranch: meta.default_branch,
    owner: {
      login,
      type: meta.owner?.type ?? 'User',
      createdAt: user?.created_at ?? null,
      followers: user?.followers ?? null,
      publicRepos: user?.public_repos ?? null,
    },
    contributors,
    commits,
    releases,
  }
}

export interface ScorecardData {
  score: number
  date: string
  via: 'OpenSSF Scorecard API' | 'deps.dev'
  checks: { name: string; score: number; reason: string }[]
}

export async function fetchScorecard(owner: string, repo: string, signal?: AbortSignal): Promise<SourceResult<ScorecardData>> {
  try {
    const res = await fetch(`https://api.securityscorecards.dev/projects/github.com/${owner}/${repo}`, { signal })
    if (res.status === 404) return { status: 'not-found', note: 'Scorecard has not scanned this repository.' }
    if (!res.ok) return { status: 'unavailable', note: `HTTP ${res.status}` }
    const j = await res.json()
    return {
      status: 'ok',
      data: {
        score: j.score,
        date: j.date,
        via: 'OpenSSF Scorecard API',
        checks: (j.checks ?? []).map((c: { name: string; score: number; reason: string }) => ({ name: c.name, score: c.score, reason: c.reason })),
      },
    }
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
    return { status: 'unavailable', note: 'Could not reach api.securityscorecards.dev.' }
  }
}

export interface DepsDevProject {
  scorecard?: ScorecardData
  ossFuzz: boolean
  starsCount?: number
}

export async function fetchDepsDevProject(owner: string, repo: string, signal?: AbortSignal): Promise<SourceResult<DepsDevProject>> {
  try {
    const res = await fetch(`https://api.deps.dev/v3/projects/${encodeURIComponent(`github.com/${owner}/${repo}`.toLowerCase())}`, { signal })
    if (res.status === 404) return { status: 'not-found', note: 'deps.dev does not know this repository.' }
    if (!res.ok) return { status: 'unavailable', note: `HTTP ${res.status}` }
    const j = await res.json()
    const sc = j.scorecard
    return {
      status: 'ok',
      data: {
        ossFuzz: !!j.ossFuzz,
        starsCount: j.starsCount,
        scorecard: sc
          ? {
              score: sc.overallScore,
              date: sc.date,
              via: 'deps.dev',
              checks: (sc.checks ?? []).map((c: { name: string; score: number; reason: string }) => ({ name: c.name, score: c.score, reason: c.reason })),
            }
          : undefined,
      },
    }
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
    return { status: 'unavailable', note: 'Could not reach api.deps.dev.' }
  }
}

export interface VulnHit {
  id: string
  dep: Dep
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown'
  summary?: string
  malicious: boolean
}

const OSV = 'https://api.osv.dev/v1'

function osvSeverity(v: { database_specific?: { severity?: string }; severity?: { type: string; score: string }[] }): VulnHit['severity'] {
  const s = v.database_specific?.severity?.toUpperCase()
  if (s === 'CRITICAL') return 'critical'
  if (s === 'HIGH') return 'high'
  if (s === 'MODERATE' || s === 'MEDIUM') return 'medium'
  if (s === 'LOW') return 'low'
  return 'unknown'
}

export async function fetchOsv(deps: Dep[], signal?: AbortSignal): Promise<SourceResult<VulnHit[]>> {
  if (!deps.length) return { status: 'skipped', note: 'No pinned dependencies found (package-lock.json, requirements.txt, go.mod, Cargo.lock).' }
  try {
    const res = await fetch(`${OSV}/querybatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries: deps.map((d) => ({ package: { ecosystem: d.ecosystem, name: d.name }, version: d.version })) }),
      signal,
    })
    if (!res.ok) return { status: 'unavailable', note: `OSV HTTP ${res.status}` }
    const j = (await res.json()) as { results: { vulns?: { id: string }[] }[] }
    const hits: VulnHit[] = []
    j.results.forEach((r, i) => {
      for (const v of r.vulns ?? []) hits.push({ id: v.id, dep: deps[i], severity: 'unknown', malicious: v.id.startsWith('MAL-') })
    })
    // Look up details (severity, summary) for up to 300 distinct advisories, 10 at a time.
    const ids = [...new Set(hits.map((h) => h.id))].slice(0, 300)
    const details = new Map<string, { severity: VulnHit['severity']; summary?: string }>()
    let next = 0
    const worker = async () => {
      while (next < ids.length) {
        const id = ids[next++]
        try {
          const d = await (await fetch(`${OSV}/vulns/${encodeURIComponent(id)}`, { signal })).json()
          details.set(id, { severity: osvSeverity(d), summary: d.summary })
        } catch (e) {
          if ((e as Error).name === 'AbortError') throw e
        }
      }
    }
    await Promise.all(Array.from({ length: 10 }, worker))
    for (const h of hits) Object.assign(h, details.get(h.id) ?? {})
    for (const h of hits) if (h.malicious) h.severity = 'critical'
    return { status: 'ok', data: hits, note: `${deps.length} dependencies checked` }
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
    return { status: 'unavailable', note: 'Could not reach api.osv.dev.' }
  }
}
