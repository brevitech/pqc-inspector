// Runs a full repo trust report in the browser.
import { gh, encPath, type RepoRef } from '../github'
import { DEFAULT_SKIP_DIRS, skipReason } from '../filetypes'
import { looksBinary, scanText } from '../scanner'
import { computeScore } from '../scoring'
import type { Finding } from '../types'
import { agentReferencedScripts, analyzeFile, analyzeTree, classify, type TrustFinding } from './rules'
import { collectDeps, isManifest } from './deps'
import { IOC_SHA256 } from './ioc'
import { fetchDepsDevProject, fetchOsv, fetchRepoFacts, fetchScorecard, type RepoFacts, type ScorecardData, type SourceResult, type VulnHit } from './sources'
import { computeTrustScore, trustSignals, type TrustScore } from './score'

export const TRUST_LIMITS = { maxFiles: 1500, maxBytes: 40 * 1024 * 1024, maxFileBytes: 1024 * 1024, maxLockBytes: 8 * 1024 * 1024 }

export interface TrustReport {
  target: { owner: string; repo: string; ref: string }
  startedAt: string
  durationMs: number
  facts: RepoFacts
  trustNotes: { text: string; delta: number }[]
  findings: TrustFinding[]
  pqcFindings: Finding[]
  scorecard: ScorecardData | null
  vulns: VulnHit[] | null
  sources: Record<string, { status: SourceResult<unknown>['status']; note?: string }>
  score: TrustScore
  stats: { filesInRepo: number; filesScanned: number; agentFiles: string[]; bytes: number; depsChecked: number; truncated: boolean }
  warnings: string[]
}

export type TrustProgress = (phase: string, done: number, total: number) => void

async function sha256Hex(buf: ArrayBuffer): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', buf)
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/** Order: agent and install files first, then docs, then code. Returns the files to fetch. */
export function planFiles(tree: { path: string; size: number }[]) {
  const picked: { path: string; size: number; prio: number }[] = []
  for (const e of tree) {
    const parts = e.path.split('/')
    const name = (parts[parts.length - 1] ?? '').toLowerCase()
    if (parts.slice(0, -1).some((d) => DEFAULT_SKIP_DIRS.includes(d) && d !== '.vscode')) continue
    if (name.startsWith('.env')) continue
    const kind = classify(e.path)
    const manifest = isManifest(e.path)
    const pqc = skipReason(e.path, e.size) === null
    if (!kind && !manifest && !pqc) continue
    const cap = /lock|\.json$/.test(name) && manifest ? TRUST_LIMITS.maxLockBytes : TRUST_LIMITS.maxFileBytes
    if (e.size > cap) continue
    const prio = kind === 'agent' || kind === 'mcp' || kind === 'install' || kind === 'workflow' || manifest ? 0 : kind === 'doc' ? 1 : 2
    picked.push({ ...e, prio })
  }
  picked.sort((a, b) => a.prio - b.prio || a.path.split('/').length - b.path.split('/').length)
  const out: typeof picked = []
  let bytes = 0
  for (const p of picked) {
    if (out.length >= TRUST_LIMITS.maxFiles || bytes + p.size > TRUST_LIMITS.maxBytes) return { files: out, truncated: true }
    out.push(p)
    bytes += p.size
  }
  return { files: out, truncated: false }
}

export async function runTrustReport(target: RepoRef, opts: { token?: string; signal?: AbortSignal; onProgress?: TrustProgress } = {}): Promise<TrustReport> {
  const t0 = performance.now()
  const startedAt = new Date().toISOString()
  const { owner, repo } = target
  const token = opts.token?.trim() || undefined
  const signal = opts.signal
  const progress = opts.onProgress ?? (() => {})
  const warnings: string[] = []

  progress('Reading repository and owner details from GitHub', 0, 0)
  const facts = await fetchRepoFacts(owner, repo, token, signal)
  const ref = target.ref || facts.defaultBranch

  // Start the external lookups while files download.
  const scorecardP = fetchScorecard(owner, repo, signal)
  const depsDevP = fetchDepsDevProject(owner, repo, signal)

  progress('Listing files', 0, 0)
  const tree = await (await gh(`/repos/${owner}/${repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`, token, undefined, signal)).json()
  if (tree.truncated) warnings.push('GitHub truncated the file tree (very large repository). Some files were not checked.')
  const blobs = (tree.tree as { path: string; type: string; size?: number }[]).filter((e) => e.type === 'blob').map((e) => ({ path: e.path, size: e.size ?? 0 }))
  const plan = planFiles(blobs)
  if (plan.truncated) warnings.push(`Checked the first ${plan.files.length} files by priority (agent, install and CI files first). Download the repo to check the rest.`)

  const fetched: { path: string; text: string; sha256: string }[] = []
  let bytes = 0
  let done = 0
  let idx = 0
  const fetchOne = async (path: string): Promise<ArrayBuffer> => {
    if (token) return (await gh(`/repos/${owner}/${repo}/contents/${encPath(path)}?ref=${encodeURIComponent(ref)}`, token, 'application/vnd.github.raw+json', signal)).arrayBuffer()
    const r = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${encPath(ref)}/${encPath(path)}`, { signal })
    if (!r.ok) throw new Error(`HTTP ${r.status}`)
    return r.arrayBuffer()
  }
  const failed: string[] = []
  const worker = async () => {
    while (idx < plan.files.length) {
      const item = plan.files[idx++]
      try {
        const buf = await fetchOne(item.path)
        const text = new TextDecoder().decode(buf)
        if (!looksBinary(text)) fetched.push({ path: item.path, text, sha256: await sha256Hex(buf) })
        bytes += buf.byteLength
      } catch (e) {
        if ((e as Error).name === 'AbortError' || /rate limit/i.test((e as Error).message)) throw e
        failed.push(item.path)
      }
      progress('Downloading files', ++done, plan.files.length)
    }
  }
  await Promise.all(Array.from({ length: 8 }, worker))
  if (failed.length) warnings.push(`${failed.length} file(s) could not be downloaded and were not checked.`)

  progress('Running local rules', 0, fetched.length)
  const findings: TrustFinding[] = analyzeTree(blobs.map((b) => b.path))
  const pqcFindings: Finding[] = []
  const hashes = new Map(IOC_SHA256.map((h) => [h.sha256, h]))
  // Scripts that agent files tell the agent to run are checked as strictly as install scripts.
  const agentRun = new Set(fetched.filter((f) => classify(f.path) === 'agent').flatMap((f) => agentReferencedScripts(f.text)))
  for (let i = 0; i < fetched.length; i++) {
    const f = fetched[i]
    const kind = agentRun.has(f.path) && classify(f.path) !== 'agent' ? 'install' : classify(f.path)
    findings.push(...analyzeFile(f, kind))
    const ioc = hashes.get(f.sha256)
    if (ioc)
      findings.push({
        id: 'IOC-HASH',
        category: classify(f.path) === 'agent' ? 'ai' : 'code',
        severity: 'critical',
        title: 'File matches a known malicious hash',
        detail: `SHA-256 ${f.sha256} is listed in ${ioc.source.name} (${ioc.source.date}): ${ioc.note}.`,
        file: f.path,
      })
    if (skipReason(f.path, f.text.length) === null) pqcFindings.push(...scanText(f))
    if (i % 50 === 0) {
      progress('Running local rules', i, fetched.length)
      await new Promise((r) => setTimeout(r, 0))
    }
  }

  progress('Checking dependencies (OSV.dev) and Scorecard', 0, 0)
  const deps = collectDeps(fetched)
  const [osv, scorecardRes, depsDev] = await Promise.all([fetchOsv(deps, signal), scorecardP, depsDevP])
  const scorecard = scorecardRes.data ?? depsDev.data?.scorecard ?? null
  const vulns = osv.status === 'ok' ? osv.data! : null
  for (const v of vulns ?? [])
    if (v.malicious)
      findings.push({
        id: 'OSV-MALICIOUS',
        category: 'vulns',
        severity: 'critical',
        title: `Known malicious package: ${v.dep.name}@${v.dep.version}`,
        detail: `${v.id}: ${v.summary ?? 'listed as malicious in OSV.dev'}`,
        file: v.dep.file,
      })

  // One finding per severity level, so every known vulnerability affects the verdict and caps.
  if (vulns?.length) {
    const byId = new Map<string, VulnHit & { pkgs: string[] }>()
    for (const v of vulns) {
      if (v.malicious) continue
      const e = byId.get(v.id)
      if (e) e.pkgs.push(`${v.dep.name}@${v.dep.version}`)
      else byId.set(v.id, { ...v, pkgs: [`${v.dep.name}@${v.dep.version}`] })
    }
    const levels: [VulnHit['severity'], TrustFinding['severity'], string][] = [
      ['critical', 'critical', 'critical'],
      ['high', 'high', 'high-severity'],
      ['medium', 'medium', 'moderate'],
      ['unknown', 'medium', 'unrated'],
      ['low', 'low', 'low-severity'],
    ]
    for (const [vs, fs, word] of levels) {
      const list = [...byId.values()].filter((v) => v.severity === vs)
      if (!list.length) continue
      findings.push({
        id: 'OSV-VULN',
        category: 'vulns',
        severity: fs,
        title: `${list.length} ${word} known vulnerabilit${list.length === 1 ? 'y' : 'ies'} in dependencies`,
        detail: 'From OSV.dev. Upgrade the affected packages. Examples: ' + list.slice(0, 5).map((v) => `${v.id} (${v.pkgs[0]})`).join(', ') + (list.length > 5 ? ', ...' : '') + '.',
        file: list[0].dep.file,
      })
    }
  }

  // One summary line for unpinned actions instead of one per workflow.
  const unpinned = findings.filter((f) => f.id === 'GHA-UNPINNED')
  if (unpinned.length > 1) {
    const total = unpinned.reduce((n, f) => n + (Number(/^(\d+)/.exec(f.title)?.[1]) || 1), 0)
    const first = unpinned[0]
    findings.splice(0, findings.length, ...findings.filter((f) => f.id !== 'GHA-UNPINNED'))
    findings.push({ ...first, title: `${total} third-party action uses not pinned to a commit SHA (${unpinned.length} workflows)` })
  }

  const ts = trustSignals(facts)
  findings.push(...ts.findings)
  const pqcScore = pqcFindings.length ? computeScore(pqcFindings).score : fetched.length ? 100 : null
  const score = computeTrustScore({ findings, trustBase: ts.score, scorecard, vulns, pqcScore })

  const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity])

  return {
    target: { owner, repo, ref },
    startedAt,
    durationMs: Math.round(performance.now() - t0),
    facts,
    trustNotes: ts.notes,
    findings,
    pqcFindings,
    scorecard,
    vulns,
    sources: {
      'GitHub REST API': { status: 'ok' },
      'OpenSSF Scorecard': scorecardRes.status === 'ok' ? scorecardRes : depsDev.data?.scorecard ? { status: 'ok', note: 'Read via deps.dev' } : scorecardRes,
      'deps.dev': { status: depsDev.status, note: depsDev.note ?? (depsDev.data?.ossFuzz ? 'Fuzzed by OSS-Fuzz' : undefined) },
      'OSV.dev': { status: osv.status, note: osv.note },
      'Local rules + IOC list': { status: 'ok', note: `${fetched.length} files` },
    },
    score,
    stats: {
      filesInRepo: blobs.length,
      filesScanned: fetched.length,
      agentFiles: fetched.filter((f) => ['agent', 'mcp'].includes(classify(f.path) ?? '')).map((f) => f.path),
      bytes,
      depsChecked: deps.length,
      truncated: plan.truncated || !!tree.truncated,
    },
    warnings,
  }
}
