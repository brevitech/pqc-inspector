// Transparent scoring for the repo trust report.
import type { Severity } from '../types'
import type { TrustCategory, TrustFinding } from './rules'
import type { RepoFacts, ScorecardData, VulnHit } from './sources'

export const CATEGORY_INFO: Record<TrustCategory, { label: string; weight: number; blurb: string }> = {
  ai: { label: 'AI-agent risk', weight: 20, blurb: 'Instructions, hidden text and configs aimed at AI coding agents.' },
  trust: { label: 'Trust signals', weight: 20, blurb: 'Repository and owner age, stars, contributors, activity, licence.' },
  supply: { label: 'Supply chain', weight: 15, blurb: 'Install scripts, curl | sh, CI workflows, committed binaries.' },
  vulns: { label: 'Vulnerabilities', weight: 15, blurb: 'Known vulnerable or malicious dependencies (OSV.dev).' },
  code: { label: 'Code hygiene', weight: 10, blurb: 'Leaked secrets, obfuscated code, suspicious endpoints, IOCs.' },
  practices: { label: 'Security practices', weight: 15, blurb: 'OpenSSF Scorecard (via its API or deps.dev).' },
  pqc: { label: 'PQC crypto', weight: 5, blurb: 'Quantum-vulnerable and legacy cryptography (PQC Inspector rules).' },
}

export const FINDING_PENALTY: Record<Severity, number> = { critical: 60, high: 25, medium: 10, low: 3, info: 0 }
const VULN_PENALTY: Record<VulnHit['severity'], number> = { critical: 25, high: 12, medium: 6, low: 2, unknown: 6 }

export const TRUST_EXPLAINER =
  'Each category scores 0-100. Findings deduct critical 60, high 25, medium 10, low 3 points, scaled by (1 + 0.25 x log2(occurrences)) per rule. ' +
  'Trust signals start at 50 and move with repo and owner age, stars, contributors, commits, activity and licence. Security practices is the Scorecard score x 10. ' +
  'Vulnerabilities deducts per advisory (critical 25, high 12, moderate 6, low 2). The overall score is the weighted average of the categories that have data. ' +
  'Missing Scorecard data counts as unknown (50), not as a pass. Then caps apply, so only a clean repo scores high: any critical finding or critical vulnerability caps the score at 35 and makes the verdict red; ' +
  'a category at 0 caps it at 39 (red); any high caps it at 49, any medium (or vulnerability of unknown severity) at 69, any low at 89. Green needs a score of 75+ with no medium or worse.'

const DAY = 86_400_000

export function trustSignals(f: RepoFacts, now = Date.now()): { score: number; notes: { text: string; delta: number }[]; findings: TrustFinding[] } {
  const notes: { text: string; delta: number }[] = []
  const findings: TrustFinding[] = []
  const n = (text: string, delta: number) => notes.push({ text, delta })
  const repoAge = (now - Date.parse(f.createdAt)) / DAY
  const ownerAge = f.owner.createdAt ? (now - Date.parse(f.owner.createdAt)) / DAY : null
  const sincePush = (now - Date.parse(f.pushedAt)) / DAY

  if (repoAge < 30) n(`Repository created ${Math.floor(repoAge)} days ago`, -20)
  else if (repoAge < 180) n('Repository is under 6 months old', -5)
  else if (repoAge > 730) n('Repository is over 2 years old', 10)

  if (ownerAge !== null) {
    if (ownerAge < 30) n(`Owner account created ${Math.floor(ownerAge)} days ago`, -25)
    else if (ownerAge < 180) n('Owner account is under 6 months old', -10)
    else if (ownerAge > 1095) n('Owner account is over 3 years old', 10)
  }
  if (f.owner.type === 'Organization') n('Owned by an organization', 3)

  if (f.stars >= 1000) n(`${f.stars.toLocaleString()} stars`, 15)
  else if (f.stars >= 100) n(`${f.stars} stars`, 10)
  else if (f.stars >= 10) n(`${f.stars} stars`, 3)
  else n(`Only ${f.stars} stars`, -3)

  if (f.contributors !== null) {
    if (f.contributors >= 10) n(`${f.contributors} contributors`, 10)
    else if (f.contributors >= 3) n(`${f.contributors} contributors`, 5)
    else n(`${f.contributors} contributor(s)`, 0)
  }
  if (f.commits !== null) {
    if (f.commits < 5) n(`Only ${f.commits} commit(s)`, -10)
    else if (f.commits >= 100) n(`${f.commits.toLocaleString()} commits`, 5)
  }
  if (f.archived) n('Archived (no longer maintained)', -10)
  else if (sincePush > 365) n('No push in over a year', -5)
  else if (sincePush < 90) n('Active in the last 3 months', 5)
  n(f.license ? `Licence: ${f.license}` : 'No licence', f.license ? 5 : -5)
  if (f.releases) n(`${f.releases} release(s)`, 3)
  if (f.fork) n(`Fork of ${f.parent ?? 'another repo'}`, -5)

  // Lots of stars on a brand-new repo or account is a common sign of fake stars used to lure installs.
  if (f.stars >= 200 && ((ownerAge !== null && ownerAge < 90) || repoAge < 30))
    findings.push({
      id: 'TRUST-STAR-SPIKE',
      category: 'trust',
      severity: 'medium',
      title: 'Many stars on a very new repo or account',
      detail: `${f.stars} stars, but the ${repoAge < 30 ? 'repository' : 'owner account'} is under ${repoAge < 30 ? 30 : 90} days old. Fake stars are used to make malicious repos look popular.`,
    })
  if (f.fork && f.parent)
    findings.push({
      id: 'TRUST-FORK',
      category: 'trust',
      severity: 'low',
      title: `This is a fork of ${f.parent}`,
      detail: 'Malicious forks copy a popular project and add a payload. Prefer the original unless you need this fork.',
    })

  const score = Math.max(0, Math.min(100, 50 + notes.reduce((s, x) => s + x.delta, 0)))
  return { score, notes, findings }
}

export function findingsScore(findings: TrustFinding[]): number {
  const byId = new Map<string, TrustFinding[]>()
  for (const f of findings) byId.set(f.id, [...(byId.get(f.id) ?? []), f])
  let pen = 0
  for (const fs of byId.values()) {
    const worst = Math.max(...fs.map((f) => FINDING_PENALTY[f.severity]))
    pen += worst * (1 + 0.25 * Math.log2(fs.length))
  }
  return Math.max(0, Math.round(100 - pen))
}

export function vulnScore(hits: VulnHit[]): number {
  const seen = new Set<string>()
  let pen = 0
  for (const h of hits) {
    if (seen.has(h.id)) continue
    seen.add(h.id)
    pen += VULN_PENALTY[h.severity]
  }
  return Math.max(0, 100 - Math.min(100, pen))
}

export type Verdict = 'red' | 'amber' | 'green'

export interface CategoryScore {
  category: TrustCategory
  score: number | null
  findings: number
  note?: string
}

export interface TrustScore {
  score: number
  verdict: Verdict
  verdictLabel: string
  categories: CategoryScore[]
  criticals: number
  highs: number
  mediums: number
  lows: number
}

export function computeTrustScore(input: {
  findings: TrustFinding[]
  trustBase: number | null
  scorecard: ScorecardData | null
  vulns: VulnHit[] | null
  pqcScore: number | null
}): TrustScore {
  const by = (c: TrustCategory) => input.findings.filter((f) => f.category === c)
  const combine = (base: number | null, c: TrustCategory) => {
    const fs = by(c)
    if (base === null) return fs.length ? findingsScore(fs) : null
    return Math.max(0, Math.round(base - (100 - findingsScore(fs))))
  }
  const nonVuln = (c: TrustCategory) => by(c).filter((f) => f.id !== 'OSV-VULN')
  const categories: CategoryScore[] = [
    { category: 'ai', score: combine(100, 'ai'), findings: by('ai').length },
    { category: 'trust', score: combine(input.trustBase, 'trust'), findings: by('trust').length },
    { category: 'supply', score: combine(100, 'supply'), findings: by('supply').length },
    {
      category: 'vulns',
      // Advisories already deduct per vuln here; the summary OSV-VULN findings only drive the caps.
      score: input.vulns ? Math.max(0, Math.round(vulnScore(input.vulns) - (100 - findingsScore(nonVuln('vulns'))))) : nonVuln('vulns').length ? findingsScore(nonVuln('vulns')) : null,
      findings: new Set((input.vulns ?? []).map((v) => v.id)).size + nonVuln('vulns').length,
      note: input.vulns ? undefined : 'No dependency data',
    },
    { category: 'code', score: combine(100, 'code'), findings: by('code').length },
    {
      category: 'practices',
      score: input.scorecard ? Math.round(input.scorecard.score * 10) : 50,
      findings: 0,
      note: input.scorecard ? `Scorecard ${input.scorecard.score.toFixed(1)} / 10` : 'No Scorecard data (counted as 50, unknown)',
    },
    { category: 'pqc', score: input.pqcScore, findings: by('pqc').length },
  ]
  let total = 0
  let weight = 0
  for (const c of categories) {
    if (c.score === null) continue
    total += c.score * CATEGORY_INFO[c.category].weight
    weight += CATEGORY_INFO[c.category].weight
  }
  let score = weight ? Math.round(total / weight) : 0
  const count = (sev: Severity) => input.findings.filter((f) => f.severity === sev).length
  const criticals = count('critical')
  const highs = count('high')
  const mediums = count('medium')
  const lows = count('low')
  const cap = criticals ? 35 : highs ? 49 : mediums ? 69 : lows ? 89 : 100
  // A category wiped out entirely (for example hundreds of vulnerable dependencies) means high risk overall.
  const zeroed = categories.filter((c) => c.score === 0 && c.category !== 'pqc')
  score = Math.min(score, zeroed.length ? 39 : 100)
  score = Math.min(score, cap)
  const verdict: Verdict = criticals || score < 40 ? 'red' : highs || mediums || score < 75 ? 'amber' : 'green'
  const verdictLabel =
    verdict === 'red'
      ? criticals
        ? 'Critical finding: do not install until it is reviewed'
        : 'High risk: review carefully before installing'
      : verdict === 'amber'
        ? highs
          ? 'High-severity issues: fix or accept them before installing'
          : 'Issues found: review them before installing'
        : lows
          ? 'No red flags. Only minor items below'
          : 'Clean: no findings'
  return { score, verdict, verdictLabel, categories, criticals, highs, mediums, lows }
}
