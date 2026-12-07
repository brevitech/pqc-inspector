import type { Finding, Score, Severity, Confidence } from './types'
import { rulesById } from './rules'

// Transparent, documented scoring. Shown in the UI and the report.
export const SEVERITY_WEIGHT: Record<Severity, number> = { critical: 25, high: 12, medium: 6, low: 2, info: 0 }
export const CONFIDENCE_FACTOR: Record<Confidence, number> = { high: 1, medium: 0.7, low: 0.4 }
export const SCORING_EXPLAINER =
  'Score starts at 100. Each rule with findings deducts severity weight (critical 25, high 12, medium 6, low 2) x best confidence factor (high 1, medium 0.7, low 0.4) x (1 + 0.25 x log2(occurrences)). ' +
  'Up to +10 bonus for confirmed post-quantum usage: +5 for ML-KEM/ML-DSA/SLH-DSA in code (not comments), +5 for a hybrid PQ TLS group. Library references alone earn nothing.'

export function groupByRule(findings: Finding[]): Map<string, Finding[]> {
  const m = new Map<string, Finding[]>()
  for (const f of findings) {
    const arr = m.get(f.ruleId)
    if (arr) arr.push(f)
    else m.set(f.ruleId, [f])
  }
  return m
}

export function computeScore(findings: Finding[]): Score {
  const groups = groupByRule(findings)
  const penalties: Score['penalties'] = []
  let penalty = 0
  for (const [ruleId, fs] of groups) {
    const rule = rulesById[ruleId]
    if (!rule || rule.posture === 'positive') continue
    const w = SEVERITY_WEIGHT[rule.severity]
    if (!w) continue
    const best = fs.reduce((b, f) => Math.max(b, CONFIDENCE_FACTOR[f.confidence]), 0)
    const pts = w * best * (1 + 0.25 * Math.log2(fs.length))
    penalties.push({ ruleId, points: Math.round(pts * 10) / 10, occurrences: fs.length })
    penalty += pts
  }
  penalties.sort((a, b) => b.points - a.points)

  const bonusReasons: string[] = []
  let bonus = 0
  const codeHit = (id: string) => (groups.get(id) ?? []).some((f) => !f.inComment)
  if (['PQC-MLKEM', 'PQC-MLDSA', 'PQC-SLHDSA'].some(codeHit)) {
    bonus += 5
    bonusReasons.push('NIST PQC algorithm referenced in code')
  }
  if (codeHit('HYBRID-TLS-GROUP')) {
    bonus += 5
    bonusReasons.push('Hybrid PQ TLS group configured')
  }

  const score = Math.max(0, Math.min(100, Math.round(100 - Math.min(penalty, 100) + bonus)))
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'
  const label =
    score >= 90 ? 'PQC-ready or low exposure' : score >= 75 ? 'Transitioning' : score >= 60 ? 'Moderate exposure' : score >= 40 ? 'Significant exposure' : 'High risk'
  return { score, grade, label, penalties, bonus, bonusReasons }
}
