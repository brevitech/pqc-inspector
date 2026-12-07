import raw from '../../shared/rules/crypto-rules.json'
import tlsRaw from '../../shared/rules/tls-checks.json'
import type { RuleDef, RuleSet, Severity, Confidence } from './types'

export const ruleset = raw as RuleSet

// TLS checks have no patterns; they are emitted by the backend after live handshakes.
export const tlsChecks = tlsRaw.rules as RuleDef[]

export const rulesById: Record<string, RuleDef> = Object.fromEntries([...ruleset.rules, ...tlsChecks].map((r) => [r.id, r]))

export interface CompiledRule {
  rule: RuleDef
  regexes: RegExp[]
}

export function compileRules(rules: RuleDef[] = ruleset.rules): CompiledRule[] {
  return rules.map((rule) => ({
    rule,
    regexes: rule.patterns.map((p) => new RegExp(p, rule.ignoreCase ? 'gi' : 'g')),
  }))
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
export const severityRank = (s: Severity) => SEVERITY_ORDER.indexOf(s)

const CONF_ORDER: Confidence[] = ['high', 'medium', 'low']
export function lowerConfidence(c: Confidence): Confidence {
  return CONF_ORDER[Math.min(CONF_ORDER.indexOf(c) + 1, CONF_ORDER.length - 1)]
}

export const QUANTUM_LABELS: Record<string, string> = {
  shor: "Shor-vulnerable public key",
  grover: "Grover-affected symmetric",
  'hash-margin': 'Hash margin to review',
  'classical-broken': 'Classically broken / legacy',
  'quantum-resistant': 'Quantum-resistant',
  pqc: 'Post-quantum (NIST)',
  hybrid: 'Hybrid PQ key exchange',
  protocol: 'Protocol / configuration',
  secret: 'Key material exposure',
}
