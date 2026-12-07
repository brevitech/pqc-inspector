export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Confidence = 'high' | 'medium' | 'low'
export type Posture = 'positive' | 'negative' | 'neutral'
export type QuantumClass =
  | 'shor' | 'grover' | 'hash-margin' | 'classical-broken' | 'quantum-resistant'
  | 'pqc' | 'hybrid' | 'protocol' | 'secret'

export interface RuleDef {
  id: string
  title: string
  algorithm: string
  quantum: QuantumClass
  severity: Severity
  confidence: Confidence
  posture: Posture
  ignoreCase: boolean
  redact?: boolean
  patterns: string[]
  description: string
  recommendation: string
  references: string[]
}

export interface RuleSet {
  schemaVersion: number
  rulesetVersion: string
  quantumClasses: Record<QuantumClass, string>
  rules: RuleDef[]
}

export interface Finding {
  ruleId: string
  file: string
  line: number
  column: number
  evidence: string
  confidence: Confidence
  inComment: boolean
}

export interface SourceFile {
  path: string
  text: string
}

export interface SkippedFile {
  path: string
  reason: string
}

export interface ScanStats {
  filesScanned: number
  bytesScanned: number
  filesSkipped: number
  durationMs: number
}

export interface ScanResult {
  source: { kind: 'local' | 'github' | 'demo' | 'tls'; label: string; ref?: string }
  tls?: TlsDetails
  cached?: boolean
  startedAt: string
  rulesetVersion: string
  findings: Finding[]
  skipped: SkippedFile[]
  warnings: string[]
  stats: ScanStats
}

export interface Score {
  score: number
  grade: 'A' | 'B' | 'C' | 'D' | 'F'
  label: string
  penalties: { ruleId: string; points: number; occurrences: number }[]
  bonus: number
  bonusReasons: string[]
}

export interface TlsDetails {
  host: string
  port: number
  ip: string
  reachable: boolean
  negotiated: { protocol: string | null; cipher: string | null; group: string | null } | null
  protocols: Record<string, boolean>
  hybridGroups: Record<string, boolean>
  certificate: {
    subject?: string
    issuer?: string
    notAfter?: string
    signatureAlgorithm?: string
    signatureHash?: string | null
    keyType?: string
    keySize?: number | null
    curve?: string
    error?: string
  } | null
  verify: { code: number | null; text: string | null } | null
  errors: string[]
}
