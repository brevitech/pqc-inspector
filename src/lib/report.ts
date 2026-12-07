import type { ScanResult, Score, Severity } from './types'
import { rulesById, ruleset, QUANTUM_LABELS, SEVERITY_ORDER, severityRank } from './rules'
import { groupByRule, SCORING_EXPLAINER } from './scoring'

export const APP_VERSION = '0.2.0'

export function summarise(result: ScanResult) {
  const groups = groupByRule(result.findings)
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  const byClass: Record<string, number> = {}
  const inventory: Record<string, { algorithm: string; quantum: string; posture: string; occurrences: number; files: number }> = {}
  for (const [id, fs] of groups) {
    const r = rulesById[id]
    bySeverity[r.severity] += fs.length
    byClass[r.quantum] = (byClass[r.quantum] ?? 0) + fs.length
    const inv = (inventory[r.algorithm] ??= { algorithm: r.algorithm, quantum: r.quantum, posture: r.posture, occurrences: 0, files: 0 })
    inv.occurrences += fs.length
    inv.files += new Set(fs.map((f) => f.file)).size
  }
  const rules = [...groups.entries()]
    .map(([id, fs]) => ({ rule: rulesById[id], findings: fs }))
    .sort((a, b) => severityRank(a.rule.severity) - severityRank(b.rule.severity) || b.findings.length - a.findings.length)
  return { bySeverity, byClass, inventory: Object.values(inventory).sort((a, b) => b.occurrences - a.occurrences), rules }
}

export function buildJsonReport(result: ScanResult, score: Score) {
  const s = summarise(result)
  return {
    tool: { name: 'Brevitech PQC Inspector', version: APP_VERSION, rulesetVersion: ruleset.rulesetVersion },
    generatedAt: new Date().toISOString(),
    source: result.source,
    stats: result.stats,
    readiness: { ...score, method: SCORING_EXPLAINER },
    summary: { bySeverity: s.bySeverity, byQuantumClass: s.byClass, inventory: s.inventory },
    tls: result.tls,
    findings: s.rules.map(({ rule, findings }) => ({
      ruleId: rule.id,
      title: rule.title,
      algorithm: rule.algorithm,
      quantumClass: rule.quantum,
      severity: rule.severity,
      posture: rule.posture,
      description: rule.description,
      recommendation: rule.recommendation,
      references: rule.references,
      occurrences: findings.map((f) => ({ file: f.file, line: f.line, column: f.column, confidence: f.confidence, inComment: f.inComment, evidence: f.evidence })),
    })),
    skipped: result.skipped,
    warnings: result.warnings,
  }
}

const esc = (s: unknown) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!)

const SEV_COLOR: Record<Severity, string> = { critical: '#b91c1c', high: '#c2410c', medium: '#a16207', low: '#1d4ed8', info: '#475569' }
const MAX_OCC = 200

/** Self-contained HTML report. Every value is escaped; scanned code is never rendered as HTML. */
export function buildHtmlReport(result: ScanResult, score: Score): string {
  const s = summarise(result)
  const when = new Date(result.startedAt).toLocaleString()
  const src = esc(result.source.label) + (result.source.ref ? ` @ ${esc(result.source.ref)}` : '')
  const sevCells = SEVERITY_ORDER.map((k) => `<td><span class="pill" style="background:${SEV_COLOR[k]}">${k}</span> ${s.bySeverity[k]}</td>`).join('')
  const inv = s.inventory
    .map((i) => `<tr><td>${esc(i.algorithm)}</td><td>${esc(QUANTUM_LABELS[i.quantum] ?? i.quantum)}</td><td>${i.occurrences}</td><td>${i.files}</td></tr>`)
    .join('')
  const rules = s.rules
    .map(({ rule, findings }) => {
      const occ = findings
        .slice(0, MAX_OCC)
        .map((f) => `<tr><td class="mono">${esc(f.file)}${f.line > 0 ? `:${f.line}` : ''}</td><td>${f.confidence}${f.inComment ? ' (comment)' : ''}</td><td class="mono ev">${esc(f.evidence)}</td></tr>`)
        .join('')
      const more = findings.length > MAX_OCC ? `<p class="muted">${findings.length - MAX_OCC} more occurrences in the JSON report.</p>` : ''
      return `<section class="rule">
<h3><span class="pill" style="background:${SEV_COLOR[rule.severity]}">${rule.severity}</span> ${esc(rule.title)} <span class="muted">${esc(rule.id)} · ${findings.length} occurrence(s)</span></h3>
<p><b>Class:</b> ${esc(QUANTUM_LABELS[rule.quantum])}. ${esc(rule.description)}</p>
<p><b>Recommendation:</b> ${esc(rule.recommendation)}${rule.references.length ? ` <span class="muted">(${rule.references.map(esc).join(', ')})</span>` : ''}</p>
<table><thead><tr><th>Location</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody>${occ}</tbody></table>${more}
</section>`
    })
    .join('\n')
  const penalties = score.penalties.map((p) => `<li>${esc(rulesById[p.ruleId]?.title ?? p.ruleId)}: -${p.points} (${p.occurrences}x)</li>`).join('')
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PQC Readiness Report - ${esc(result.source.label)}</title>
<style>
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#0f172a;max-width:1000px;margin:2rem auto;padding:0 1rem}
h1{margin:0}h2{border-bottom:2px solid #0e7490;padding-bottom:.25rem;margin-top:2rem}h3{font-size:15px;margin:.5rem 0}
.brand{color:#0e7490;font-weight:700;letter-spacing:.05em;text-transform:uppercase;font-size:12px}
.muted{color:#64748b;font-weight:400}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.ev{white-space:pre-wrap;word-break:break-all}
.pill{display:inline-block;color:#fff;border-radius:999px;padding:0 .5rem;font-size:11px;text-transform:uppercase}
table{border-collapse:collapse;width:100%;margin:.5rem 0}td,th{border:1px solid #e2e8f0;padding:.3rem .5rem;text-align:left;vertical-align:top}
th{background:#f1f5f9}.score{font-size:48px;font-weight:800;color:#0e7490}.rule{break-inside:avoid-page;margin-bottom:1.5rem}
@media print{body{margin:0}h2{break-after:avoid}}
</style></head><body>
<div class="brand">Brevitech PQC Inspector</div>
<h1>Post-Quantum Readiness Report</h1>
<p class="muted">Source: ${src} · Scanned ${when} · Tool v${APP_VERSION} · Ruleset v${esc(result.rulesetVersion)}</p>
<h2>Summary</h2>
<p><span class="score">${score.score}</span>/100 · Grade <b>${score.grade}</b> · ${esc(score.label)}</p>
<p>${result.source.kind === 'tls' ? `Live TLS scan, ${result.findings.length} findings.` : `${result.stats.filesScanned} files scanned (${(result.stats.bytesScanned / 1024).toFixed(0)} KB), ${result.stats.filesSkipped} skipped, ${result.findings.length} findings.`}</p>
<table><tr>${sevCells}</tr></table>
${result.warnings.length ? `<ul>${result.warnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul>` : ''}
${result.tls ? tlsSection(result) : ''}
<h2>Cryptographic inventory</h2>
<table><thead><tr><th>Algorithm</th><th>Class</th><th>Occurrences</th><th>Files</th></tr></thead><tbody>${inv || '<tr><td colspan="4">No cryptography detected.</td></tr>'}</tbody></table>
<h2>Findings</h2>
${rules || '<p>No findings.</p>'}
<h2>Methodology</h2>
<p>${esc(SCORING_EXPLAINER)}</p>
${penalties ? `<ul>${penalties}</ul>` : ''}
${score.bonusReasons.length ? `<p>Bonus +${score.bonus}: ${score.bonusReasons.map(esc).join('; ')}.</p>` : ''}
<p class="muted">Static pattern analysis indicates potential cryptographic exposure; it does not prove exploitability or runtime behaviour. References to a PQC library are not proof of PQC use. ${result.source.kind === 'tls' ? 'Website results come from live TLS handshakes made by the PQC Inspector backend (OpenSSL 3.5).' : 'Analysis ran entirely in the browser; no source code left the device (GitHub scans fetch files directly from GitHub).'}</p>
</body></html>`
}

function tlsSection(result: ScanResult): string {
  const t = result.tls!
  const n = t.negotiated
  const c = t.certificate
  const row = (k: string, v: unknown) => `<tr><th>${esc(k)}</th><td>${esc(v ?? '-')}</td></tr>`
  return `<h2>TLS details</h2><table>
${row('Endpoint', `${t.host}:${t.port} (${t.ip})`)}
${row('Negotiated', n ? `${n.protocol} · ${n.group} · ${n.cipher}` : 'no handshake')}
${row('Protocols accepted', Object.entries(t.protocols).filter(([, ok]) => ok).map(([v]) => v).join(', ') || 'none')}
${row('Hybrid PQ groups accepted', Object.entries(t.hybridGroups).filter(([, ok]) => ok).map(([g]) => g).join(', ') || 'none')}
${row('Certificate', c && !c.error ? `${c.keyType}${c.keySize ? ` ${c.keySize}-bit` : ''}${c.curve ? ` (${c.curve})` : ''}, ${c.signatureAlgorithm}, expires ${c.notAfter?.slice(0, 10)}` : c?.error)}
${row('Trusted', t.verify?.code === 0 ? 'yes' : t.verify?.text)}
</table>`
}

export function download(name: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function printHtml(html: string) {
  const iframe = document.createElement('iframe')
  iframe.style.position = 'fixed'
  iframe.style.width = '0'
  iframe.style.height = '0'
  iframe.style.border = '0'
  iframe.srcdoc = html
  iframe.onload = () => {
    iframe.contentWindow?.focus()
    iframe.contentWindow?.print()
    setTimeout(() => iframe.remove(), 60_000)
  }
  document.body.appendChild(iframe)
}

export function reportFileStem(result: ScanResult) {
  const name = result.source.label.replace(/[^\w.-]+/g, '_').slice(0, 60)
  return `pqc-report_${name}_${result.startedAt.slice(0, 10)}`
}
