import { useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, FileJson, FileText, Printer, ShieldAlert, ShieldCheck, Info, AlertTriangle } from 'lucide-react'
import type { ScanResult, Severity } from '../lib/types'
import { computeScore, SCORING_EXPLAINER } from '../lib/scoring'
import { summarise, buildHtmlReport, buildJsonReport, download, printHtml, reportFileStem } from '../lib/report'
import { QUANTUM_LABELS, SEVERITY_ORDER, rulesById } from '../lib/rules'
import { Button, Card, SevPill, SEV_STYLES } from './ui'
import { TlsDetails } from './TlsDetails'

const GRADE_COLOR: Record<string, string> = { A: 'text-emerald-600', B: 'text-teal-600', C: 'text-amber-600', D: 'text-orange-600', F: 'text-red-700' }

export function Results({ result }: { result: ScanResult }) {
  const score = useMemo(() => computeScore(result.findings), [result])
  const summary = useMemo(() => summarise(result), [result])
  const [sev, setSev] = useState<Severity | 'all'>('all')
  const [cls, setCls] = useState<string>('all')
  const [q, setQ] = useState('')
  const [hideComments, setHideComments] = useState(false)
  const [open, setOpen] = useState<Record<string, boolean>>({})
  const [showSkipped, setShowSkipped] = useState(false)

  const rules = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return summary.rules
      .filter(({ rule }) => (sev === 'all' || rule.severity === sev) && (cls === 'all' || rule.quantum === cls))
      .map(({ rule, findings }) => ({
        rule,
        findings: findings.filter(
          (f) =>
            (!hideComments || !f.inComment) &&
            (!needle || f.file.toLowerCase().includes(needle) || f.evidence.toLowerCase().includes(needle) || rule.title.toLowerCase().includes(needle)),
        ),
      }))
      .filter((r) => r.findings.length)
  }, [summary, sev, cls, q, hideComments])

  const stem = reportFileStem(result)
  const pqcHits = summary.inventory.filter((i) => i.quantum === 'pqc' || i.quantum === 'hybrid').filter((i) => i.posture === 'positive')
  const shorHits = summary.inventory.filter((i) => i.quantum === 'shor')

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-3">
        <Card className="p-5">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">PQC readiness score</p>
          <div className="mt-1 flex items-baseline gap-3">
            <span className={`text-5xl font-extrabold ${GRADE_COLOR[score.grade]}`}>{score.score}</span>
            <span className="text-slate-400">/ 100</span>
            <span className={`ml-auto text-3xl font-bold ${GRADE_COLOR[score.grade]}`}>{score.grade}</span>
          </div>
          <p className="mt-1 text-sm font-medium text-slate-700">{score.label}</p>
          <details className="mt-3 text-xs text-slate-500">
            <summary className="cursor-pointer">How this is calculated</summary>
            <p className="mt-1">{SCORING_EXPLAINER}</p>
            <ul className="mt-1 list-disc pl-4">
              {score.penalties.slice(0, 8).map((p) => (
                <li key={p.ruleId}>
                  {rulesById[p.ruleId]?.title}: -{p.points}
                </li>
              ))}
              {score.bonusReasons.map((b) => (
                <li key={b}>+5 {b}</li>
              ))}
            </ul>
          </details>
        </Card>
        <Card className="p-5">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Findings by severity</p>
          <div className="mt-3 space-y-1.5">
            {SEVERITY_ORDER.map((s) => (
              <button key={s} onClick={() => setSev(sev === s ? 'all' : s)} className={`flex w-full items-center gap-2 rounded px-1 text-sm ${sev === s ? 'bg-slate-100' : ''}`}>
                <span className={`h-2.5 w-2.5 rounded-full ${SEV_STYLES[s].split(' ')[0]}`} />
                <span className="capitalize text-slate-700">{s}</span>
                <span className="ml-auto font-semibold tabular-nums">{summary.bySeverity[s]}</span>
              </button>
            ))}
          </div>
        </Card>
        <Card className="p-5 text-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Scan</p>
          <p className="mt-2 font-medium text-slate-800 break-all">
            {result.source.label}
            {result.source.ref && <span className="text-slate-500"> @ {result.source.ref}</span>}
          </p>
          <p className="text-slate-600">
            {result.source.kind === 'tls'
              ? `Live TLS scan · ${result.stats.durationMs} ms${result.cached ? ' · cached result' : ''}`
              : `${result.stats.filesScanned} files · ${(result.stats.bytesScanned / 1024).toFixed(0)} KB · ${result.stats.durationMs} ms`}
          </p>
          <div className="mt-3 flex items-start gap-2">
            {shorHits.length ? <ShieldAlert className="mt-0.5 shrink-0 text-orange-600" size={16} /> : <ShieldCheck className="mt-0.5 shrink-0 text-emerald-600" size={16} />}
            <span className="text-slate-700">{shorHits.length ? `Shor-vulnerable: ${shorHits.map((h) => h.algorithm).join(', ')}` : 'No Shor-vulnerable public-key crypto detected'}</span>
          </div>
          <div className="mt-1.5 flex items-start gap-2">
            <Info className="mt-0.5 shrink-0 text-brand-600" size={16} />
            <span className="text-slate-700">{pqcHits.length ? `PQC seen: ${pqcHits.map((h) => h.algorithm).join(', ')}` : 'No NIST PQC algorithms detected'}</span>
          </div>
        </Card>
      </div>

      {result.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          {result.warnings.map((w) => (
            <p key={w} className="flex gap-2">
              <AlertTriangle size={16} className="mt-0.5 shrink-0" /> {w}
            </p>
          ))}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <Button onClick={() => download(`${stem}.json`, JSON.stringify(buildJsonReport(result, score), null, 2), 'application/json')}>
          <FileJson size={16} /> JSON report
        </Button>
        <Button variant="secondary" onClick={() => download(`${stem}.html`, buildHtmlReport(result, score), 'text/html')}>
          <FileText size={16} /> HTML report
        </Button>
        <Button variant="secondary" onClick={() => printHtml(buildHtmlReport(result, score))} title="Opens the print dialog; choose Save as PDF">
          <Printer size={16} /> PDF (print)
        </Button>
      </div>

      {result.tls && <TlsDetails tls={result.tls} />}

      <Card>
        <div className="border-b border-slate-200 px-5 py-3">
          <h2 className="font-semibold text-slate-800">Cryptographic inventory</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-slate-50 text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="px-5 py-2">Algorithm</th>
                <th className="px-5 py-2">Quantum class</th>
                <th className="px-5 py-2 text-right">Occurrences</th>
                <th className="px-5 py-2 text-right">{result.source.kind === 'tls' ? 'Endpoints' : 'Files'}</th>
              </tr>
            </thead>
            <tbody>
              {summary.inventory.map((i) => (
                <tr key={i.algorithm} className="border-t border-slate-100">
                  <td className="px-5 py-2 font-medium">{i.algorithm}</td>
                  <td className="px-5 py-2 text-slate-600">{QUANTUM_LABELS[i.quantum]}</td>
                  <td className="px-5 py-2 text-right tabular-nums">{i.occurrences}</td>
                  <td className="px-5 py-2 text-right tabular-nums">{i.files}</td>
                </tr>
              ))}
              {!summary.inventory.length && (
                <tr>
                  <td colSpan={4} className="px-5 py-4 text-slate-500">
                    No cryptography detected.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 px-5 py-3">
          <h2 className="mr-auto font-semibold text-slate-800">Findings</h2>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by file or text" className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm" />
          <select value={sev} onChange={(e) => setSev(e.target.value as Severity | 'all')} className="rounded-lg border border-slate-300 px-2 py-1.5 text-sm">
            <option value="all">All severities</option>
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select value={cls} onChange={(e) => setCls(e.target.value)} className="rounded-lg border border-slate-300 px-2 py-1.5 text-sm">
            <option value="all">All classes</option>
            {Object.entries(QUANTUM_LABELS).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          <label className="flex items-center gap-1.5 text-sm text-slate-600">
            <input type="checkbox" checked={hideComments} onChange={(e) => setHideComments(e.target.checked)} className="accent-brand-600" /> Hide comment hits
          </label>
        </div>
        <ul>
          {rules.map(({ rule, findings }) => {
            const isOpen = open[rule.id]
            return (
              <li key={rule.id} className="border-t border-slate-100 first:border-t-0">
                <button onClick={() => setOpen({ ...open, [rule.id]: !isOpen })} className="flex w-full items-center gap-3 px-5 py-3 text-left hover:bg-slate-50">
                  {isOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                  <SevPill sev={rule.severity} />
                  <span className="font-medium text-slate-800">{rule.title}</span>
                  <span className="hidden text-xs text-slate-500 sm:inline">{QUANTUM_LABELS[rule.quantum]}</span>
                  <span className="ml-auto text-sm tabular-nums text-slate-500">{findings.length}</span>
                </button>
                {isOpen && (
                  <div className="space-y-3 bg-slate-50/60 px-5 pb-4 pl-12 text-sm">
                    <p className="text-slate-700">{rule.description}</p>
                    <p>
                      <span className="font-semibold text-slate-800">Recommendation: </span>
                      {rule.recommendation}
                      {rule.references.length > 0 && <span className="text-slate-500"> ({rule.references.join(', ')})</span>}
                    </p>
                    <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
                      <table className="w-full text-xs">
                        <tbody>
                          {findings.slice(0, 500).map((f, i) => (
                            <tr key={i} className="border-t border-slate-100 first:border-t-0 align-top">
                              <td className="whitespace-nowrap px-3 py-1.5 font-mono text-brand-700">
                                {f.file}
                                {f.line > 0 && `:${f.line}`}
                              </td>
                              <td className="whitespace-nowrap px-2 py-1.5 text-slate-500">
                                {f.confidence}
                                {f.inComment && ' · comment'}
                              </td>
                              {/* Evidence is rendered as text, never HTML. */}
                              <td className="px-3 py-1.5 font-mono whitespace-pre-wrap break-all text-slate-800">{f.evidence}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {findings.length > 500 && <p className="px-3 py-2 text-xs text-slate-500">Showing 500 of {findings.length}. Export JSON for all.</p>}
                    </div>
                  </div>
                )}
              </li>
            )
          })}
          {!rules.length && <li className="px-5 py-6 text-sm text-slate-500">No findings match the current filters.</li>}
        </ul>
      </Card>

      {result.skipped.length > 0 && (
        <Card className="p-5 text-sm">
          <button className="flex items-center gap-2 font-medium text-slate-700" onClick={() => setShowSkipped(!showSkipped)}>
            {showSkipped ? <ChevronDown size={16} /> : <ChevronRight size={16} />} {result.skipped.length} files skipped
          </button>
          {showSkipped && (
            <ul className="mt-2 max-h-64 overflow-auto font-mono text-xs text-slate-600">
              {result.skipped.slice(0, 1000).map((s, i) => (
                <li key={i}>
                  {s.path} <span className="text-slate-400">({s.reason})</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
      <p className="flex items-center gap-1.5 text-xs text-slate-500">
        <Info size={12} />{' '}
        {result.source.kind === 'tls'
          ? 'Results reflect what the server accepted from our scanner at scan time; CDNs and load balancers can vary by region.'
          : 'Static pattern analysis shows potential exposure, not proven exploitability. A PQC library reference is not proof of PQC use.'}
      </p>
    </div>
  )
}
