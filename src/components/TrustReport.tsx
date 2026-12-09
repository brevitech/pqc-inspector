import { useMemo, useRef, useState, type FormEvent } from 'react'
import { AlertOctagon, AlertTriangle, CheckCircle2, ExternalLink, FileJson, Search, ShieldQuestion, X } from 'lucide-react'
import { Button, Card, SevPill } from './ui'
import { parseRepoInput } from '../lib/github'
import { runTrustReport, type TrustReport as Report } from '../lib/trust/run'
import { CATEGORY_INFO, TRUST_EXPLAINER, type Verdict } from '../lib/trust/score'
import type { TrustCategory } from '../lib/trust/rules'
import { download } from '../lib/report'
import { APP_VERSION } from '../lib/report'

const VERDICT_STYLE: Record<Verdict, { box: string; text: string; icon: typeof CheckCircle2; word: string }> = {
  red: { box: 'border-red-300 bg-red-50', text: 'text-red-700', icon: AlertOctagon, word: 'Red' },
  amber: { box: 'border-amber-300 bg-amber-50', text: 'text-amber-700', icon: AlertTriangle, word: 'Amber' },
  green: { box: 'border-emerald-300 bg-emerald-50', text: 'text-emerald-700', icon: CheckCircle2, word: 'Green' },
}

const barColor = (s: number) => (s >= 75 ? 'bg-emerald-500' : s >= 50 ? 'bg-amber-500' : 'bg-red-600')
const fmtDate = (s: string | null) => (s ? new Date(s).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : 'unknown')

export function TrustPanel() {
  const [input, setInput] = useState('')
  const [token, setToken] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<{ phase: string; done: number; total: number } | null>(null)
  const [report, setReport] = useState<Report | null>(null)
  const ac = useRef<AbortController | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const t = parseRepoInput(input)
    if (!t) return setErr('Enter owner/repo or a github.com URL.')
    ac.current?.abort()
    const ctl = new AbortController()
    ac.current = ctl
    setErr(null)
    setReport(null)
    setBusy(true)
    try {
      setReport(await runTrustReport(t, { token: token || undefined, signal: ctl.signal, onProgress: (phase, done, total) => setProgress({ phase, done, total }) }))
    } catch (e) {
      if ((e as Error).name !== 'AbortError') setErr((e as Error).message)
    } finally {
      if (ac.current === ctl) {
        setBusy(false)
        setProgress(null)
        ac.current = null
      }
    }
  }

  const cancel = () => {
    ac.current?.abort()
    ac.current = null
    setBusy(false)
    setProgress(null)
  }

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <form onSubmit={submit} className="space-y-3">
          <label className="block text-sm font-medium text-slate-700" htmlFor="trust-repo">
            GitHub repository someone asked you to install
          </label>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              id="trust-repo"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="https://github.com/owner/repo or owner/repo"
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-brand-500 focus:outline-none focus:ring-2 focus:ring-brand-100"
              autoComplete="off"
              spellCheck={false}
            />
            <Button type="submit" disabled={busy || !input.trim()}>
              <Search size={16} /> Check repository
            </Button>
          </div>
          {err && <p className="text-sm text-red-700">{err}</p>}
          <details className="text-sm text-slate-600">
            <summary className="cursor-pointer select-none">Optional: GitHub token (private repos, higher rate limit)</summary>
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Fine-grained token with read-only access"
              className="mt-2 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              autoComplete="off"
            />
            <p className="mt-1 text-xs text-slate-500">Kept in memory for this tab only and sent only to api.github.com.</p>
          </details>
          <p className="text-xs text-slate-500">
            Runs in your browser. Files come straight from GitHub; only the repo name goes to the OpenSSF Scorecard and deps.dev APIs, and only dependency names and versions go to OSV.dev. A check uses about 6 GitHub API calls (60 per hour without a token).
          </p>
        </form>
      </Card>

      {busy && progress && (
        <Card className="flex items-center gap-4 p-4">
          <div className="flex-1">
            <p className="text-sm font-medium text-slate-700">
              {progress.phase}
              {progress.total > 0 && ` · ${progress.done} / ${progress.total}`}
            </p>
            <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-100">
              <div
                className={`h-full bg-brand-500 transition-all ${progress.total ? '' : 'w-1/3 animate-pulse'}`}
                style={progress.total ? { width: `${Math.round((progress.done / progress.total) * 100)}%` } : undefined}
              />
            </div>
          </div>
          <Button variant="secondary" onClick={cancel}>
            <X size={16} /> Cancel
          </Button>
        </Card>
      )}

      {report && !busy && <TrustResults report={report} />}
    </div>
  )
}

function TrustResults({ report }: { report: Report }) {
  const { score, facts } = report
  const v = VERDICT_STYLE[score.verdict]
  const Icon = v.icon
  const [cat, setCat] = useState<TrustCategory | 'all'>('all')
  const shown = useMemo(() => report.findings.filter((f) => cat === 'all' || f.category === cat), [report, cat])
  const blob = (file: string, line?: number) =>
    `https://github.com/${report.target.owner}/${report.target.repo}/blob/${encodeURIComponent(report.target.ref)}/${file.split('/').map(encodeURIComponent).join('/')}${line ? `#L${line}` : ''}`
  const uniqueVulns = useMemo(() => {
    const m = new Map<string, NonNullable<Report['vulns']>[number] & { pkgs: string[] }>()
    for (const h of report.vulns ?? []) {
      const e = m.get(h.id)
      if (e) e.pkgs.push(`${h.dep.name}@${h.dep.version}`)
      else m.set(h.id, { ...h, pkgs: [`${h.dep.name}@${h.dep.version}`] })
    }
    const r = { critical: 0, high: 1, medium: 2, unknown: 3, low: 4 }
    return [...m.values()].sort((a, b) => r[a.severity] - r[b.severity])
  }, [report])

  const exportJson = () =>
    download(
      `trust-report-${report.target.owner}-${report.target.repo}.json`,
      JSON.stringify({ tool: { name: 'Brevitech PQC Inspector: GitHub Repo Trust Report', version: APP_VERSION }, method: TRUST_EXPLAINER, ...report }, null, 2),
      'application/json',
    )

  return (
    <div className="space-y-6">
      <div className={`rounded-xl border-2 p-5 ${v.box}`}>
        <div className="flex flex-wrap items-center gap-4">
          <Icon className={v.text} size={40} />
          <div className="min-w-0 flex-1">
            <p className={`text-xs font-semibold uppercase tracking-wide ${v.text}`}>Verdict: {v.word}</p>
            <p className="text-lg font-semibold text-slate-900">{score.verdictLabel}</p>
            <a href={facts.htmlUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-brand-700 hover:underline">
              {facts.fullName} @ {report.target.ref} <ExternalLink size={12} />
            </a>
          </div>
          <div className="text-right">
            <span className={`text-5xl font-extrabold ${v.text}`}>{score.score}</span>
            <span className="text-slate-400"> / 100</span>
            <p className="text-xs text-slate-500">credibility score</p>
          </div>
        </div>
        {report.vulns && (
          <p className="mt-3 text-sm text-slate-700">
            <strong>Dependencies:</strong>{' '}
            {uniqueVulns.length === 0
              ? `no known vulnerabilities in ${report.stats.depsChecked} checked.`
              : (['critical', 'high', 'medium', 'unknown', 'low'] as const)
                  .map((sv) => [sv, uniqueVulns.filter((v) => v.severity === sv).length] as const)
                  .filter(([, n]) => n > 0)
                  .map(([sv, n]) => `${n} ${sv === 'medium' ? 'moderate' : sv === 'unknown' ? 'unrated' : sv}`)
                  .join(', ') + ` known vulnerabilit${uniqueVulns.length === 1 ? 'y' : 'ies'} (OSV.dev) in ${report.stats.depsChecked} dependencies.`}
          </p>
        )}
        {(score.criticals > 0 || score.highs > 0) && (
          <p className="mt-3 text-sm text-slate-700">
            {score.criticals > 0 && <strong className="text-red-700">{score.criticals} critical </strong>}
            {score.criticals > 0 && score.highs > 0 && 'and '}
            {score.highs > 0 && <strong className="text-orange-700">{score.highs} high </strong>}
            finding(s). Read them below before you clone, install or open this repo with an AI agent.
          </p>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Breakdown</p>
          <div className="mt-3 space-y-3">
            {score.categories.map((c) => (
              <button key={c.category} onClick={() => setCat(cat === c.category ? 'all' : c.category)} className={`block w-full rounded-lg p-1 text-left hover:bg-slate-50 ${cat === c.category ? 'ring-2 ring-brand-500' : ''}`}>
                <div className="flex items-baseline justify-between text-sm">
                  <span className="font-medium text-slate-800">
                    {CATEGORY_INFO[c.category].label} <span className="text-xs font-normal text-slate-400">weight {CATEGORY_INFO[c.category].weight}</span>
                  </span>
                  <span className="text-slate-600">
                    {c.score === null ? <span className="text-slate-400">{c.note ?? 'No data'}</span> : `${c.score}`}
                    {c.findings > 0 && <span className="ml-2 text-xs text-slate-500">{c.findings} finding(s)</span>}
                  </span>
                </div>
                <div className="mt-1 h-2 overflow-hidden rounded-full bg-slate-100">
                  {c.score !== null && <div className={`h-full ${barColor(c.score)}`} style={{ width: `${Math.max(2, c.score)}%` }} />}
                </div>
                <p className="mt-0.5 text-xs text-slate-500">{CATEGORY_INFO[c.category].blurb}</p>
              </button>
            ))}
          </div>
          <details className="mt-3 text-xs text-slate-500">
            <summary className="cursor-pointer">How this is calculated</summary>
            <p className="mt-1">{TRUST_EXPLAINER}</p>
          </details>
        </Card>

        <Card className="p-5">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Trust signals</p>
          <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-sm">
            <dt className="text-slate-500">Created</dt>
            <dd>{fmtDate(facts.createdAt)}</dd>
            <dt className="text-slate-500">Last push</dt>
            <dd>{fmtDate(facts.pushedAt)}</dd>
            <dt className="text-slate-500">Owner</dt>
            <dd className="truncate">
              {facts.owner.login} ({facts.owner.type.toLowerCase()})
            </dd>
            <dt className="text-slate-500">Owner since</dt>
            <dd>{fmtDate(facts.owner.createdAt)}</dd>
            <dt className="text-slate-500">Stars / forks</dt>
            <dd>
              {facts.stars.toLocaleString()} / {facts.forks.toLocaleString()}
            </dd>
            <dt className="text-slate-500">Contributors</dt>
            <dd>{facts.contributors ?? '?'}</dd>
            <dt className="text-slate-500">Commits</dt>
            <dd>{facts.commits?.toLocaleString() ?? '?'}</dd>
            <dt className="text-slate-500">Releases</dt>
            <dd>{facts.releases ?? '?'}</dd>
          </dl>
          <ul className="mt-3 space-y-0.5 text-xs">
            {report.trustNotes.map((n) => (
              <li key={n.text} className={n.delta > 0 ? 'text-emerald-700' : n.delta < 0 ? 'text-red-700' : 'text-slate-600'}>
                {n.delta > 0 ? '+' : n.delta < 0 ? '−' : '·'} {n.text}
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Card>
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 p-4">
          <h3 className="font-semibold text-slate-900">Findings</h3>
          <span className="text-sm text-slate-500">
            {shown.length}
            {cat !== 'all' && ` in ${CATEGORY_INFO[cat].label}`}
          </span>
          {cat !== 'all' && (
            <Button variant="ghost" onClick={() => setCat('all')}>
              Show all
            </Button>
          )}
          <span className="ml-auto text-xs text-slate-500">
            Agent-instruction files checked: {report.stats.agentFiles.length ? report.stats.agentFiles.slice(0, 6).join(', ') + (report.stats.agentFiles.length > 6 ? '…' : '') : 'none found'}
          </span>
        </div>
        {shown.length === 0 ? (
          <p className="p-4 text-sm text-slate-500">No findings{cat !== 'all' ? ' in this category' : ''}.</p>
        ) : (
          <ul className="divide-y divide-slate-100">
            {shown.map((f, i) => (
              <li key={i} className="p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <SevPill sev={f.severity} />
                  <span className="font-medium text-slate-900">{f.title}</span>
                  <span className="text-xs text-slate-400">{CATEGORY_INFO[f.category].label}</span>
                  {f.file && (
                    <a href={blob(f.file, f.line)} target="_blank" rel="noopener noreferrer" className="ml-auto truncate font-mono text-xs text-brand-700 hover:underline">
                      {f.file}
                      {f.line ? `:${f.line}` : ''}
                    </a>
                  )}
                </div>
                <p className="mt-1 text-sm text-slate-600">{f.detail}</p>
                {f.evidence && <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-slate-50 p-2 font-mono text-xs text-slate-700">{f.evidence}</pre>}
              </li>
            ))}
          </ul>
        )}
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="p-5">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Dependency vulnerabilities (OSV.dev)</p>
          {report.vulns === null ? (
            <p className="mt-2 text-sm text-slate-500">{report.sources['OSV.dev'].note}</p>
          ) : uniqueVulns.length === 0 ? (
            <p className="mt-2 text-sm text-emerald-700">No known vulnerabilities in {report.stats.depsChecked} pinned dependencies.</p>
          ) : (
            <ul className="mt-2 max-h-80 space-y-2 overflow-y-auto text-sm">
              {uniqueVulns.map((h) => (
                <li key={h.id}>
                  <div className="flex items-center gap-2">
                    <SevPill sev={h.severity === 'unknown' ? 'medium' : h.severity} />
                    <a href={`https://osv.dev/vulnerability/${encodeURIComponent(h.id)}`} target="_blank" rel="noopener noreferrer" className="font-mono text-xs text-brand-700 hover:underline">
                      {h.id}
                    </a>
                    <span className="truncate text-xs text-slate-500">{h.pkgs.slice(0, 3).join(', ')}</span>
                  </div>
                  {h.summary && <p className="text-xs text-slate-600">{h.summary}</p>}
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card className="p-5">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">OpenSSF Scorecard</p>
          {report.scorecard ? (
            <>
              <p className="mt-1 text-sm text-slate-700">
                <strong>{report.scorecard.score.toFixed(1)} / 10</strong> · {fmtDate(report.scorecard.date)} · via {report.scorecard.via}
              </p>
              <ul className="mt-2 max-h-72 space-y-1 overflow-y-auto text-xs">
                {[...report.scorecard.checks]
                  .filter((c) => c.score >= 0)
                  .sort((a, b) => a.score - b.score)
                  .map((c) => (
                    <li key={c.name} className="flex gap-2">
                      <span className={`w-6 shrink-0 text-right font-semibold ${c.score >= 7 ? 'text-emerald-700' : c.score >= 4 ? 'text-amber-700' : 'text-red-700'}`}>{c.score}</span>
                      <span>
                        <span className="font-medium text-slate-800">{c.name}</span> <span className="text-slate-500">{c.reason}</span>
                      </span>
                    </li>
                  ))}
              </ul>
            </>
          ) : (
            <p className="mt-2 text-sm text-slate-500">{report.sources['OpenSSF Scorecard'].note ?? 'Not available.'} This category is left out of the score.</p>
          )}
        </Card>
      </div>

      <Card className="p-5 text-sm">
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Sources</p>
          <Button variant="secondary" onClick={exportJson}>
            <FileJson size={16} /> Download JSON
          </Button>
        </div>
        <ul className="mt-2 grid gap-1 sm:grid-cols-2">
          {Object.entries(report.sources).map(([name, s]) => (
            <li key={name} className="flex gap-2">
              <span className={s.status === 'ok' ? 'text-emerald-700' : s.status === 'unavailable' ? 'text-red-700' : 'text-slate-500'}>{s.status === 'ok' ? '✓' : s.status === 'unavailable' ? '✕' : '–'}</span>
              <span>
                {name}
                {s.note && <span className="text-slate-500"> · {s.note}</span>}
              </span>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs text-slate-500">
          {report.stats.filesScanned} of {report.stats.filesInRepo} files checked in {(report.durationMs / 1000).toFixed(1)} s. PQC findings: {report.pqcFindings.length}.
        </p>
        {report.warnings.map((w) => (
          <p key={w} className="mt-1 text-xs text-amber-700">
            {w}
          </p>
        ))}
        <p className="mt-3 flex gap-2 text-xs text-slate-500">
          <ShieldQuestion size={14} className="shrink-0" />
          A green result means none of these checks fired, not that the code is safe. It does not run the code, check release binaries, or check packages it pulls at install time beyond OSV. Read install scripts and agent-instruction files yourself before running anything.
        </p>
      </Card>
    </div>
  )
}
