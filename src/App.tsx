import { useEffect, useState } from 'react'
import { ShieldCheck, Lock, GitBranch, X, Atom, ScanSearch } from 'lucide-react'
import { InputPanel } from './components/InputPanel'
import { TrustPanel } from './components/TrustReport'
import { Results } from './components/Results'
import { Button, Card } from './components/ui'
import { useScanner } from './lib/useScanner'
import { DEMO_FILES } from './lib/samples'
import { ruleset } from './lib/rules'
import { APP_VERSION } from './lib/report'

export default function App() {
  const { run, runTls, cancel, busy, progress, result, error } = useScanner()
  const [view, setView] = useState<'pqc' | 'trust'>(() => (location.hash === '#trust' ? 'trust' : 'pqc'))
  useEffect(() => {
    const onHash = () => setView(location.hash === '#trust' ? 'trust' : 'pqc')
    addEventListener('hashchange', onHash)
    return () => removeEventListener('hashchange', onHash)
  }, [])
  const views = [
    { id: 'pqc' as const, label: 'PQC Readiness Report', icon: Atom, hash: '#' },
    { id: 'trust' as const, label: 'GitHub Repo Trust Report', icon: ScanSearch, hash: '#trust' },
  ]

  return (
    <div className="min-h-screen">
      <header className="bg-brand-900 text-white">
        <div className="mx-auto flex max-w-6xl items-center gap-3 px-4 py-4">
          <ShieldCheck className="text-brand-100" size={28} />
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-brand-100">Brevitech</p>
            <h1 className="text-lg font-semibold leading-tight">PQC Inspector</h1>
          </div>
          <span className="ml-auto hidden items-center gap-1.5 rounded-full bg-white/10 px-3 py-1 text-xs sm:flex">
            <Lock size={12} /> Code never leaves your browser
          </span>
          <a href="https://github.com/brevitech/pqc-inspector" className="text-brand-100 hover:text-white" aria-label="Source on GitHub" target="_blank" rel="noopener noreferrer">
            <GitBranch size={20} />
          </a>
        </div>
      </header>

      <nav className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl gap-1 px-4">
          {views.map(({ id, label, icon: Icon, hash }) => (
            <a
              key={id}
              href={hash}
              aria-current={view === id ? 'page' : undefined}
              className={`-mb-px flex items-center gap-2 border-b-2 px-4 py-3 text-sm font-medium ${view === id ? 'border-brand-600 text-brand-700' : 'border-transparent text-slate-500 hover:text-slate-800'}`}
            >
              <Icon size={16} /> {label}
            </a>
          ))}
        </div>
      </nav>

      {view === 'trust' ? (
        <main className="mx-auto max-w-6xl space-y-6 px-4 py-8">
          <section className="max-w-3xl">
            <h2 className="text-2xl font-bold text-slate-900">GitHub Repo Trust Report</h2>
            <p className="mt-1 text-lg text-slate-700">Is this repo safe to install?</p>
            <p className="mt-2 text-slate-600">
              Paste a GitHub link someone sent you. You get a 0-100 credibility score and a red, amber or green verdict from GitHub trust signals, OpenSSF Scorecard, OSV.dev and deps.dev, plus local checks for attacks on AI coding agents (instructions in AGENTS.md, CLAUDE.md, index.md and MCP configs, hidden Unicode, HTML-comment prompt injection), install-time traps, risky CI workflows, leaked secrets, obfuscated code and known indicators of compromise.
            </p>
          </section>
          <TrustPanel />
        </main>
      ) : (
      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8">
        <section className="max-w-3xl">
          <h2 className="text-2xl font-bold text-slate-900">Post-quantum cryptography readiness</h2>
          <p className="mt-2 text-slate-600">
            Find RSA, ECC, Diffie-Hellman and legacy algorithms that a quantum computer would break, and check adoption of NIST ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in code, repositories and live websites. Read-only, evidence-backed, with transparent rules.
          </p>
        </section>

        <InputPanel
          busy={busy}
          onLocal={(items, includeVendor) => run({ type: 'scan-local', items, includeVendor })}
          onGithub={(target, token, includeVendor) => run({ type: 'scan-github', target, token, includeVendor })}
          onDemo={() => run({ type: 'scan-texts', files: DEMO_FILES, label: 'Demo project' })}
          onTls={runTls}
        />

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

        {error && <div className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">{error}</div>}

        {result && !busy && <Results key={result.startedAt} result={result} />}
      </main>
      )}

      <footer className="mx-auto max-w-6xl px-4 pb-8 text-xs text-slate-500">
        Brevitech PQC Inspector v{APP_VERSION} · Ruleset v{ruleset.rulesetVersion} · Apache-2.0 · Source files are never stored or transmitted. Website scans send only the domain. Anonymous visit counts via GoatCounter (no cookies).
      </footer>
    </div>
  )
}
