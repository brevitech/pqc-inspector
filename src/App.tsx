import { useEffect, useState } from 'react'
import { ShieldCheck, Lock, GitBranch, Atom, ScanSearch, Boxes } from 'lucide-react'
import { InputPanel } from './components/InputPanel'
import { TrustPanel } from './components/TrustReport'
import { ModelPanel } from './components/ModelVetting'
import { Results } from './components/Results'
import { ProgressCard } from './components/ui'
import { useScanner } from './lib/useScanner'
import { DEMO_FILES } from './lib/samples'
import { ruleset } from './lib/rules'
import { APP_VERSION } from './lib/report'

type View = 'pqc' | 'trust' | 'model'
const viewFromHash = (): View => (location.hash === '#trust' ? 'trust' : location.hash === '#model' ? 'model' : 'pqc')

export default function App() {
  const { run, runTls, cancel, busy, progress, result, error } = useScanner()
  const [view, setView] = useState<View>(viewFromHash)
  useEffect(() => {
    const onHash = () => setView(viewFromHash())
    addEventListener('hashchange', onHash)
    return () => removeEventListener('hashchange', onHash)
  }, [])
  const views = [
    { id: 'pqc' as const, label: 'PQC Readiness Report', icon: Atom, hash: '#' },
    { id: 'trust' as const, label: 'GitHub Repo Trust Report', icon: ScanSearch, hash: '#trust' },
    { id: 'model' as const, label: 'Local Model Vetting', icon: Boxes, hash: '#model' },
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
        <div className="mx-auto flex max-w-6xl gap-1 overflow-x-auto px-4">
          {views.map(({ id, label, icon: Icon, hash }) => (
            <a
              key={id}
              href={hash}
              aria-current={view === id ? 'page' : undefined}
              className={`-mb-px flex shrink-0 items-center gap-2 border-b-2 px-4 py-3 text-sm font-medium ${view === id ? 'border-brand-600 text-brand-700' : 'border-transparent text-slate-500 hover:text-slate-800'}`}
            >
              <Icon size={16} /> {label}
            </a>
          ))}
        </div>
      </nav>

      {view === 'model' ? (
        <main className="mx-auto max-w-6xl space-y-6 px-4 py-8">
          <section className="max-w-3xl">
            <h2 className="text-2xl font-bold text-slate-900">Local Model Vetting</h2>
            <p className="mt-1 text-lg text-slate-700">Is this AI model safe to run on your computer?</p>
            <p className="mt-2 text-slate-600">
              Paste a Hugging Face link before you download. This checks who uploaded the model, files that can run code, instructions hidden in the chat template, and data hidden in GGUF and safetensors files.
            </p>
          </section>
          <ModelPanel />
        </main>
      ) : view === 'trust' ? (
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

        {busy && progress && <ProgressCard {...progress} onCancel={cancel} />}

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
