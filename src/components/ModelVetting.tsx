import { useMemo, useRef, useState, type FormEvent } from 'react'
import { ExternalLink, FileJson, FolderOpen, Search, ShieldQuestion } from 'lucide-react'
import { Button, Card, ProgressCard, SevPill } from './ui'
import { VERDICT_STYLE } from './TrustReport'
import { download, APP_VERSION } from '../lib/report'
import { filePage, HF, parseModelInput, type ModelRef } from '../lib/model/hf'
import { AREA_INFO, vetHubModel, vetLocalFile, type FileCheck, type ModelArea, type ModelReport, type Progress } from '../lib/model/vet'

const VERDICT_TEXT = {
  red: 'Do not run this until you have read the findings',
  amber: 'Check these points before you run it',
  green: 'No red flags in the files checked',
}

const STATUS: Record<FileCheck['status'], { mark: string; cls: string }> = {
  ok: { mark: '✓', cls: 'text-emerald-700' },
  problem: { mark: '✕', cls: 'text-red-700' },
  unread: { mark: '!', cls: 'text-amber-700' },
  'not-checked': { mark: '–', cls: 'text-slate-400' },
}

export function fmtSize(n: number) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000
    i++
  }
  return `${i && n < 100 ? n.toFixed(1) : Math.round(n)} ${units[i]}`
}

const fmtDate = (s: string | null) => (s ? new Date(s).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : 'unknown')

export function ModelPanel() {
  const [input, setInput] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<{ phase: string; done: number; total: number } | null>(null)
  const [hub, setHub] = useState<{ ref: ModelRef; report: ModelReport } | null>(null)
  const [local, setLocal] = useState<ModelReport | null>(null)
  const ac = useRef<AbortController | null>(null)
  const picker = useRef<HTMLInputElement>(null)

  const start = async (job: (o: { signal: AbortSignal; onProgress: Progress }) => Promise<void>) => {
    ac.current?.abort()
    const ctl = new AbortController()
    ac.current = ctl
    setErr(null)
    setBusy(true)
    try {
      await job({ signal: ctl.signal, onProgress: (phase, done, total) => ac.current === ctl && setProgress({ phase, done, total }) })
    } catch (e) {
      if (ac.current === ctl && (e as Error).name !== 'AbortError') setErr(e instanceof TypeError ? 'Could not reach Hugging Face.' : (e as Error).message)
    } finally {
      if (ac.current === ctl) {
        setBusy(false)
        setProgress(null)
        ac.current = null
      }
    }
  }

  const checkHub = (ref: ModelRef, allGguf = false) =>
    start(async (o) => {
      setHub(null)
      setLocal(null)
      const report = await vetHubModel(ref, { ...o, allGguf })
      if (!o.signal.aborted) setHub({ ref, report })
    })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const ref = parseModelInput(input)
    if (!ref) return setErr('Enter owner/model or a huggingface.co link to a model.')
    void checkHub(ref)
  }

  const pickLocal = (file: File | undefined) => {
    if (!file) return
    void start(async (o) => {
      setLocal(null)
      const report = await vetLocalFile(file, o)
      if (!o.signal.aborted) setLocal(report)
    })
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
          <label className="block text-sm font-medium text-slate-700" htmlFor="model-id">
            Hugging Face model you want to run
          </label>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              id="model-id"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="https://huggingface.co/owner/model or owner/model"
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-brand-500 focus:outline-none focus:ring-2 focus:ring-brand-100"
              autoComplete="off"
              spellCheck={false}
            />
            <Button type="submit" disabled={busy || !input.trim()}>
              <Search size={16} /> Check model
            </Button>
          </div>
          {err && <p role="alert" className="text-sm text-red-700">{err}</p>}
          <div className="flex flex-wrap items-center gap-3 text-sm text-slate-600">
            <Button variant="secondary" disabled={busy} onClick={() => picker.current?.click()}>
              <FolderOpen size={16} /> Check a downloaded file
            </Button>
            <span>Finds hidden data and compares the SHA-256. The file stays on your computer.</span>
            <input
              ref={picker}
              type="file"
              accept=".gguf,.safetensors,.bin,.pt,.pth,.ckpt,.pkl"
              className="hidden"
              aria-label="Model file on your computer"
              onChange={(e) => {
                pickLocal(e.target.files?.[0])
                e.target.value = ''
              }}
            />
          </div>
          <p className="text-xs text-slate-500">Reads file headers and small text files straight from Hugging Face, usually a few MB. The weights are not downloaded.</p>
        </form>
      </Card>

      {busy && progress && <ProgressCard {...progress} onCancel={cancel} />}
      {local && !busy && <ModelResults report={local} hub={hub?.report ?? null} />}
      {hub && !busy && <ModelResults report={hub.report} hub={null} onCheckAll={() => checkHub({ id: hub.ref.id, rev: hub.ref.rev }, true)} />}
    </div>
  )
}

/** Compares a local file's SHA-256 with the hashes published for the model that was just checked. */
function HashMatch({ local, hub }: { local: FileCheck; hub: ModelReport | null }) {
  const [typed, setTyped] = useState('')
  const want = typed.trim().toLowerCase().replace(/^sha256:/, '')
  const published = hub?.files.find((f) => f.sha256 === local.sha256)
  const sameName = hub?.files.find((f) => f.path.split('/').pop() === local.path)
  return (
    <Card className="p-5">
      <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">SHA-256</p>
      <p className="mt-2 break-all font-mono text-xs text-slate-800">{local.sha256}</p>
      {published ? (
        <p className="mt-2 text-sm text-emerald-700">
          Matches {published.path} in {hub!.name}.
        </p>
      ) : sameName ? (
        <p className="mt-2 text-sm text-red-700">
          Does not match {sameName.path} in {hub!.name}. Your copy is a different file.
        </p>
      ) : (
        <div className="mt-3">
          <label className="block text-sm text-slate-700" htmlFor="want-hash">
            Paste the SHA-256 from the model's file page to compare
          </label>
          <input id="want-hash" value={typed} onChange={(e) => setTyped(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs" autoComplete="off" spellCheck={false} />
          {want && (
            <p className={`mt-1 text-sm ${want === local.sha256 ? 'text-emerald-700' : 'text-red-700'}`}>
              {want === local.sha256 ? 'The hashes match.' : /^[0-9a-f]{64}$/.test(want) ? 'The hashes do not match. Do not use this file.' : 'A SHA-256 has 64 characters, 0-9 and a-f.'}
            </p>
          )}
        </div>
      )}
    </Card>
  )
}

function ModelResults({ report, hub, onCheckAll }: { report: ModelReport; hub: ModelReport | null; onCheckAll?: () => void }) {
  const v = VERDICT_STYLE[report.verdict]
  const Icon = v.icon
  const { info, uploader } = report
  const areas = report.kind === 'hub' ? (Object.keys(AREA_INFO) as ModelArea[]) : (['format', 'template', 'data'] as ModelArea[])
  const templates = useMemo(() => {
    const m = new Map<string, string[]>()
    for (const t of report.templates) m.set(t.template, [...(m.get(t.template) ?? []), t.source])
    return [...m]
  }, [report])
  const unchecked = report.files.filter((f) => f.status === 'not-checked' && /\.gguf$/i.test(f.path)).length
  const exportJson = () =>
    download(`model-report-${report.name.replace(/[^\w.-]+/g, '-')}.json`, JSON.stringify({ tool: { name: 'Brevitech PQC Inspector: Local Model Vetting', version: APP_VERSION }, ...report }, null, 2), 'application/json')
  const link = (f: string) => (info && info.files.some((x) => x.path === f) ? filePage(info.id, info.sha, f) : null)

  return (
    <div className="space-y-6">
      <div className={`rounded-xl border-2 p-5 ${v.box}`}>
        <div className="flex flex-wrap items-center gap-4">
          <Icon className={v.text} size={40} />
          <div className="min-w-0 flex-1">
            <p className={`text-xs font-semibold uppercase tracking-wide ${v.text}`}>Verdict: {v.word}</p>
            <p className="text-lg font-semibold text-slate-900">{VERDICT_TEXT[report.verdict]}</p>
            {info ? (
              <a href={`${HF}/${info.id}/tree/${info.sha}`} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 break-all text-sm text-brand-700 hover:underline">
                {info.id} @ {info.sha.slice(0, 8)} <ExternalLink size={12} className="shrink-0" />
              </a>
            ) : (
              <p className="break-all text-sm text-slate-700">{report.name}</p>
            )}
          </div>
          <div className="text-right text-sm text-slate-600">
            {report.kind === 'hub' ? (
              <>
                <p className="text-2xl font-bold text-slate-900">{fmtSize(report.bytesRead)}</p>
                <p>read of {fmtSize(report.totalBytes)}</p>
              </>
            ) : (
              <p className="text-2xl font-bold text-slate-900">{fmtSize(report.totalBytes)}</p>
            )}
          </div>
        </div>
        {report.incomplete.length > 0 && (
          <div className="mt-3 text-sm text-slate-700">
            <strong>Not fully checked:</strong>
            <ul className="ml-5 list-disc">
              {report.incomplete.slice(0, 8).map((x) => (
                <li key={x} className="break-words">{x}</li>
              ))}
              {report.incomplete.length > 8 && <li>{report.incomplete.length - 8} more in the JSON report</li>}
            </ul>
          </div>
        )}
        {report.notes.map((n) => (
          <p key={n} className="mt-2 text-sm text-slate-700">{n}</p>
        ))}
      </div>

      {report.kind === 'local' && <HashMatch local={report.files[0]} hub={hub} />}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className={`p-5 ${info ? 'lg:col-span-2' : 'lg:col-span-3'}`}>
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Checks</p>
          <ul className="mt-3 space-y-3">
            {areas.map((a) => {
              const list = report.findings.filter((f) => f.area === a && f.severity !== 'info')
              return (
                <li key={a} className="flex items-start justify-between gap-3 text-sm">
                  <span>
                    <span className="font-medium text-slate-800">{AREA_INFO[a].label}</span>
                    <span className="block text-xs text-slate-500">{AREA_INFO[a].blurb}</span>
                  </span>
                  {list.length ? <SevPill sev={list[0].severity} /> : <span className="shrink-0 text-xs text-slate-500">Nothing found</span>}
                </li>
              )
            })}
          </ul>
        </Card>
        {info && (
          <Card className="p-5">
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Source</p>
            <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-sm">
              <dt className="text-slate-500">Uploader</dt>
              <dd className="truncate">{info.owner ?? 'unknown'}{uploader?.verified && ' (verified)'}</dd>
              <dt className="text-slate-500">Account type</dt>
              <dd>{uploader?.type ?? 'unknown'}</dd>
              <dt className="text-slate-500">Account since</dt>
              <dd>{fmtDate(uploader?.createdAt ?? null)}</dd>
              <dt className="text-slate-500">Followers</dt>
              <dd>{uploader?.followers?.toLocaleString() ?? '?'}</dd>
              <dt className="text-slate-500">Uploaded</dt>
              <dd>{fmtDate(info.createdAt)}</dd>
              <dt className="text-slate-500">Last change</dt>
              <dd>{fmtDate(info.lastModified)}</dd>
              <dt className="text-slate-500">Downloads</dt>
              <dd>{info.downloads.toLocaleString()}</dd>
              <dt className="text-slate-500">Licence</dt>
              <dd className="truncate">{info.license ?? 'not stated'}</dd>
            </dl>
            <p className="mt-2 text-xs text-slate-500">Downloads and likes can be faked, so they do not affect the verdict.</p>
          </Card>
        )}
      </div>

      <Card>
        <div className="flex items-center gap-2 border-b border-slate-200 p-4">
          <h3 className="font-semibold text-slate-900">Findings</h3>
          <span className="text-sm text-slate-500">{report.findings.length}</span>
          <span className="ml-auto">
            <Button variant="secondary" onClick={exportJson}>
              <FileJson size={16} /> Download JSON
            </Button>
          </span>
        </div>
        {report.findings.length === 0 ? (
          <p className="p-4 text-sm text-slate-500">No findings.</p>
        ) : (
          <ul className="divide-y divide-slate-100">
            {report.findings.map((f, i) => {
              const href = f.file && link(f.file)
              const where = f.file && `${f.file}${f.line ? `:${f.line}` : ''}`
              return (
                <li key={i} className="p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <SevPill sev={f.severity} />
                    <span className="font-medium text-slate-900">{f.title}</span>
                    <span className="text-xs text-slate-400">{AREA_INFO[f.area].label}</span>
                    {href ? (
                      <a href={href} target="_blank" rel="noopener noreferrer" className="ml-auto break-all font-mono text-xs text-brand-700 hover:underline">{where}</a>
                    ) : (
                      where && <span className="ml-auto break-all font-mono text-xs text-slate-500">{where}</span>
                    )}
                  </div>
                  <p className="mt-1 break-words text-sm text-slate-600">{f.detail}</p>
                  {f.evidence && <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-slate-50 p-2 font-mono text-xs text-slate-700">{f.evidence}</pre>}
                </li>
              )
            })}
          </ul>
        )}
      </Card>

      {report.kind === 'hub' && report.files.length > 0 && (
        <Card className="p-5">
          <div className="flex flex-wrap items-center gap-3">
            <h3 className="font-semibold text-slate-900">Weight files</h3>
            {unchecked > 0 && onCheckAll && (
              <Button variant="secondary" onClick={onCheckAll}>
                Check all GGUF files
              </Button>
            )}
          </div>
          <ul className="mt-3 max-h-96 space-y-3 overflow-y-auto text-sm">
            {report.files.map((f) => (
              <li key={f.path} className="flex gap-2">
                <span className={`w-4 shrink-0 text-center ${STATUS[f.status].cls}`} aria-hidden>{STATUS[f.status].mark}</span>
                <span className="min-w-0">
                  <span className="break-all font-mono text-xs text-slate-800">{f.path}</span> <span className="text-xs text-slate-500">{fmtSize(f.size)}</span>
                  <span className={`block text-xs ${STATUS[f.status].cls}`}>{f.note}</span>
                  {f.sha256 && <span className="block break-all font-mono text-[11px] text-slate-500">sha256 {f.sha256}</span>}
                </span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-slate-500">After downloading, use "Check a downloaded file" above to compare your copy with these hashes.</p>
        </Card>
      )}

      {templates.length > 0 && (
        <Card className="p-5">
          <h3 className="font-semibold text-slate-900">Chat templates</h3>
          <p className="mt-1 text-sm text-slate-600">This text is wrapped around every conversation. Read it yourself: automatic checks can miss a well-written trap.</p>
          {templates.map(([t, sources], i) => (
            <details key={i} className="mt-3 text-sm">
              <summary className="cursor-pointer break-all">
                {sources.slice(0, 3).join(', ')}
                {sources.length > 3 && ` and ${sources.length - 3} more`} <span className="text-slate-500">({t.length.toLocaleString()} characters)</span>
              </summary>
              <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-words rounded bg-slate-50 p-3 font-mono text-xs text-slate-700">{t}</pre>
            </details>
          ))}
        </Card>
      )}

      <Card className="p-5 text-sm text-slate-600">
        <p className="flex gap-2 font-medium text-slate-800">
          <ShieldQuestion size={16} className="mt-0.5 shrink-0" /> What this cannot see
        </p>
        <p className="mt-1">Harmful behaviour trained into the weights does not show up in any file check. For the first run:</p>
        <ul className="ml-5 mt-1 list-disc">
          <li>Turn the network off and give the model no tools.</li>
          <li>Keep trust_remote_code off.</li>
          <li>Set the chat template yourself instead of using the one in the file.</li>
          <li>Later, ask for approval before the model writes files, runs commands or opens links.</li>
        </ul>
        <p className="mt-2 text-xs text-slate-500">
          Checks follow{' '}
          <a href="https://insiderllm.com/guides/vet-local-model/" target="_blank" rel="noopener noreferrer" className="text-brand-700 hover:underline">
            InsiderLLM's guide to vetting a local model
          </a>
          .
        </p>
      </Card>
    </div>
  )
}
