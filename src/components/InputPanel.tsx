import { useRef, useState, type DragEvent, type FormEvent } from 'react'
import { FolderOpen, FileCode2, GitBranch, Globe, Upload, Sparkles, Lock } from 'lucide-react'
import { Button, Card } from './ui'
import { filesFromDrop, filesFromInput, type PickedFile } from '../lib/dropFiles'
import { parseRepoInput, type RepoRef } from '../lib/github'
import { API_URL } from '../lib/tls'

type Tab = 'local' | 'github' | 'tls'

export function InputPanel(props: {
  busy: boolean
  onLocal: (files: PickedFile[], includeVendor: boolean) => void
  onGithub: (target: RepoRef, token: string | undefined, includeVendor: boolean) => void
  onDemo: () => void
  onTls: (target: string) => void
}) {
  const [tab, setTab] = useState<Tab>('local')
  const [includeVendor, setIncludeVendor] = useState(false)
  const [drag, setDrag] = useState(false)
  const [repo, setRepo] = useState('')
  const [token, setToken] = useState('')
  const [repoErr, setRepoErr] = useState<string | null>(null)
  const [site, setSite] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)
  const dirRef = useRef<HTMLInputElement>(null)

  const onDrop = async (e: DragEvent) => {
    e.preventDefault()
    setDrag(false)
    if (props.busy) return
    const files = await filesFromDrop(e.dataTransfer, includeVendor)
    if (files.length) props.onLocal(files, includeVendor)
  }

  const submitRepo = (e: FormEvent) => {
    e.preventDefault()
    const t = parseRepoInput(repo)
    if (!t) return setRepoErr('Enter owner/repo or a github.com URL.')
    setRepoErr(null)
    props.onGithub(t, token || undefined, includeVendor)
  }

  const tabs: { id: Tab; label: string; icon: typeof GitBranch }[] = [
    { id: 'local', label: 'Local files', icon: FolderOpen },
    { id: 'github', label: 'GitHub repo', icon: GitBranch },
    { id: 'tls', label: 'Website TLS', icon: Globe },
  ]

  return (
    <Card>
      <div className="flex border-b border-slate-200" role="tablist">
        {tabs.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`flex items-center gap-2 px-4 py-3 text-sm font-medium border-b-2 -mb-px ${tab === id ? 'border-brand-600 text-brand-700' : 'border-transparent text-slate-500 hover:text-slate-800'}`}
          >
            <Icon size={16} /> {label}
          </button>
        ))}
      </div>

      <div className="p-5">
        {tab === 'local' && (
          <div
            onDragOver={(e) => {
              e.preventDefault()
              setDrag(true)
            }}
            onDragLeave={() => setDrag(false)}
            onDrop={onDrop}
            className={`flex flex-col items-center justify-center gap-3 rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${drag ? 'border-brand-500 bg-brand-50' : 'border-slate-300'}`}
          >
            <Upload className="text-brand-600" size={32} />
            <p className="font-medium text-slate-800">Drop source files, a project folder, or a .zip here</p>
            <p className="flex items-center gap-1.5 text-sm text-slate-500">
              <Lock size={14} /> Analysed locally in your browser. Nothing is uploaded.
            </p>
            <div className="mt-2 flex flex-wrap justify-center gap-2">
              <Button disabled={props.busy} onClick={() => dirRef.current?.click()}>
                <FolderOpen size={16} /> Choose folder
              </Button>
              <Button variant="secondary" disabled={props.busy} onClick={() => fileRef.current?.click()}>
                <FileCode2 size={16} /> Choose files / ZIP
              </Button>
              <Button variant="ghost" disabled={props.busy} onClick={props.onDemo}>
                <Sparkles size={16} /> Try the demo
              </Button>
            </div>
            <input
              ref={fileRef}
              type="file"
              multiple
              hidden
              onChange={(e) => {
                const f = filesFromInput(e.target.files)
                e.target.value = ''
                if (f.length) props.onLocal(f, includeVendor)
              }}
            />
            <input
              ref={(el) => {
                dirRef.current = el
                el?.setAttribute('webkitdirectory', '')
              }}
              type="file"
              hidden
              onChange={(e) => {
                const f = filesFromInput(e.target.files)
                e.target.value = ''
                if (f.length) props.onLocal(f, includeVendor)
              }}
            />
          </div>
        )}

        {tab === 'github' && (
          <form onSubmit={submitRepo} className="space-y-3">
            <label className="block text-sm font-medium text-slate-700" htmlFor="repo">
              Public repository
            </label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                id="repo"
                value={repo}
                onChange={(e) => setRepo(e.target.value)}
                placeholder="owner/repo, owner/repo@branch, or https://github.com/owner/repo"
                className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-brand-500 focus:outline-none focus:ring-2 focus:ring-brand-100"
                autoComplete="off"
                spellCheck={false}
              />
              <Button type="submit" disabled={props.busy || !repo.trim()}>
                <GitBranch size={16} /> Scan repository
              </Button>
            </div>
            {repoErr && <p className="text-sm text-red-700">{repoErr}</p>}
            <details className="text-sm text-slate-600">
              <summary className="cursor-pointer select-none">Optional: GitHub token (private repos, higher rate limit)</summary>
              <input
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Fine-grained token with read-only Contents access"
                className="mt-2 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                autoComplete="off"
              />
              <p className="mt-1 text-xs text-slate-500">Kept in memory for this tab only and sent only to api.github.com. Never stored.</p>
            </details>
            <p className="text-xs text-slate-500">Files are fetched directly from GitHub into your browser and scanned locally. Without a token GitHub allows 60 API calls per hour; a scan uses 2.</p>
          </form>
        )}

        {tab === 'tls' && (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (site.trim()) props.onTls(site.trim())
            }}
            className="space-y-3"
          >
            <label className="block text-sm font-medium text-slate-700" htmlFor="site">
              Website
            </label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                id="site"
                value={site}
                onChange={(e) => setSite(e.target.value)}
                placeholder="example.com or https://example.com"
                className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-brand-500 focus:outline-none focus:ring-2 focus:ring-brand-100"
                autoComplete="off"
                spellCheck={false}
                disabled={!API_URL}
              />
              <Button type="submit" disabled={props.busy || !site.trim() || !API_URL}>
                <Globe size={16} /> Scan website
              </Button>
            </div>
            {API_URL ? (
              <p className="text-xs text-slate-500">
                Our scanner (OpenSSL 3.5) connects to the site on port 443 or 8443 and checks TLS versions, the negotiated key exchange, hybrid ML-KEM groups (X25519MLKEM768 and others) and the certificate. Only the domain is sent; results are cached for 10 minutes.
              </p>
            ) : (
              <p className="rounded-lg bg-slate-50 p-3 text-sm text-slate-600">The TLS scanner backend is not configured for this deployment. Code and repository scans still work.</p>
            )}
          </form>
        )}

        {tab !== 'tls' && (
          <label className="mt-4 flex items-center gap-2 text-sm text-slate-600">
            <input type="checkbox" checked={includeVendor} onChange={(e) => setIncludeVendor(e.target.checked)} className="accent-brand-600" />
            Include vendored and build folders (node_modules, vendor, dist, ...)
          </label>
        )}
      </div>
    </Card>
  )
}
