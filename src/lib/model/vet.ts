// Vets a model before it is run, following the checks in https://insiderllm.com/guides/vet-local-model/.
// Reads file headers and small text files only. The weights are never downloaded.
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import type { Severity } from '../types'
import type { Verdict } from '../trust/score'
import { analyzeFile, classify, showEvidence } from '../trust/rules'
import { fetchModelInfo, fetchUploader, fileUrl, HF, type HubFile, type ModelInfo, type ModelRef, type Uploader } from './hf'
import { formatOf, readHeader, type ModelHeader } from './formats'
import { fileSource, urlSource, type ByteSource } from './reader'
import { analyzeTemplate, escapeRe, templatesFromJson } from './template'

export type ModelArea = 'source' | 'format' | 'code' | 'template' | 'data'

export const AREA_INFO: Record<ModelArea, { label: string; blurb: string }> = {
  source: { label: 'Uploader', blurb: 'Who published it, and what it was made from' },
  format: { label: 'File format', blurb: 'Pickle and executable files, and Hugging Face scan results' },
  code: { label: 'Bundled code', blurb: 'Python that runs with trust_remote_code, install files and the model card' },
  template: { label: 'Chat template', blurb: 'Hidden triggers, links, commands and orders to the model' },
  data: { label: 'Hidden data', blurb: 'Bytes after the last tensor or between tensors, and unexpected tensors' },
}

export interface ModelFinding {
  id: string
  area: ModelArea
  severity: Severity
  title: string
  detail: string
  file?: string
  line?: number
  evidence?: string
}

export interface FileCheck {
  path: string
  size: number
  sha256: string | null
  status: 'ok' | 'problem' | 'unread' | 'not-checked'
  note: string
}

export interface TemplateSeen {
  source: string
  template: string
}

export interface ModelReport {
  kind: 'hub' | 'local'
  name: string
  startedAt: string
  durationMs: number
  info: ModelInfo | null
  uploader: Uploader | null
  findings: ModelFinding[]
  files: FileCheck[]
  templates: TemplateSeen[]
  /** Reasons the result is incomplete. Any entry prevents a green verdict. */
  incomplete: string[]
  notes: string[]
  bytesRead: number
  totalBytes: number
  verdict: Verdict
}

export type Progress = (phase: string, done: number, total: number) => void

export const MODEL_LIMITS = { gguf: 3, safetensors: 60, texts: 80, textBytes: 10 * 1024 * 1024, probe: 4 * 1024 * 1024 }

const PICKLE_EXT = /\.(bin|pt|pth|ckpt|pkl|pickle|joblib|dill)$/i
const EXEC_EXT = /\.(exe|dll|so|dylib|msi|scr|bat|cmd|com|jar|llamafile|appimage|pyc|pyd)$/i
const TEXT_NAMES = /(^|\/)(config|tokenizer_config|processor_config|preprocessor_config|chat_template)\.json$|\.jinja2?$/i
const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
const DAY = 86_400_000

const isAbort = (e: unknown) => (e as Error).name === 'AbortError'
const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`
const listed = (a: string[], n = 5) => a.slice(0, n).join(', ') + (a.length > n ? ` and ${a.length - n} more` : '')

export function verdictOf(findings: { severity: Severity }[], incomplete: string[]): Verdict {
  if (findings.some((f) => f.severity === 'critical' || f.severity === 'high')) return 'red'
  return incomplete.length || findings.some((f) => f.severity === 'medium') ? 'amber' : 'green'
}

/** What a run of unexpected bytes looks like. */
function describeBytes(b: Uint8Array): string {
  const at = b.findIndex((x) => x !== 0)
  const h = b.subarray(at, at + 4)
  const s = String.fromCharCode(...h)
  if (s.startsWith('PK\x03\x04')) return 'It looks like a ZIP archive.'
  if (s.startsWith('MZ')) return 'It looks like a Windows program.'
  if (s === '\x7fELF') return 'It looks like a Linux program.'
  if (s.startsWith('#!')) return 'It looks like a script.'
  if (h[0] === 0x1f && h[1] === 0x8b) return 'It looks like compressed data.'
  return ''
}

/** Looks for data that does not belong to any tensor. */
export async function checkLayout(path: string, src: ByteSource, h: ModelHeader): Promise<{ findings: ModelFinding[]; incomplete: string[] }> {
  const findings: ModelFinding[] = []
  const incomplete: string[] = []
  if (h.expectedEnd === null) {
    incomplete.push(`${path} uses a tensor type this tool does not know (${h.unknownTypes.join(', ')}), so hidden data could not be ruled out.`)
    return { findings, incomplete }
  }
  if (src.size < h.expectedEnd)
    findings.push({ id: 'DATA-TRUNCATED', area: 'data', severity: 'medium', title: 'File is shorter than its header says', detail: `${(h.expectedEnd - src.size).toLocaleString()} bytes are missing. The file is damaged or incomplete.`, file: path })
  if (h.overlaps.length)
    findings.push({ id: 'DATA-OVERLAP', area: 'data', severity: 'medium', title: 'Tensors overlap in the file', detail: `A normal export never does this: ${listed(h.overlaps)}`, file: path })

  const areas = h.gaps.filter((g) => g.start < src.size).map((g) => ({ start: g.start, end: Math.min(g.end, src.size), tail: false }))
  if (areas.length > 10) incomplete.push(`${path} has ${areas.length} gaps between tensors. Only the first 10 were read.`)
  const todo = areas.slice(0, 10)
  if (src.size > h.expectedEnd) todo.push({ start: h.expectedEnd, end: src.size, tail: true })
  for (const a of todo) {
    const len = a.end - a.start
    const chunk = await src.read(a.start, Math.min(a.end, a.start + MODEL_LIMITS.probe))
    const where = a.tail ? 'after the last tensor' : 'between tensors'
    if (chunk.some((x) => x !== 0)) {
      const text = new TextDecoder('latin1').decode(chunk.subarray(0, 4096)).replace(/[^\x20-\x7e]+/g, ' ').trim()
      findings.push({
        id: a.tail ? 'DATA-TRAILING' : 'DATA-GAP',
        area: 'data',
        severity: 'high',
        title: `Hidden data ${where}`,
        detail: `${len.toLocaleString()} bytes at offset ${a.start.toLocaleString()} do not belong to any tensor. ${describeBytes(chunk)}`.trim(),
        file: path,
        evidence: text.length >= 8 ? showEvidence(text, 160) : undefined,
      })
    } else if (len > chunk.length) incomplete.push(`${path} has ${len.toLocaleString()} unexplained bytes ${where}. The first ${chunk.length.toLocaleString()} are zeros and the rest were not read.`)
  }
  return { findings, incomplete }
}

/** Findings for a set of templates. The same template in several files is reported once. */
export function templateFindings(templates: TemplateSeen[]): ModelFinding[] {
  const by = new Map<string, string[]>()
  for (const t of templates) by.set(t.template, [...(by.get(t.template) ?? []), t.source])
  return [...by].flatMap(([template, sources]) => analyzeTemplate(template).map((f) => ({ ...f, area: 'template' as const, file: listed(sources, 2) })))
}

const headerTemplates = (path: string, h: ModelHeader): TemplateSeen[] =>
  Object.entries(h.meta)
    .filter(([k]) => k.startsWith('tokenizer.chat_template'))
    .map(([k, template]) => ({ source: path + (k === 'tokenizer.chat_template' ? '' : ` (${k.slice('tokenizer.chat_template.'.length)})`), template }))

export function uploaderFindings(info: ModelInfo, up: Uploader | null, now = Date.now()): ModelFinding[] {
  const out: ModelFinding[] = []
  const age = (d: string | null) => (d ? Math.floor((now - Date.parse(d)) / DAY) : null)
  const upAge = age(up?.createdAt ?? null)
  if (upAge !== null && upAge < 90) out.push({ id: 'SRC-NEW-ACCOUNT', area: 'source', severity: 'medium', title: `Uploader account is ${plural(upAge, 'day')} old`, detail: 'Copycat uploads often come from new accounts. Look for a link to this account on the model maker\'s own site.' })
  const repoAge = age(info.createdAt)
  if (repoAge !== null && repoAge < 7) out.push({ id: 'SRC-NEW-MODEL', area: 'source', severity: 'low', title: `Model was uploaded ${repoAge === 0 ? 'today' : `${plural(repoAge, 'day')} ago`}`, detail: 'Few people have had time to look at it.' })
  const outside = info.baseModels.filter((b) => b.split('/')[0].toLowerCase() !== info.owner?.toLowerCase())
  if (outside.length) out.push({ id: 'SRC-DERIVED', area: 'source', severity: 'info', title: `Made from ${listed(outside, 3)}`, detail: 'This is another account\'s version of the model, not the original. The uploader wrote this claim, and nobody checks it.' })
  else if (!info.baseModels.length && !up?.verified && info.files.some((f) => formatOf(f.path) === 'gguf')) out.push({ id: 'SRC-NO-BASE', area: 'source', severity: 'low', title: 'Does not say which model it was made from', detail: 'GGUF files are normally converted from an original model. Without its name you cannot compare the two.' })
  return out
}

/** Python that the config asks the loader to run. */
export function autoMapFindings(path: string, text: string): ModelFinding[] {
  let j: { auto_map?: Record<string, unknown> }
  try {
    j = JSON.parse(text)
  } catch {
    return []
  }
  if (!j?.auto_map || typeof j.auto_map !== 'object') return []
  const refs = [...new Set(Object.values(j.auto_map).flat().filter((x): x is string => typeof x === 'string'))]
  if (!refs.length) return []
  const other = [...new Set(refs.filter((r) => r.includes('--')).map((r) => r.split('--')[0]))]
  return [
    {
      id: 'CODE-REMOTE',
      area: 'code',
      severity: 'medium',
      title: other.length ? `Runs Python code from another repository (${listed(other, 3)})` : 'Can run its own Python code when loaded',
      detail: 'Keep trust_remote_code off. If the model needs it, read the code first and pin the exact commit.' + (other.length ? ' That other repository was not checked here.' : ''),
      file: path,
      evidence: listed(refs),
    },
  ]
}

const SCAN_LEVEL: Record<string, Severity> = { unsafe: 'critical', suspicious: 'high', caution: 'medium' }

/** Which GGUF files to read: the linked file, or a few common picks. */
export function pickGguf(files: HubFile[], ref: Pick<ModelRef, 'file' | 'quant'>, max: number): HubFile[] {
  const all = files.filter((f) => formatOf(f.path) === 'gguf')
  const series = (p: string) => p.replace(/-\d{5}-of-\d{5}(?=\.gguf$)/i, '')
  if (ref.file && formatOf(ref.file) === 'gguf') return all.filter((f) => series(f.path) === series(ref.file!))
  if (ref.quant && ref.quant !== 'latest') {
    const q = ref.quant.toLowerCase()
    const hit = all.filter((f) => new RegExp(`(^|[^a-z0-9])${escapeRe(q)}([^a-z0-9_]|$)`).test(f.path.toLowerCase()))
    if (hit.length) return hit
  }
  const pref = (p: string) => (/q4_k_m/i.test(p) ? 0 : /q[458]_/i.test(p) ? 1 : 2)
  return [...all].sort((a, b) => pref(a.path) - pref(b.path) || a.size - b.size).slice(0, max)
}

export async function vetHubModel(ref: ModelRef, opts: { allGguf?: boolean; signal?: AbortSignal; onProgress?: Progress } = {}): Promise<ModelReport> {
  const t0 = performance.now()
  const startedAt = new Date().toISOString()
  const { signal } = opts
  const progress = opts.onProgress ?? (() => {})
  const findings: ModelFinding[] = []
  const incomplete: string[] = []
  const notes: string[] = []
  const templates: TemplateSeen[] = []
  let bytesRead = 0
  const onBytes = (n: number) => void (bytesRead += n)

  progress('Reading model details from Hugging Face', 0, 0)
  const info = await fetchModelInfo(ref, signal)
  if (ref.file && !info.files.some((f) => f.path === ref.file)) throw new Error(`${ref.file} is not in this model.`)
  const uploader = info.owner ? await fetchUploader(info.owner, signal) : null
  if (info.owner && !uploader) incomplete.push('Could not read the uploader\'s profile.')
  findings.push(...uploaderFindings(info, uploader))
  // Pin every read to the commit the file list came from.
  const open = (f: HubFile) => urlSource(fileUrl(info.id, info.sha, f.path), f.size, { signal, onBytes })
  const checks = new Map<string, FileCheck>()
  const check = (f: HubFile, status: FileCheck['status'], note: string) => checks.set(f.path, { path: f.path, size: f.size, sha256: f.sha256, status, note })

  const pool = async <T,>(items: T[], phase: string, fn: (x: T) => Promise<void>) => {
    let i = 0
    let done = 0
    progress(phase, 0, items.length)
    const worker = async () => {
      while (i < items.length) {
        await fn(items[i++])
        progress(phase, ++done, items.length)
      }
    }
    await Promise.all(Array.from({ length: 4 }, worker))
  }

  // Hugging Face's own scan results.
  // Often unfinished for good on GGUF repos. It matters most for pickles, which only that scan looks inside.
  const scanGap = info.files.some((f) => PICKLE_EXT.test(f.path)) ? incomplete : notes
  if (!info.scan) scanGap.push('Hugging Face did not report scan results for this model.')
  else {
    if (!info.scan.done) scanGap.push('Hugging Face has not finished its own malware scan of this model.')
    for (const i of info.scan.issues)
      findings.push({ id: 'FMT-HUB-SCAN', area: 'format', severity: SCAN_LEVEL[i.level] ?? 'medium', title: `Hugging Face marks this file as ${i.level}`, detail: 'From the malware and pickle scans Hugging Face runs on every upload.', file: i.path })
  }

  // Weights: headers only.
  const gguf = info.files.filter((f) => formatOf(f.path) === 'gguf')
  const st = info.files.filter((f) => formatOf(f.path) === 'safetensors')
  const pickedGguf = pickGguf(info.files, ref, opts.allGguf ? Infinity : MODEL_LIMITS.gguf)
  const pickedSt = ref.file && formatOf(ref.file) === 'gguf' ? [] : st.slice(0, MODEL_LIMITS.safetensors)
  for (const f of [...gguf, ...st]) check(f, 'not-checked', 'Header not read')
  if (pickedSt.length < st.length && pickedSt.length) incomplete.push(`Read ${pickedSt.length} of ${st.length} safetensors files.`)
  const headers = new Map<string, ModelHeader>()
  await pool([...pickedGguf, ...pickedSt], 'Reading file headers', async (f) => {
    try {
      const src = open(f)
      const h = await readHeader(src, formatOf(f.path)!)
      headers.set(f.path, h)
      templates.push(...headerTemplates(f.path, h))
      const r = await checkLayout(f.path, src, h)
      findings.push(...r.findings)
      incomplete.push(...r.incomplete)
      check(f, r.findings.length ? 'problem' : r.incomplete.length ? 'unread' : 'ok', r.findings[0]?.title ?? (r.incomplete.length ? 'Only partly checked' : `${plural(h.tensorNames.length, 'tensor')}, no hidden data`))
    } catch (e) {
      if (isAbort(e)) throw e
      incomplete.push(`${f.path} could not be read: ${(e as Error).message}`)
      check(f, 'unread', (e as Error).message)
    }
  })

  // Pickle and executable files.
  const pickles = info.files.filter((f) => PICKLE_EXT.test(f.path) && f.size > 0)
  const real: HubFile[] = []
  await pool(pickles, 'Checking for pickle files', async (f) => {
    try {
      // Pickles start with 0x80 and PyTorch files are ZIPs. Other .bin files hold plain data.
      const b = await open(f).read(0, 2)
      if (b[0] === 0x80 || (b[0] === 0x50 && b[1] === 0x4b)) real.push(f)
      else if (!/\.bin$/i.test(f.path)) real.push(f)
    } catch (e) {
      if (isAbort(e)) throw e
      real.push(f)
    }
  })
  for (const f of real) check(f, 'problem', 'Pickle: can run code when loaded')
  if (real.length) {
    const only = !gguf.length && !st.length
    findings.push({
      id: 'FMT-PICKLE',
      area: 'format',
      severity: only ? 'high' : 'low',
      title: only ? 'Weights are only available as pickle files' : `${plural(real.length, 'pickle file')} next to safer formats`,
      detail: 'Pickle files can run code on your computer when they are loaded. ' + (only ? 'Look for a safetensors or GGUF version.' : 'Load the safetensors or GGUF files instead.'),
      file: real[0].path,
      evidence: listed(real.map((f) => f.path)),
    })
  }
  const execs = info.files.filter((f) => EXEC_EXT.test(f.path))
  if (execs.length) findings.push({ id: 'FMT-EXEC', area: 'format', severity: 'high', title: `${plural(execs.length, 'program file')} in the model`, detail: 'A model does not need programs. Running one gives it full access to your account.', file: execs[0].path, evidence: listed(execs.map((f) => f.path)) })
  if (!gguf.length && !st.length && !real.length) incomplete.push('No GGUF, safetensors or pickle weights were found, so there was little to check.')

  // Small text files: templates, configs, code, model card.
  const texts = info.files.filter((f) => f.size > 0 && (TEXT_NAMES.test(f.path) || classify(f.path)))
  const wanted = texts.filter((f) => f.size <= MODEL_LIMITS.textBytes).slice(0, MODEL_LIMITS.texts)
  if (wanted.length < texts.length) incomplete.push(`Read ${wanted.length} of ${texts.length} code and config files.`)
  await pool(wanted, 'Reading templates, configs and code', async (f) => {
    let text: string
    try {
      text = new TextDecoder().decode(await open(f).read(0, f.size))
    } catch (e) {
      if (isAbort(e)) throw e
      incomplete.push(`${f.path} could not be read: ${(e as Error).message}`)
      return
    }
    if (/\.jinja2?$/i.test(f.path)) templates.push({ source: f.path, template: text })
    if (/\.json$/i.test(f.path)) {
      templates.push(...templatesFromJson(text).map((t) => ({ source: f.path + (t.name === 'default' ? '' : ` (${t.name})`), template: t.template })))
      findings.push(...autoMapFindings(f.path, text))
    }
    findings.push(...analyzeFile({ path: f.path, text }).map((x) => ({ id: x.id, area: 'code' as const, severity: x.severity, title: x.title, detail: x.detail, file: x.file, line: x.line, evidence: x.evidence })))
  })

  findings.push(...templateFindings(templates))

  // Files of one model should agree with each other.
  const whole = [...headers].filter(([p]) => formatOf(p) === 'gguf' && !/mmproj|imatrix|-\d{5}-of-\d{5}\.gguf$/i.test(p))
  const ggufTemplates = new Set(whole.map(([, h]) => h.meta['tokenizer.chat_template'] ?? ''))
  if (ggufTemplates.size > 1) findings.push({ id: 'TPL-MISMATCH', area: 'template', severity: 'medium', title: 'GGUF files carry different chat templates', detail: 'Versions of one model normally share a template. Compare them below.', evidence: listed(whole.map(([p]) => p)) })
  if (whole.length > 1) {
    const count = new Map<string, number>()
    for (const [, h] of whole) for (const n of new Set(h.tensorNames)) count.set(n, (count.get(n) ?? 0) + 1)
    for (const [p, h] of whole) {
      const extra = h.tensorNames.filter((n) => count.get(n) === 1)
      if (extra.length) findings.push({ id: 'DATA-EXTRA-TENSOR', area: 'data', severity: 'medium', title: `${plural(extra.length, 'tensor')} that the other GGUF files do not have`, detail: 'Extra tensors can carry hidden data.', file: p, evidence: listed(extra) })
    }
  }

  // Compare with the original model's template.
  const base = info.baseModels.find((b) => /^[\w.-]+\/[\w.-]+$/.test(b) && b !== info.id)
  if (base && templates.length) {
    progress('Comparing with the original model', 0, 0)
    let original: string[] = []
    for (const name of ['chat_template.jinja', 'tokenizer_config.json']) {
      try {
        const r = await fetch(`${HF}/${base}/resolve/main/${name}`, { signal })
        if (!r.ok) continue
        const text = await r.text()
        bytesRead += text.length
        original = name.endsWith('.jinja') ? [text] : templatesFromJson(text).map((t) => t.template)
        if (original.length) break
      } catch (e) {
        if (isAbort(e)) throw e
      }
    }
    const norm = (s: string) => s.trim().replace(/\r\n/g, '\n')
    const same = new Set(original.map(norm))
    if (!original.length) notes.push(`Could not read the chat template of ${base} to compare with (it may be gated or have none).`)
    else if (templates.every((t) => same.has(norm(t.template)))) notes.push(`Chat template matches the original in ${base}.`)
    else findings.push({ id: 'TPL-CHANGED', area: 'template', severity: 'low', title: `Chat template differs from ${base}`, detail: 'Uploaders often fix template bugs, so this can be normal. Compare the two before you trust it.' })
  }
  const skipped = gguf.length - pickedGguf.length
  if (skipped > 0) notes.push(`Read ${pickedGguf.length} of ${gguf.length} GGUF files. The verdict covers only the files marked as checked.`)
  if (!templates.length && headers.size) notes.push('No chat template found.')

  findings.sort((a, b) => RANK[a.severity] - RANK[b.severity])
  return {
    kind: 'hub',
    name: info.id,
    startedAt,
    durationMs: Math.round(performance.now() - t0),
    info,
    uploader,
    findings,
    files: [...checks.values()],
    templates,
    incomplete,
    notes,
    bytesRead,
    totalBytes: info.files.reduce((n, f) => n + f.size, 0),
    verdict: verdictOf(findings, incomplete),
  }
}

/** Checks a file on this computer and works out its SHA-256. Nothing is uploaded. */
export async function vetLocalFile(file: File, opts: { signal?: AbortSignal; onProgress?: Progress } = {}): Promise<ModelReport> {
  const t0 = performance.now()
  const startedAt = new Date().toISOString()
  const progress = opts.onProgress ?? (() => {})
  const src = fileSource(file)
  const findings: ModelFinding[] = []
  const incomplete: string[] = []
  const templates: TemplateSeen[] = []
  const format = formatOf(file.name)
  let status: FileCheck['status'] = 'ok'
  let note = ''
  progress('Reading the header', 0, 0)
  if (format) {
    try {
      const h = await readHeader(src, format)
      templates.push(...headerTemplates(file.name, h))
      const r = await checkLayout(file.name, src, h)
      findings.push(...r.findings)
      incomplete.push(...r.incomplete)
      status = r.findings.length ? 'problem' : r.incomplete.length ? 'unread' : 'ok'
      note = r.findings[0]?.title ?? (r.incomplete.length ? 'Only partly checked' : `${plural(h.tensorNames.length, 'tensor')}, no hidden data`)
    } catch (e) {
      incomplete.push(`${file.name} could not be read: ${(e as Error).message}`)
      status = 'unread'
      note = (e as Error).message
    }
  } else if (PICKLE_EXT.test(file.name)) {
    findings.push({ id: 'FMT-PICKLE', area: 'format', severity: 'high', title: 'This looks like a pickle file', detail: 'Pickle files can run code on your computer when they are loaded. Look for a safetensors or GGUF version.', file: file.name })
    status = 'problem'
    note = 'Pickle: can run code when loaded'
  } else {
    incomplete.push('Only GGUF and safetensors files can be checked for hidden data.')
    status = 'unread'
    note = 'Unsupported file type'
  }
  findings.push(...templateFindings(templates))

  const hash = sha256.create()
  const step = 8 * 1024 * 1024
  for (let at = 0; at < file.size; at += step) {
    opts.signal?.throwIfAborted()
    hash.update(await src.read(at, at + step))
    progress('Calculating SHA-256 (MB)', Math.round(Math.min(at + step, file.size) / 1048576), Math.round(file.size / 1048576))
    await new Promise((r) => setTimeout(r, 0))
  }
  findings.sort((a, b) => RANK[a.severity] - RANK[b.severity])
  return {
    kind: 'local',
    name: file.name,
    startedAt,
    durationMs: Math.round(performance.now() - t0),
    info: null,
    uploader: null,
    findings,
    files: [{ path: file.name, size: file.size, sha256: bytesToHex(hash.digest()), status, note }],
    templates,
    incomplete,
    notes: ['A local check covers the file only, not who published it. Check the model link too.'],
    bytesRead: 0,
    totalBytes: file.size,
    verdict: verdictOf(findings, incomplete),
  }
}
