/// <reference lib="webworker" />
import { unzipSync } from 'fflate'
import { scanText, looksBinary } from '../lib/scanner'
import { skipReason, isZip, LIMITS } from '../lib/filetypes'
import { fetchRepoFiles, type RepoRef } from '../lib/github'
import { ruleset } from '../lib/rules'
import type { Finding, ScanResult, SkippedFile, SourceFile } from '../lib/types'

export type WorkerRequest =
  | { type: 'scan-local'; items: { file: File; path: string }[]; includeVendor: boolean }
  | { type: 'scan-github'; target: RepoRef; token?: string; includeVendor: boolean }
  | { type: 'scan-texts'; files: SourceFile[]; label: string }

export type WorkerResponse =
  | { type: 'progress'; phase: string; done: number; total: number }
  | { type: 'result'; result: ScanResult }
  | { type: 'error'; message: string }

const post = (m: WorkerResponse) => (self as unknown as DedicatedWorkerGlobalScope).postMessage(m)
const decoder = new TextDecoder('utf-8', { fatal: false })

function scanAll(files: SourceFile[], findings: Finding[], skipped: SkippedFile[]) {
  let bytes = 0
  let scanned = 0
  files.forEach((f, i) => {
    if (looksBinary(f.text)) {
      skipped.push({ path: f.path, reason: 'binary content' })
    } else {
      findings.push(...scanText(f))
      bytes += f.text.length
      scanned++
    }
    if (i % 50 === 0) post({ type: 'progress', phase: 'Scanning', done: i + 1, total: files.length })
  })
  return { bytes, scanned }
}

async function readLocal(items: { file: File; path: string }[], includeVendor: boolean) {
  const files: SourceFile[] = []
  const skipped: SkippedFile[] = []
  const warnings: string[] = []
  let total = 0
  let n = 0
  for (const { file, path } of items) {
    post({ type: 'progress', phase: 'Reading files', done: ++n, total: items.length })
    if (files.length >= LIMITS.maxFiles) {
      skipped.push({ path, reason: 'file count limit reached' })
      continue
    }
    if (isZip(path)) {
      if (file.size > LIMITS.maxZipBytes) {
        skipped.push({ path, reason: 'ZIP larger than 100 MB' })
        continue
      }
      try {
        const buf = new Uint8Array(await file.arrayBuffer())
        let zipTotal = 0
        const entries = unzipSync(buf, {
          filter: (e) => {
            const p = `${path}/${e.name}`
            if (e.name.endsWith('/')) return false
            if (isZip(e.name)) {
              skipped.push({ path: p, reason: 'nested ZIP not expanded' })
              return false
            }
            const why = skipReason(p, e.originalSize, includeVendor)
            if (why) {
              if (why !== 'unsupported file type' && why !== 'vendored or build directory') skipped.push({ path: p, reason: why })
              return false
            }
            if (e.size > 0 && e.originalSize / e.size > LIMITS.maxZipRatio && e.originalSize > 1024 * 1024) {
              skipped.push({ path: p, reason: 'suspicious compression ratio (possible ZIP bomb)' })
              return false
            }
            if (total + zipTotal + e.originalSize > LIMITS.maxTotalBytes) {
              skipped.push({ path: p, reason: 'total size limit reached' })
              return false
            }
            zipTotal += e.originalSize
            return true
          },
        })
        for (const [name, data] of Object.entries(entries)) {
          if (data.length > LIMITS.maxFileBytes) {
            skipped.push({ path: `${path}/${name}`, reason: 'file larger than 2 MB' })
            continue
          }
          files.push({ path: `${path}/${name}`, text: decoder.decode(data) })
        }
        total += zipTotal
      } catch (e) {
        skipped.push({ path, reason: `could not read ZIP (${(e as Error).message})` })
      }
      continue
    }
    const why = skipReason(path, file.size, includeVendor)
    if (why) {
      if (why !== 'unsupported file type' && why !== 'vendored or build directory') skipped.push({ path, reason: why })
      continue
    }
    if (total + file.size > LIMITS.maxTotalBytes) {
      skipped.push({ path, reason: 'total size limit reached' })
      continue
    }
    total += file.size
    files.push({ path, text: await file.text() })
  }
  if (skipped.some((s) => /limit reached/.test(s.reason))) warnings.push('Some files were skipped because a size or count limit was reached.')
  return { files, skipped, warnings }
}

self.onmessage = async (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data
  const t0 = performance.now()
  const startedAt = new Date().toISOString()
  try {
    let files: SourceFile[]
    let skipped: SkippedFile[] = []
    let warnings: string[] = []
    let source: ScanResult['source']
    if (req.type === 'scan-local') {
      ;({ files, skipped, warnings } = await readLocal(req.items, req.includeVendor))
      const roots = new Set(req.items.map((i) => i.path.split('/')[0]))
      source = { kind: 'local', label: roots.size === 1 ? [...roots][0] : `${req.items.length} local files` }
    } else if (req.type === 'scan-github') {
      const r = await fetchRepoFiles(req.target, {
        token: req.token,
        includeVendor: req.includeVendor,
        onProgress: (d, t) => post({ type: 'progress', phase: 'Downloading from GitHub', done: d, total: t }),
      })
      ;({ files, skipped, warnings } = r)
      source = { kind: 'github', label: `${req.target.owner}/${req.target.repo}`, ref: r.ref }
    } else {
      files = req.files
      source = { kind: 'demo', label: req.label }
    }
    const findings: Finding[] = []
    const { bytes, scanned } = scanAll(files, findings, skipped)
    if (scanned === 0) warnings.push('No supported source or configuration files were found.')
    post({
      type: 'result',
      result: {
        source,
        startedAt,
        rulesetVersion: ruleset.rulesetVersion,
        findings,
        skipped,
        warnings,
        stats: { filesScanned: scanned, bytesScanned: bytes, filesSkipped: skipped.length, durationMs: Math.round(performance.now() - t0) },
      },
    })
  } catch (e) {
    post({ type: 'error', message: (e as Error).message || String(e) })
  }
}
