import { describe, expect, it } from 'vitest'
import { scanText, looksBinary } from '../src/lib/scanner'
import { computeScore } from '../src/lib/scoring'
import { buildHtmlReport, buildJsonReport } from '../src/lib/report'
import { parseRepoInput } from '../src/lib/github'
import { skipReason } from '../src/lib/filetypes'
import { DEMO_FILES } from '../src/lib/samples'
import type { ScanResult } from '../src/lib/types'

const result = (findings = DEMO_FILES.flatMap((f) => scanText(f))): ScanResult => ({
  source: { kind: 'demo', label: 'demo' },
  startedAt: '2026-12-07T00:00:00.000Z',
  rulesetVersion: 't',
  findings,
  skipped: [],
  warnings: [],
  stats: { filesScanned: 1, bytesScanned: 1, filesSkipped: 0, durationMs: 1 },
})

describe('scanner', () => {
  it('reports line, column and comment context', () => {
    const f = scanText({ path: 'a.py', text: 'x = 1\n# uses md5 here\nhashlib.md5(b)' })
    const md5 = f.filter((x) => x.ruleId === 'HASH-MD5')
    expect(md5.map((x) => x.line)).toEqual([2, 3])
    expect(md5[0].inComment).toBe(true)
    expect(md5[0].confidence).toBe('medium')
    expect(md5[1].column).toBe(9)
  })
  it('tracks block comments', () => {
    const f = scanText({ path: 'a.c', text: '/*\n RSA_new()\n*/\nRSA_new();' })
    expect(f.filter((x) => x.ruleId === 'PKC-RSA-API').map((x) => x.inComment)).toEqual([true, false])
  })
  it('redacts private keys to the header only', () => {
    const f = scanText({ path: 'k.pem', text: 'x -----BEGIN PRIVATE KEY----- y' })
    expect(f.find((x) => x.ruleId === 'SECRET-PRIVATE-KEY')?.evidence).toBe('-----BEGIN PRIVATE KEY-----')
  })
  it('detects binary', () => {
    expect(looksBinary('abc\u0000def')).toBe(true)
    expect(looksBinary('plain text')).toBe(false)
  })
})

describe('scoring', () => {
  it('is 100/A with no findings', () => {
    expect(computeScore([])).toMatchObject({ score: 100, grade: 'A' })
  })
  it('penalises the demo project and credits PQC usage', () => {
    const s = computeScore(result().findings)
    expect(s.score).toBeLessThan(60)
    expect(s.bonus).toBe(10)
  })
})

describe('reports', () => {
  it('escapes evidence in HTML', () => {
    const r = result(scanText({ path: '<img src=x>.js', text: '<script>alert(1)</script> md5' }))
    const html = buildHtmlReport(r, computeScore(r.findings))
    expect(html).not.toContain('<script>alert')
    expect(html).not.toContain('<img src=x>')
    expect(html).toContain('&lt;script&gt;')
  })
  it('builds JSON with all occurrences', () => {
    const r = result()
    const j = buildJsonReport(r, computeScore(r.findings))
    expect(j.findings.reduce((n, f) => n + f.occurrences.length, 0)).toBe(r.findings.length)
  })
})

describe('github input', () => {
  it.each([
    ['brevitech/pqc-inspector', { owner: 'brevitech', repo: 'pqc-inspector', ref: undefined }],
    ['https://github.com/openssl/openssl/tree/openssl-3.5', { owner: 'openssl', repo: 'openssl', ref: 'openssl-3.5' }],
    ['github.com/a/b.git', { owner: 'a', repo: 'b', ref: undefined }],
    ['a/b@dev', { owner: 'a', repo: 'b', ref: 'dev' }],
  ])('%s', (input, want) => expect(parseRepoInput(input)).toEqual(want))
  it('rejects junk', () => {
    expect(parseRepoInput('https://evil.com/a/b')).toBeNull()
    expect(parseRepoInput('a/b/c')).toBeNull()
    expect(parseRepoInput('../x')).toBeNull()
  })
})

describe('file filter', () => {
  it('skips env, lock, vendored, minified and large files', () => {
    expect(skipReason('.env', 10)).toMatch(/environment/)
    expect(skipReason('a/package-lock.json', 10)).toMatch(/lock/)
    expect(skipReason('node_modules/x/a.js', 10)).toMatch(/vendored/)
    expect(skipReason('node_modules/x/a.js', 10, true)).toBeNull()
    expect(skipReason('a.min.js', 10)).toMatch(/minified/)
    expect(skipReason('a.py', 3e6)).toMatch(/2 MB/)
    expect(skipReason('img.png', 10)).toMatch(/unsupported/)
    expect(skipReason('deploy/Dockerfile', 10)).toBeNull()
  })
})
