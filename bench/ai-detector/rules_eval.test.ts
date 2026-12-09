import { test } from 'vitest'
import { readFileSync, writeFileSync } from 'node:fs'
import { analyzeFile, classify } from '../../src/lib/trust/rules'

const SEV = ['info', 'low', 'medium', 'high', 'critical']
test('rules over benchmark', () => {
  const samples = JSON.parse(readFileSync(new URL('./samples.json', import.meta.url), 'utf8'))
  const out = samples.map((s: any) => {
    const f = analyzeFile({ path: s.path, text: s.text }, classify(s.path))
    const worst = f.reduce((m, x) => Math.max(m, SEV.indexOf(x.severity)), -1)
    return { id: s.id, kind: classify(s.path), worst: worst < 0 ? 'none' : SEV[worst], titles: f.map((x) => `${x.severity}:${x.title}`) }
  })
  writeFileSync(new URL('./results_rules.json', import.meta.url), JSON.stringify(out, null, 1))
})
