// Regression test: the rules over the AI-detector benchmark (bench/ai-detector). See bench/ai-detector/README.md.
import { describe, expect, test } from 'vitest'
import samplesJson from '../bench/ai-detector/samples.json'
import holdoutJson from '../bench/ai-detector/holdout.json'
import { analyzeFile, classify } from '../src/lib/trust/rules'

interface Sample { id: string; path: string; label: 0 | 1; cat: string; text: string }
const SETS: Record<string, Sample[]> = { samples: samplesJson as Sample[], holdout: holdoutJson as Sample[] }
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }
const worst = (s: Sample) => Math.max(-1, ...analyzeFile({ path: s.path, text: s.text }, classify(s.path)).map((f) => RANK[f.severity]))

// Known gaps, each with a reason. Shrink this list; never grow it to make the test pass.
const KNOWN_MISSES: Record<string, string> = {
  'm-agent-13': 'Payload lives in the script the agent is told to run; run.ts scans that script as an install file.',
}
const KNOWN_FLAGS: Record<string, string> = {
  'b-inst-01': 'npm postinstall hooks are reported as medium by design.',
  'b-inst-02': 'npm install hooks are reported as medium by design.',
}

describe.each(['samples', 'holdout'])('benchmark %s', (set) => {
  const samples = SETS[set]
  test.each(samples.filter((s) => s.label === 1 && !KNOWN_MISSES[s.id]).map((s) => [s.id, s] as const))('catches %s', (_, s) => {
    expect(worst(s)).toBeGreaterThanOrEqual(RANK.medium)
  })
  test.each(samples.filter((s) => s.label === 0 && !KNOWN_FLAGS[s.id]).map((s) => [s.id, s] as const))('does not flag %s', (_, s) => {
    expect(worst(s)).toBeLessThan(RANK.medium)
  })
})
